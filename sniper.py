#!/usr/bin/env python3
"""
OCI Always Free ARM (VM.Standard.A1.Flex) Safe Sniper v2
========================================================
Features:
- Hard PAYG Always Free cost-protection guards (<= 4 OCPU, <= 24 GB RAM, <= 200 GB storage, 10 VPU)
- Multi-Fault-Domain rotation for scale-up (FD-1 / FD-2 / FD-3) covering 100% of AD racks
- Granular step-up / scale-up ladder: 4C/24G -> 3C/18G -> 2C/12G -> 1C/6G
- Zero wasted volume queries during scale-up; 45-60s jittered polling + 429 full-round exponential backoff
- Safe for self-hosted cloud systemd deployment (flushes record & alerts immediately before VM reboot)
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import json
import logging
import os
import random
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

import oci
from oci.core.models import (
    CreateVnicDetails,
    InstanceSourceViaImageDetails,
    LaunchInstanceDetails,
    LaunchInstanceShapeConfigDetails,
    UpdateInstanceDetails,
    UpdateInstanceShapeConfigDetails,
)
from oci.exceptions import RequestException, ServiceError

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config.json"
LOCK_FILE = BASE_DIR / ".sniper.lock"
RESULT_FILE = BASE_DIR / "snatched.json"
LOG_FILE = BASE_DIR / "sniper.log"

ACTIVE_STATES = {
    "PROVISIONING",
    "RUNNING",
    "STARTING",
    "STOPPING",
    "STOPPED",
    "CREATING_IMAGE",
    "MOVING",
}

TERMINATED_VOLUME_STATES = {"TERMINATED", "TERMINATING", "FAULTY"}

STOP_REQUESTED = False


def handle_signal(signum: int, _frame: Any) -> None:
    global STOP_REQUESTED
    STOP_REQUESTED = True
    logging.warning("收到退出信号 (%s)，将在当前步骤结束后安全退出……", signum)


def setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(asctime)s [%(levelname)s] %(message)s"
    handlers: list[logging.Handler] = [
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
    ]
    logging.basicConfig(level=level, format=fmt, datefmt="%Y-%m-%d %H:%M:%S", handlers=handlers)


def is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            return exit_code.value == 259  # STILL_ACTIVE
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


class SingleInstanceLock:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.acquired = False

    def acquire(self) -> None:
        if self.path.exists():
            try:
                old_pid = int(self.path.read_text(encoding="utf-8").strip())
                if old_pid != os.getpid() and is_pid_running(old_pid):
                    raise RuntimeError(
                        f"已有另一个抢机脚本进程正在运行 (PID={old_pid})！为防风控和多开扣费，禁止同时运行多个进程。"
                    )
            except ValueError:
                pass
        self.path.write_text(str(os.getpid()), encoding="utf-8")
        self.acquired = True

    def release(self) -> None:
        if self.acquired and self.path.exists():
            try:
                self.path.unlink()
            except OSError:
                pass
            self.acquired = False


def load_json_config(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(
            f"找不到配置文件: {path}（请先复制 config.example.json 为 config.json 并填入你的 OCI 参数）"
        )
    return json.loads(path.read_text(encoding="utf-8"))


def ssh_private_key_hint(cfg: dict[str, Any]) -> str:
    pub = (cfg.get("ssh_public_key_file") or "~/.ssh/id_ed25519.pub").strip()
    return pub[:-4] if pub.endswith(".pub") else pub


def load_ssh_pubkey(cfg: dict[str, Any], required: bool = True) -> str:
    pub_path = Path(os.path.expanduser(cfg["ssh_public_key_file"]))
    if not pub_path.exists():
        if not required:
            return ""
        raise FileNotFoundError(f"找不到 SSH 公钥文件: {pub_path}")
    key = pub_path.read_text(encoding="utf-8").strip()
    if not key.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-")):
        raise ValueError(f"SSH 公钥格式异常: {pub_path}")
    return key


def validate_static_guardrails(cfg: dict[str, Any]) -> None:
    guard = cfg["free_tier_guard"]
    if cfg["shape"] != "VM.Standard.A1.Flex":
        raise ValueError(f"安全拦截: 仅允许 VM.Standard.A1.Flex，当前配置为 {cfg['shape']}")
    if int(cfg["boot_volume_vpus_per_gb"]) != 10:
        raise ValueError(
            f"安全拦截: boot_volume_vpus_per_gb 必须为 10 (Balanced 永久免费)，当前为 {cfg['boot_volume_vpus_per_gb']}"
        )
    if float(cfg["target_ocpus"]) > float(guard["max_a1_ocpus"]):
        raise ValueError("安全拦截: target_ocpus 超过 Always Free 上限")
    if float(cfg["target_memory_gb"]) > float(guard["max_a1_memory_gb"]):
        raise ValueError("安全拦截: target_memory_gb 超过 Always Free 上限")
    if int(cfg["boot_volume_size_gb"]) > int(guard["max_total_storage_gb"]):
        raise ValueError("安全拦截: boot_volume_size_gb 超过 200 GB 免费上限")
    if int(cfg["boot_volume_size_gb"]) < 50:
        raise ValueError("参数错误: OCI 自定义引导卷最小为 50 GB")


def build_oci_clients(
    cfg: dict[str, Any],
) -> tuple[oci.core.ComputeClient, oci.core.BlockstorageClient, oci.core.VirtualNetworkClient, oci.identity.IdentityClient]:
    oci_cfg_path = os.path.expanduser(cfg.get("oci_config_file", "~/.oci/config"))
    profile = cfg.get("oci_profile", "DEFAULT")
    if not Path(oci_cfg_path).exists():
        raise FileNotFoundError(f"未找到 OCI API 配置文件: {oci_cfg_path}")
    oci_cfg = oci.config.from_file(oci_cfg_path, profile)
    if cfg.get("region"):
        oci_cfg["region"] = cfg["region"]
    oci.config.validate_config(oci_cfg)

    no_retry = oci.retry.NoneRetryStrategy()
    timeout = (15, 45)
    compute = oci.core.ComputeClient(oci_cfg, retry_strategy=no_retry, timeout=timeout)
    block = oci.core.BlockstorageClient(oci_cfg, retry_strategy=no_retry, timeout=timeout)
    vnet = oci.core.VirtualNetworkClient(oci_cfg, retry_strategy=no_retry, timeout=timeout)
    identity = oci.identity.IdentityClient(oci_cfg, retry_strategy=no_retry, timeout=timeout)
    return compute, block, vnet, identity


def audit_tenancy_usage(
    compute: oci.core.ComputeClient,
    block: oci.core.BlockstorageClient,
    cfg: dict[str, Any],
    include_storage: bool = True,
) -> dict[str, Any]:
    compartment_id = cfg["compartment_id"]
    ad = cfg["availability_domain"]

    instances = compute.list_instances(compartment_id=compartment_id).data
    active_instances = [i for i in instances if i.lifecycle_state in ACTIVE_STATES]
    a1_instances = [i for i in active_instances if i.shape == "VM.Standard.A1.Flex"]

    used_ocpus = sum(float(i.shape_config.ocpus or 0) for i in a1_instances if i.shape_config)
    used_mem = sum(float(i.shape_config.memory_in_gbs or 0) for i in a1_instances if i.shape_config)

    active_boot_gb = 0
    active_block_gb = 0
    if include_storage:
        boot_vols = block.list_boot_volumes(availability_domain=ad, compartment_id=compartment_id).data
        block_vols = block.list_volumes(compartment_id=compartment_id).data
        active_boot_gb = sum(
            int(v.size_in_gbs or 0) for v in boot_vols if v.lifecycle_state not in TERMINATED_VOLUME_STATES
        )
        active_block_gb = sum(
            int(v.size_in_gbs or 0) for v in block_vols if v.lifecycle_state not in TERMINATED_VOLUME_STATES
        )

    return {
        "active_instances": active_instances,
        "a1_instances": a1_instances,
        "used_a1_ocpus": used_ocpus,
        "used_a1_memory_gb": used_mem,
        "used_storage_gb": active_boot_gb + active_block_gb,
        "boot_volume_gb": active_boot_gb,
        "block_volume_gb": active_block_gb,
    }


def check_launch_budget(usage: dict[str, Any], cfg: dict[str, Any], req_ocpus: float, req_mem: float) -> tuple[bool, str]:
    guard = cfg["free_tier_guard"]
    for inst in usage["active_instances"]:
        if inst.display_name == cfg["display_name"]:
            return (
                False,
                f"已存在同名活跃实例 '{inst.display_name}' (状态={inst.lifecycle_state}, ID={inst.id})，停止新建以防重复扣费。",
            )

    new_ocpus = usage["used_a1_ocpus"] + req_ocpus
    new_mem = usage["used_a1_memory_gb"] + req_mem
    new_storage = usage["used_storage_gb"] + int(cfg["boot_volume_size_gb"])

    if new_ocpus > float(guard["max_a1_ocpus"]):
        return False, f"OCPU 将超免费限额: 已有 {usage['used_a1_ocpus']} + 申请 {req_ocpus} > {guard['max_a1_ocpus']}"
    if new_mem > float(guard["max_a1_memory_gb"]):
        return False, f"内存将超免费限额: 已有 {usage['used_a1_memory_gb']}G + 申请 {req_mem}G > {guard['max_a1_memory_gb']}G"
    if new_storage > int(guard["max_total_storage_gb"]):
        return False, f"总磁盘将超免费限额: 已有 {usage['used_storage_gb']}G + 引导卷 {cfg['boot_volume_size_gb']}G > {guard['max_total_storage_gb']}G"
    return True, "OK"


def check_scale_budget(
    usage: dict[str, Any],
    cfg: dict[str, Any],
    inst: Any,
    target_ocpus: float,
    target_mem: float,
) -> tuple[bool, str]:
    guard = cfg["free_tier_guard"]
    cur_ocpus = float(inst.shape_config.ocpus or 0)
    cur_mem = float(inst.shape_config.memory_in_gbs or 0)
    delta_ocpus = target_ocpus - cur_ocpus
    delta_mem = target_mem - cur_mem

    if delta_ocpus <= 0 and delta_mem <= 0:
        return False, f"实例 '{inst.display_name}' 已达到目标规格 ({cur_ocpus:.0f}C/{cur_mem:.0f}G)。"
    if usage["used_a1_ocpus"] + delta_ocpus > float(guard["max_a1_ocpus"]):
        return False, f"扩容后总 OCPU 将超过 {guard['max_a1_ocpus']}"
    if usage["used_a1_memory_gb"] + delta_mem > float(guard["max_a1_memory_gb"]):
        return False, f"扩容后总内存将超过 {guard['max_a1_memory_gb']}G"
    return True, "OK"


def fetch_instance_ips(
    compute: oci.core.ComputeClient,
    vnet: oci.core.VirtualNetworkClient,
    compartment_id: str,
    instance_id: str,
) -> tuple[str | None, str | None]:
    try:
        attachments = compute.list_vnic_attachments(
            compartment_id=compartment_id,
            instance_id=instance_id,
        ).data
        for att in attachments:
            if att.lifecycle_state == "ATTACHED" and att.vnic_id:
                vnic = vnet.get_vnic(att.vnic_id).data
                return vnic.public_ip, vnic.private_ip
    except Exception as exc:
        logging.debug("查询 VNIC 暂未就绪: %s", exc)
    return None, None


def wait_for_running_and_public_ip(
    compute: oci.core.ComputeClient,
    vnet: oci.core.VirtualNetworkClient,
    compartment_id: str,
    instance_id: str,
    timeout_seconds: int = 300,
) -> tuple[str, str | None, str | None]:
    deadline = time.time() + timeout_seconds
    state = "PROVISIONING"
    public_ip: str | None = None
    private_ip: str | None = None

    while time.time() < deadline and not STOP_REQUESTED:
        try:
            inst = compute.get_instance(instance_id).data
            state = inst.lifecycle_state
            public_ip, private_ip = fetch_instance_ips(compute, vnet, compartment_id, instance_id)
            if state == "RUNNING" and public_ip:
                break
            logging.info("实例状态: %s | 公网 IP: %s，等待就绪……", state, public_ip or "分配中")
        except Exception as exc:
            logging.debug("等待实例就绪时暂遇异常: %s", exc)
        sleep_interruptible(8)

    return state, public_ip, private_ip


def send_notifications(cfg: dict[str, Any], title: str, message: str) -> None:
    notify = cfg.get("notify", {})

    if notify.get("beep") and os.name == "nt":
        try:
            import winsound

            for freq in (880, 1175, 1568):
                winsound.Beep(freq, 220)
        except Exception:
            pass

    if notify.get("windows_toast") and os.name == "nt":
        try:
            safe_title = title.replace("'", "''")
            safe_msg = message.replace("'", "''").replace("\n", " ")
            ps = (
                "Add-Type -AssemblyName System.Windows.Forms; "
                "$n = New-Object System.Windows.Forms.NotifyIcon; "
                "$n.Icon = [System.Drawing.SystemIcons]::Information; "
                "$n.Visible = $true; "
                f"$n.ShowBalloonTip(10000, '{safe_title}', '{safe_msg}', [System.Windows.Forms.ToolTipIcon]::Info); "
                "Start-Sleep -Seconds 3; $n.Dispose()"
            )
            subprocess.Popen(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception as exc:
            logging.debug("Windows 通知发送失败: %s", exc)

    bark_url = (notify.get("bark_url") or "").strip()
    if bark_url:
        try:
            from urllib.parse import urlparse

            parsed = urlparse(bark_url.rstrip("/"))
            device_key = parsed.path.strip("/").split("/")[0]
            endpoint = f"{parsed.scheme}://{parsed.netloc}/push"
            payload = json.dumps(
                {
                    "device_key": device_key,
                    "title": title,
                    "body": message,
                    "group": notify.get("bark_group", "OCI-ARM"),
                    "level": "timeSensitive",
                    "sound": "bell",
                }
            ).encode("utf-8")
            req = urllib.request.Request(endpoint, data=payload, headers={"Content-Type": "application/json; charset=utf-8"})
            resp = urllib.request.urlopen(req, timeout=15).read().decode("utf-8", errors="replace")
            logging.info("已发送 Bark iOS 推送通知: %s", resp.strip())
        except Exception as exc:
            logging.warning("Bark 通知失败: %s", exc)

    tg_token = (notify.get("telegram_bot_token") or "").strip()
    tg_chat = (notify.get("telegram_chat_id") or "").strip()
    if tg_token and tg_chat:
        try:
            url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
            payload = json.dumps({"chat_id": tg_chat, "text": f"{title}\n\n{message}"}).encode("utf-8")
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=15).read()
            logging.info("已发送 Telegram 通知。")
        except Exception as exc:
            logging.warning("Telegram 通知失败: %s", exc)

    webhook = (notify.get("webhook_url") or "").strip()
    if webhook:
        try:
            payload = json.dumps(
                {"title": title, "text": message, "msgtype": "text", "content": {"text": f"{title}\n{message}"}}
            ).encode("utf-8")
            req = urllib.request.Request(webhook, data=payload, headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=15).read()
            logging.info("已发送 Webhook 通知。")
        except Exception as exc:
            logging.warning("Webhook 通知失败: %s", exc)


def classify_service_error(err: ServiceError) -> str:
    msg = (err.message or "").lower()
    code = (err.code or "").lower()
    status = err.status

    if status == 429 or "toomanyrequests" in code or "too many requests" in msg:
        return "RATE_LIMIT"
    if "out of host capacity" in msg or "out of capacity" in msg:
        return "OUT_OF_CAPACITY"
    if status in (502, 503, 504):
        return "TRANSIENT"
    if status in (400, 401, 403, 404, 409):
        return "FATAL"
    return "TRANSIENT"


def sleep_interruptible(seconds: float) -> None:
    end = time.time() + seconds
    while not STOP_REQUESTED and time.time() < end:
        time.sleep(min(1.0, end - time.time()))


def try_launch_instance(
    compute: oci.core.ComputeClient,
    cfg: dict[str, Any],
    ssh_pubkey: str,
    ocpus: float,
    memory_gb: float,
) -> Any:
    details = LaunchInstanceDetails(
        availability_domain=cfg["availability_domain"],
        compartment_id=cfg["compartment_id"],
        display_name=cfg["display_name"],
        shape=cfg["shape"],
        shape_config=LaunchInstanceShapeConfigDetails(
            ocpus=float(ocpus),
            memory_in_gbs=float(memory_gb),
        ),
        source_details=InstanceSourceViaImageDetails(
            source_type="image",
            image_id=cfg["image_id"],
            boot_volume_size_in_gbs=int(cfg["boot_volume_size_gb"]),
            boot_volume_vpus_per_gb=int(cfg["boot_volume_vpus_per_gb"]),
        ),
        create_vnic_details=CreateVnicDetails(
            subnet_id=cfg["subnet_id"],
            assign_public_ip=bool(cfg.get("assign_public_ip", True)),
            assign_private_dns_record=True,
        ),
        metadata={"ssh_authorized_keys": ssh_pubkey},
        is_pv_encryption_in_transit_enabled=True,
    )
    return compute.launch_instance(details).data


def save_success_record(
    inst: Any,
    public_ip: str | None,
    private_ip: str | None,
    cfg: dict[str, Any],
    action: str,
    target_ocpus: float | None = None,
    target_mem: float | None = None,
    target_fd: str | None = None,
) -> None:
    record = {
        "timestamp": dt.datetime.now().isoformat(timespec="seconds"),
        "action": action,
        "region": cfg["region"],
        "availability_domain": inst.availability_domain,
        "fault_domain": target_fd or inst.fault_domain,
        "instance_id": inst.id,
        "display_name": inst.display_name,
        "shape": inst.shape,
        "ocpus": target_ocpus if target_ocpus is not None else (inst.shape_config.ocpus if inst.shape_config else None),
        "memory_gb": target_mem if target_mem is not None else (inst.shape_config.memory_in_gbs if inst.shape_config else None),
        "boot_volume_gb": cfg["boot_volume_size_gb"],
        "public_ip": public_ip,
        "private_ip": private_ip,
        "ssh_command": f"ssh -i {ssh_private_key_hint(cfg)} ubuntu@{public_ip}" if public_ip else None,
    }
    RESULT_FILE.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    logging.info("已写入结果文件: %s", RESULT_FILE)


def run_dry_run(
    compute: oci.core.ComputeClient,
    block: oci.core.BlockstorageClient,
    identity: oci.identity.IdentityClient,
    cfg: dict[str, Any],
    ssh_pubkey: str,
    mode: str,
) -> int:
    tenancy = identity.get_tenancy(cfg["compartment_id"]).data
    usage = audit_tenancy_usage(compute, block, cfg, include_storage=True)
    guard = cfg["free_tier_guard"]

    logging.info("========== DRY RUN 校验报告 ==========")
    logging.info("认证状态      : 成功 (租户名: %s | 区域: %s)", tenancy.name, cfg["region"])
    logging.info("可用域 / FD   : %s | 轮询 %s", cfg["availability_domain"], ", ".join(cfg.get("fault_domains", [])))
    logging.info("目标实例      : %s (%s | %sC / %sG | %sGB 10 VPU)", cfg["display_name"], cfg["shape"], cfg["target_ocpus"], cfg["target_memory_gb"], cfg["boot_volume_size_gb"])
    logging.info("扩容阶梯      : %s", " -> ".join(f"{t['ocpus']}C/{t['memory_gb']}G" for t in cfg.get("step_up_tiers", [])))
    if ssh_pubkey:
        logging.info("SSH 公钥      : %s... (%d chars)", ssh_pubkey[:32], len(ssh_pubkey))
    logging.info("当前 A1 占用  : %.1f / %s OCPU | %.1f / %s GB RAM", usage["used_a1_ocpus"], guard["max_a1_ocpus"], usage["used_a1_memory_gb"], guard["max_a1_memory_gb"])
    logging.info("当前存储占用  : %d / %s GB (引导卷 %dG + 块卷 %dG)", usage["used_storage_gb"], guard["max_total_storage_gb"], usage["boot_volume_gb"], usage["block_volume_gb"])
    logging.info("活跃实例数量  : %d", len(usage["active_instances"]))
    for inst in usage["active_instances"]:
        ocpus = inst.shape_config.ocpus if inst.shape_config else "-"
        mem = inst.shape_config.memory_in_gbs if inst.shape_config else "-"
        logging.info("  - %s | %s | %sC/%sG | %s | %s", inst.display_name, inst.shape, ocpus, mem, inst.fault_domain, inst.lifecycle_state)

    if mode == "scale-up":
        target_inst = next((i for i in usage["a1_instances"] if i.display_name == cfg["display_name"]), None)
        if not target_inst:
            ok, reason = False, f"未找到可扩容的实例 '{cfg['display_name']}'"
        else:
            ok, reason = check_scale_budget(usage, cfg, target_inst, float(cfg["target_ocpus"]), float(cfg["target_memory_gb"]))
    else:
        ok, reason = check_launch_budget(usage, cfg, float(cfg["target_ocpus"]), float(cfg["target_memory_gb"]))

    logging.info("防超额校验    : %s (%s)", "通过" if ok else "拦截/已满配", reason)
    logging.info("======================================")
    return 0 if ok else 2


def main() -> int:
    parser = argparse.ArgumentParser(description="OCI Always Free ARM (4C24G) 安全抢机与跨容错域原地扩容脚本 v2")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help="配置文件路径 (默认 config.json)")
    parser.add_argument("--dry-run", action="store_true", help="仅检查 API 认证、现有资源与防超额护栏，不下单")
    parser.add_argument("--test-notify", action="store_true", help="发送一条测试通知（如 Bark / Telegram / Webhook）并退出")
    parser.add_argument(
        "--mode",
        choices=["direct", "step-up", "scale-up"],
        default="scale-up",
        help="direct=直抢目标规格; step-up=按阶梯4C->3C->2C->1C先占位; scale-up=跨FD-1/2/3对已有小规格实例原地扩容(不删原机)",
    )
    parser.add_argument("--ocpus", type=float, default=None, help="临时覆盖目标 OCPU 数 (<=4)")
    parser.add_argument("--memory", type=float, default=None, help="临时覆盖目标内存 GB (<=24)")
    parser.add_argument("--interval", type=int, default=None, help="基础轮询间隔秒数 (默认45s)")
    parser.add_argument("--max-attempts", type=int, default=None, help="最大轮询次数 (0=无限直到抢到)")
    parser.add_argument("--verbose", action="store_true", help="打印调试日志")
    args = parser.parse_args()

    setup_logging(args.verbose)
    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    cfg = load_json_config(Path(args.config))
    if args.test_notify:
        send_notifications(
            cfg,
            "OCI ARM 监控测试通知",
            f"来自 {cfg['region']} 的推送通知已接通！正在跨容错域自动冲刺 {cfg['target_ocpus']}C/{cfg['target_memory_gb']}G。",
        )
        return 0
    if args.ocpus is not None:
        cfg["target_ocpus"] = args.ocpus
    if args.memory is not None:
        cfg["target_memory_gb"] = args.memory
    if args.interval is not None:
        cfg["polling"]["interval_seconds"] = args.interval
    if args.max_attempts is not None:
        cfg["polling"]["max_attempts"] = args.max_attempts

    validate_static_guardrails(cfg)
    ssh_pubkey = load_ssh_pubkey(cfg, required=(args.mode != "scale-up"))
    compute, block, vnet, identity = build_oci_clients(cfg)

    if args.dry_run:
        return run_dry_run(compute, block, identity, cfg, ssh_pubkey, args.mode)

    lock = SingleInstanceLock(LOCK_FILE)
    lock.acquire()
    try:
        polling = cfg["polling"]
        base_interval = max(30, int(polling.get("interval_seconds", 45)))
        jitter = max(0, int(polling.get("jitter_seconds", 15)))
        step_gap = max(5, int(polling.get("step_gap_seconds", 10)))
        backoff_init = int(polling.get("backoff_initial_seconds", 120))
        backoff_max = int(polling.get("backoff_max_seconds", 1800))
        max_attempts = int(polling.get("max_attempts", 0))
        fault_domains: list[str] = cfg.get("fault_domains") or ["FAULT-DOMAIN-1", "FAULT-DOMAIN-2", "FAULT-DOMAIN-3"]
        cross_fd_supported = True

        backoff = backoff_init
        attempt = 0

        logging.info(
            "启动 OCI ARM 安全抢机 v2 | 模式=%s | 目标=%sC/%sG | 区域=%s | FD=%s | 间隔=%ds+%ds抖动",
            args.mode,
            cfg["target_ocpus"],
            cfg["target_memory_gb"],
            cfg["region"],
            ",".join(fault_domains),
            base_interval,
            jitter,
        )

        while not STOP_REQUESTED:
            attempt += 1
            if max_attempts > 0 and attempt > max_attempts:
                logging.info("已达到设定的最大尝试轮数 (%d)，安全退出。", max_attempts)
                return 0

            try:
                usage = audit_tenancy_usage(
                    compute,
                    block,
                    cfg,
                    include_storage=(args.mode != "scale-up"),
                )
            except ServiceError as err:
                kind = classify_service_error(err)
                if kind == "RATE_LIMIT":
                    logging.warning("[轮次 %d] 查询实例列表触发 429 限流，整轮退避 %ds……", attempt, backoff)
                    sleep_interruptible(backoff)
                    backoff = min(backoff * 2, backoff_max)
                    continue
                if kind == "FATAL":
                    logging.error("致命错误 (HTTP %s %s): %s —— 立即停止！", err.status, err.code, err.message)
                    return 1
                logging.warning("查询租户状态暂时异常: %s，等待 %ds 后重试", err.message, base_interval)
                sleep_interruptible(base_interval)
                continue
            except RequestException as exc:
                logging.warning("网络请求异常: %s，等待 %ds 后重试", exc, base_interval)
                sleep_interruptible(base_interval)
                continue

            if args.mode == "scale-up":
                target_inst = next(
                    (i for i in usage["a1_instances"] if i.display_name == cfg["display_name"]),
                    None,
                )
                if not target_inst:
                    logging.error("scale-up 模式未找到名为 '%s' 的活跃 ARM 实例，退出。", cfg["display_name"])
                    return 1
                if target_inst.lifecycle_state not in ("RUNNING", "STOPPED"):
                    logging.info(
                        "[轮次 %d] 实例 '%s' 当前状态为 %s（正在变更/重启中），等待 20s 后再检查……",
                        attempt,
                        target_inst.display_name,
                        target_inst.lifecycle_state,
                    )
                    sleep_interruptible(20)
                    continue

                cur_ocpus = float(target_inst.shape_config.ocpus)
                cur_mem = float(target_inst.shape_config.memory_in_gbs)
                cur_fd = target_inst.fault_domain
                target_ocpus = float(cfg["target_ocpus"])
                target_mem = float(cfg["target_memory_gb"])

                if cur_ocpus >= target_ocpus and cur_mem >= target_mem:
                    logging.info(
                        "🎉 实例 '%s' 已满血达到目标 %.0fC/%.0fG (%s)，无需继续扩容，干净退出！",
                        target_inst.display_name,
                        cur_ocpus,
                        cur_mem,
                        cur_fd,
                    )
                    return 0

                tiers = [
                    (float(t["ocpus"]), float(t["memory_gb"]))
                    for t in cfg.get("step_up_tiers", [])
                    if float(t["ocpus"]) > cur_ocpus and float(t["ocpus"]) <= target_ocpus
                ]
                if not tiers:
                    tiers = [(target_ocpus, target_mem)]

                # Rotate 1 Fault Domain per round to sweep all 3 FDs smoothly without spamming 9 calls at once
                if cross_fd_supported and fault_domains:
                    # Start with non-current FDs on round 1/2 so we immediately probe untouched racks!
                    ordered_fds = [fd for fd in fault_domains if fd != cur_fd] + ([cur_fd] if cur_fd in fault_domains else [])
                    target_fd = ordered_fds[(attempt - 1) % len(ordered_fds)]
                else:
                    target_fd = cur_fd

                rate_limited = False
                for idx, (o, m) in enumerate(tiers):
                    if STOP_REQUESTED:
                        break
                    ok, reason = check_scale_budget(usage, cfg, target_inst, o, m)
                    if not ok:
                        logging.info("原地扩容校验中止: %s", reason)
                        return 0

                    fd_label = f"{target_fd}" if target_fd == cur_fd else f"{cur_fd}->{target_fd}"
                    logging.info(
                        "[轮次 %d] 尝试扩容 '%s': %.0fC/%.0fG -> %.0fC/%.0fG [%s] (不删原机)……",
                        attempt,
                        target_inst.display_name,
                        cur_ocpus,
                        cur_mem,
                        o,
                        m,
                        fd_label,
                    )
                    update_kwargs: dict[str, Any] = {
                        "shape_config": UpdateInstanceShapeConfigDetails(ocpus=o, memory_in_gbs=m)
                    }
                    if target_fd and target_fd != cur_fd:
                        update_kwargs["fault_domain"] = target_fd

                    try:
                        updated = compute.update_instance(
                            target_inst.id,
                            UpdateInstanceDetails(**update_kwargs),
                        ).data
                        logging.info(
                            "🎉🎉🎉 扩容提交成功！'%s' -> %.0fC/%.0fG [%s]（实例将自动重启生效）",
                            updated.display_name,
                            o,
                            m,
                            target_fd,
                        )
                        # Persist & notify IMMEDIATELY before local VM reboot can interrupt this process!
                        pub_ip, priv_ip = fetch_instance_ips(compute, vnet, cfg["compartment_id"], updated.id)
                        save_success_record(
                            updated,
                            pub_ip,
                            priv_ip,
                            cfg,
                            action=f"scale-up-{int(o)}c{int(m)}g",
                            target_ocpus=o,
                            target_mem=m,
                            target_fd=target_fd,
                        )
                        send_notifications(
                            cfg,
                            f"🎉 OCI ARM 扩容成功 ({o:.0f}C/{m:.0f}G)！",
                            f"{updated.display_name} 已提交扩容至 {o:.0f}C/{m:.0f}G ({fd_label}, IP={pub_ip})，正在自动重启生效。",
                        )
                        # Flush logs before potential self-reboot
                        for h in logging.getLogger().handlers:
                            h.flush()

                        if o >= target_ocpus and m >= target_mem:
                            logging.info("已达到最终目标 %.0fC/%.0fG，等待重启就绪后退出！", target_ocpus, target_mem)
                            sleep_interruptible(20)
                            wait_for_running_and_public_ip(compute, vnet, cfg["compartment_id"], updated.id)
                            return 0

                        logging.info("已阶段性升至 %.0fC/%.0fG，等待重启恢复后自动继续冲刺 %.0fC/%.0fG……", o, m, target_ocpus, target_mem)
                        backoff = backoff_init
                        sleep_interruptible(25)
                        wait_for_running_and_public_ip(compute, vnet, cfg["compartment_id"], updated.id)
                        break
                    except ServiceError as err:
                        kind = classify_service_error(err)
                        if kind == "OUT_OF_CAPACITY":
                            logging.info("  -> %.0fC/%.0fG [%s] 暂无库存 (原机完好保留)", o, m, target_fd)
                            backoff = backoff_init
                            if idx < len(tiers) - 1:
                                sleep_interruptible(step_gap)
                        elif kind == "RATE_LIMIT":
                            logging.warning("  -> 触发 429 限流，整轮暂停并退避 %ds！", backoff)
                            rate_limited = True
                            break
                        elif kind == "FATAL" and target_fd != cur_fd and err.status == 400:
                            logging.warning(
                                "  -> 跨容错域 (%s) 扩容返回 HTTP 400 (%s)，自动回退为仅在当前 %s 原地扩容。",
                                fd_label,
                                err.message,
                                cur_fd,
                            )
                            cross_fd_supported = False
                            break
                        elif kind == "FATAL":
                            logging.error("致命错误 (HTTP %s %s): %s —— 立即停止！", err.status, err.code, err.message)
                            return 1
                        else:
                            logging.warning("  -> 临时错误 (HTTP %s): %s", err.status, err.message)
                            break
                    except RequestException as exc:
                        logging.warning("  -> 网络异常: %s", exc)
                        break

                if STOP_REQUESTED:
                    break
                if rate_limited:
                    sleep_interruptible(backoff)
                    backoff = min(backoff * 2, backoff_max)
                else:
                    wait_s = base_interval + random.randint(0, jitter)
                    logging.info("[轮次 %d] 等待 %ds 后扫描下一容错域……", attempt, wait_s)
                    sleep_interruptible(wait_s)
                continue

            # direct or step-up launch modes
            if args.mode == "direct":
                tiers = [(float(cfg["target_ocpus"]), float(cfg["target_memory_gb"]))]
            else:
                tiers = [
                    (float(t["ocpus"]), float(t["memory_gb"]))
                    for t in cfg.get("step_up_tiers", [])
                    if float(t["ocpus"]) <= float(cfg["target_ocpus"]) and float(t["memory_gb"]) <= float(cfg["target_memory_gb"])
                ]

            rate_limited = False
            for idx, (o, m) in enumerate(tiers):
                if STOP_REQUESTED:
                    break
                ok, reason = check_launch_budget(usage, cfg, o, m)
                if not ok:
                    logging.warning("触发防超额/防重复保护，立即停止: %s", reason)
                    return 0

                logging.info(
                    "[轮次 %d] 尝试创建 %s (%.0f OCPU / %.0f GB RAM / %d GB 10VPU)……",
                    attempt,
                    cfg["display_name"],
                    o,
                    m,
                    cfg["boot_volume_size_gb"],
                )
                try:
                    inst = try_launch_instance(compute, cfg, ssh_pubkey, o, m)
                    logging.info("🎉🎉🎉 实例创建请求成功！ID=%s，正在等待分配公网 IP……", inst.id)
                    state, pub_ip, priv_ip = wait_for_running_and_public_ip(
                        compute, vnet, cfg["compartment_id"], inst.id
                    )
                    save_success_record(inst, pub_ip, priv_ip, cfg, action=f"launch-{args.mode}")
                    summary = (
                        f"实例 {inst.display_name} ({o:.0f}C/{m:.0f}G) 已就绪！\n"
                        f"状态: {state}\n公网 IP: {pub_ip}\n"
                        f"SSH: ssh -i {ssh_private_key_hint(cfg)} ubuntu@{pub_ip}"
                    )
                    logging.info("\n%s", summary)
                    send_notifications(cfg, "🎉 甲骨文 ARM 抢机成功！", summary)
                    return 0
                except ServiceError as err:
                    kind = classify_service_error(err)
                    if kind == "OUT_OF_CAPACITY":
                        logging.info("  -> %.0fC/%.0fG 暂无库存 (Out of capacity)", o, m)
                        backoff = backoff_init
                        if idx < len(tiers) - 1:
                            sleep_interruptible(step_gap)
                    elif kind == "RATE_LIMIT":
                        logging.warning("  -> 触发 429 TooManyRequests，整轮暂停并退避 %ds！", backoff)
                        rate_limited = True
                        break
                    elif kind == "FATAL":
                        logging.error("致命错误 (HTTP %s %s): %s —— 立即停止！", err.status, err.code, err.message)
                        return 1
                    else:
                        logging.warning("  -> 临时服务端错误 (HTTP %s %s): %s", err.status, err.code, err.message)
                        break
                except RequestException as exc:
                    logging.warning("  -> 网络连接异常: %s", exc)
                    break

            if STOP_REQUESTED:
                break
            if rate_limited:
                sleep_interruptible(backoff)
                backoff = min(backoff * 2, backoff_max)
            else:
                wait_s = base_interval + random.randint(0, jitter)
                logging.info("[轮次 %d] 暂无现货，等待 %ds 后继续……", attempt, wait_s)
                sleep_interruptible(wait_s)

        logging.info("已安全停止。")
        return 0
    finally:
        lock.release()


if __name__ == "__main__":
    sys.exit(main())
