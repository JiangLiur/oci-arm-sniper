# oci-arm-sniper

Oracle Cloud (OCI) Always Free ARM (`VM.Standard.A1.Flex`, 4 OCPU / 24 GB RAM) 安全抢机与**跨容错域原地自动扩容**脚本。

针对新加坡西 (`ap-singapore-2`)、东京、大阪、圣何塞等热门缺货区域设计。实测流程：**先抢 1C/6G 占位 → 部署到该小机跑 `systemd` 后台服务 → 跨 `FD-1 / FD-2 / FD-3` 自动阶梯升级（`1C/6G → 2C/12G → 3C/18G → 4C/24G`）**，全程不删原机、不丢数据和公网 IP，升级到满血后自动退出并推送手机通知。

> **English TL;DR**: A PAYG-safe Python sniper for OCI Always Free `VM.Standard.A1.Flex` (up to 4 OCPU / 24 GB RAM). Supports stepped launching (`4C → 3C → 2C → 1C`), **cross-Fault-Domain in-place scale-up (`FD-1 / FD-2 / FD-3`)**, hard Always Free cost guardrails, 429 exponential backoff, self-hosted `systemd` deployment on the snatched VM, and iOS Bark / Telegram / Webhook alerts.

<p align="center">
  <img src="docs/bark-scaleup-demo.png" width="300" alt="实测 4 小时三次跨容错域自动升满 4C/24G 的 Bark 推送记录" />
</p>

---

## 为什么这套方案比普通抢机脚本更容易满配？

1. **先占位，再跨容错域（Fault Domain）原地扩容**
   - 直接死磕 4C/24G 经常数天无货；用 `--mode step-up` 按 `4C → 3C → 2C → 1C` 先拿到一台 `1C/6G`（配好 150 GB 引导卷），即可立刻开工。
   - 普通原地扩容只查实例当前所在的 1 个 Fault Domain（相当于只扫了 1/3 的机架）。本脚本在调用 `UpdateInstance` 时同步轮询 `FAULT-DOMAIN-1 / 2 / 3`，把整个可用域的机架全扫一遍；一旦其他容错域有空位，自动迁移并无损扩容，**不删机、不重装、不换引导卷**。
2. **细粒度阶梯升级（`4C → 3C → 2C`）**
   - 在 `1C/6G` 升级阶段，不必硬等 4 核整块释放——先吃下 `3C/18G`（或 `2C/12G`），等重启恢复后继续自动冲刺 `4C/24G`。
3. **自托管在抢到的小机上（24/7 `systemd`）**
   - 抢到 `1C/6G` 后直接把脚本部署到这台云主机里跑 `systemd`：同区域调 OCI API 延迟低于 1 秒、不怕本地电脑休眠断网；扩容提交后**先落盘日志并立刻发手机通知，再等实例重启**，重启后由 `systemd` 自动接续，直到确认满血 `4C/24G` 干净退出。
4. **专为 PAYG 设计的硬性防扣费护栏**
   - 每次创建或扩容前实时查询租户活跃实例与存储占用，代码级锁死：
     - 仅允许 `VM.Standard.A1.Flex`
     - 总计 `≤ 4 OCPU`、`≤ 24 GB RAM`、`≤ 200 GB` 总块存储（含引导卷）
     - 强制 `10 VPU (Balanced)`（严防误开收费高性能卷）
   - 强制关闭 OCI SDK 隐藏重试，带单进程 PID 锁（`.sniper.lock`），默认 `45–60s` 随机抖动轮询，遇 `429 TooManyRequests` 立即整轮指数退避（`2m → 4m → 8m → 16m → 30m`），遇 `401/403` 等致命错误立即停机不死循环。

---

## 运行模式一览

| 命令 | 作用 | 适用阶段 |
| :--- | :--- | :--- |
| `python sniper.py --dry-run` | 校验 OCI API 认证、当前实例/磁盘占用和防超额护栏（**不下单**） | 首次配置必跑 |
| `python sniper.py --test-notify` | 发送测试通知（Bark / Telegram / Webhook / Windows 桌面） | 验证推送通道 |
| `python sniper.py --mode direct` | 直接抢目标规格（默认 4C/24G） | 只要一步到位 |
| `python sniper.py --mode step-up` | 按 `4C → 3C → 2C → 1C` 阶梯尝试，先占位拿到公网 IP | **推荐起步** |
| `python sniper.py --mode scale-up` | 跨 `FD-1 / FD-2 / FD-3` 对已有小规格实例原地无损扩容至 4C/24G | **抢到小机后挂后台** |

---

## 快速开始

### 1. 准备 OCI API 密钥

1. 登录 OCI 控制台 → 右上角头像 → **My profile** → **Tokens and keys** → **API keys** → **Add API key**。
2. 生成或上传 RSA 密钥对，把私钥保存到本机 `~/.oci/oci_api_key.pem`（Linux/macOS 需执行 `chmod 600 ~/.oci/oci_api_key.pem`）。
3. 复制控制台生成的配置片段保存到 `~/.oci/config`：

```ini
[DEFAULT]
user=ocid1.user.oc1..xxxx
fingerprint=xx:xx:xx:...
tenancy=ocid1.tenancy.oc1..xxxx
region=ap-singapore-2
key_file=~/.oci/oci_api_key.pem
```

### 2. 安装依赖并填写配置

需要 Python 3.10+：

```bash
git clone https://github.com/JiangLiur/oci-arm-sniper.git
cd oci-arm-sniper

python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

cp config.example.json config.json
```

编辑 `config.json`，填入你账号下的实际参数（**注意：`config.json` 已加入 `.gitignore`，切勿公开上传**）：

| 字段 | 获取方式（OCI 控制台） |
| :--- | :--- |
| `region` | 你的 Home Region 代码，如 `ap-singapore-2`、`ap-tokyo-1`、`us-sanjose-1` |
| `compartment_id` | 租户 OCID（Tenancy OCID）或目标区间 OCID |
| `availability_domain` | 创建实例页显示的 AD 全称，如 `xxxx:AP-SINGAPORE-2-AD-1` |
| `image_id` | 目标 ARM 镜像 OCID（推荐 Ubuntu 24.04 Minimal/Standard aarch64） |
| `subnet_id` | 公网子网 OCID（**建议先用 VCN Wizard 创建带公网网关的 VCN**） |
| `display_name` | 实例名；在 `scale-up` 模式下必须与现有实例名称完全一致 |
| `boot_volume_size_gb` | 建议 `100`～`150`（免费总额度 200 GB，最小 50 GB） |
| `ssh_public_key_file` | 本地 SSH 公钥路径，如 `~/.ssh/id_ed25519.pub`（仅新建实例时需要） |

> 提示：你也可以在 OCI 控制台的 **Create Instance** 页面配好所有参数，然后点击左下角 **Save as stack**（保存为 Resource Manager Stack），从生成的 Terraform 变量里一次性抄出准确的 `availability_domain`、`image_id`、`subnet_id`。

### 3. 自检与开抢

```bash
# 第一步：不下单自检（确认 API 认证通过、配额正常）
python sniper.py --dry-run

# 第二步：先按 4C -> 3C -> 2C -> 1C 阶梯占位
python sniper.py --mode step-up
```

Windows 用户也可以直接双击或运行 `scripts/` 目录下的快捷脚本（`run-dry.ps1`、`run-stepup.ps1`、`run-direct.ps1`、`run-scaleup.ps1`）。

---

## 进阶：部署到已抢到的 1C/6G 云主机（24 小时自动升满 4C/24G）

先抢到 `1C/6G` 或 `2C/12G` 后，把脚本传到云主机上挂成 `systemd` 服务，关掉自己电脑也能 24 小时自动冲刺满配：

```bash
# 在云主机上准备目录与虚拟环境
mkdir -p ~/oci-arm-sniper ~/.oci
# 将 sniper.py、config.json、requirements.txt 放到 ~/oci-arm-sniper/
# 将 OCI API 的 config 与 oci_api_key.pem 放到 ~/.oci/ 并收紧权限
chmod 700 ~/.oci && chmod 600 ~/.oci/config ~/.oci/oci_api_key.pem

cd ~/oci-arm-sniper
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 先自检 + 测试手机推送
.venv/bin/python sniper.py --dry-run --mode scale-up
.venv/bin/python sniper.py --test-notify

# 安装为 systemd 后台服务
sudo cp deploy/oci-sniper.service /etc/systemd/system/oci-sniper.service
sudo systemctl daemon-reload
sudo systemctl enable --now oci-sniper.service

# 实时查看日志
journalctl -u oci-sniper.service -f
```

升级到 `4C/24G` 后，脚本会自动验证规格并正常退出（`exit 0`），不会继续刷接口。届时执行 `sudo systemctl disable oci-sniper.service` 即可收工。

---

## 推送通知配置

在 `config.json` 的 `notify` 字段按需配置（留空即跳过）：

- **iOS Bark（推荐，免梯子秒达）**：在 App Store 安装 [Bark](https://github.com/Finb/Bark)，填入你的专属地址 `"bark_url": "https://api.day.app/<YOUR_KEY>/"`。脚本自动走 Bark v2 `POST /push` 接口并启用 `timeSensitive` 强提醒。
- **Telegram**：填入 `telegram_bot_token` 和 `telegram_chat_id`。
- **Webhook（飞书 / 企业微信 / 钉钉等）**：填入 `webhook_url`。
- **Windows 本地**：`windows_toast` 与 `beep` 默认开启（在 Linux 上自动跳过）。

改完后跑一次 `python sniper.py --test-notify` 确认手机能收到推送。

---

## PAYG 防反薅安全提醒

1. **Always Free 仅限主区域（Home Region）生效**：不要去订阅并开启其他区域的实例。
2. **先设 `$1` 预算告警**：升级 PAYG 后立刻在 `Billing & Cost Management → Budgets` 创建月度 `$1` 告警（50% 触发邮件），随时盯紧账单。
3. **不要锁死绑定的信用卡**：升级 PAYG 后 Oracle 会不定期重新校验付款方式，锁卡或余额不足可能导致封号。
4. **免费红线速查**：ARM 总计 `4 OCPU + 24 GB RAM`（3,000 OCPU 小时 + 18,000 GB 小时/月）；块存储（含引导卷）总计 `≤ 200 GB` 且必须 `10 VPU`；公网出站流量 `≤ 10 TB/月`。

---

## 致谢与许可

设计思路参考了社区开源项目 `oracle-snatch`、`oci-arm-catcher` 与 `oci-arm-host-capacity`，在此基础上补齐了跨 Fault Domain 无损扩容、PAYG 实时配额防扣费校验、自托管 `systemd` 重启前落盘通知等实战细节。

基于 [MIT License](LICENSE) 开源。使用本工具请遵守 Oracle Cloud 服务条款，合理设置轮询间隔。
