# urproxy — URnetwork（ur.io）免费 HTTPS 代理自动开户 / 抽卡工具

`urproxy` 是一个独立的 Go 命令行工具（仅使用标准库），用于：

1. 通过官方 Operator API 自动创建 URnetwork **无邮箱即时账号**（`POST /auth/network-create`，返回恢复短语 + JWT）；
2. 立即创建长期 **API Key**（`POST /account/api-key`）并持久化；
3. 按指定区域创建 **HTTPS 托管代理**（`POST /network/auth-client`）；
4. 通过代理探测出口 IP，结合多个 IP 情报源判断是否为 **IDC（机房）IP**；
5. 若出口是 IDC，自动删除该代理并重建，直到拿到非 IDC 出口或达到最大尝试次数。

> 免费账号限制（截至 2026-12）：每天 30 GiB 流量、同时 1 条活跃托管代理、每分钟最多新建 5 条代理。免费版不支持 `unique_exit` / `rotate-exit`（属 UR Pro），因此“刷新”是**删除旧代理 + 新建代理**。

## 构建与运行

在仓库根目录执行：

```powershell
go build -o urproxy.exe ./cmd/urproxy
.\urproxy.exe -h
```

或直接：

```powershell
go run ./cmd/urproxy run --accounts 1 --location "United States"
```

## 快速开始

```powershell
# 1) 查可选区域与 location_id（不消耗任何账号/流量）
.\urproxy.exe locations --query Japan
.\urproxy.exe locations --query "United States" --limit 20

# 2) 创建一个账号，并自动刷新美国区域代理直到出口是非 IDC
.\urproxy.exe run --accounts 1 --location "United States"

# 3) 钉住区域内的单个提供商，获得单一稳定出口（免费版可用）
.\urproxy.exe run --accounts 1 --location Japan --pin --max-attempts 20

# 4) 之后随时对已保存账号重新抽卡（沿用上次区域）
.\urproxy.exe refresh --account <network_name>

# 5) 检测任意 HTTPS 代理 URL 的出口（不操作账号）
.\urproxy.exe check --proxy "https://<token>.<host>:<port>"
```

## 子命令

### `run`

创建 `--accounts` 个新即时账号，然后逐个执行“创建 HTTPS 代理 → 探测出口 → 通过则保留 / 否则删除重建”。

常用参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--accounts` | `1` | 要创建的即时账号数量 |
| `--location` | 空 | 区域搜索词（国家/地区/城市）；留空使用 Best available |
| `--location-id` | 空 | 直接指定 `location_id`，优先于 `--location` |
| `--pin` | `false` | 每次尝试钉住区域内的一个提供商（单一稳定出口）；需要指定区域 |
| `--max-attempts` | `30` | 每个账号最多创建 + 探测代理次数 |
| `--state` | `urproxy-state.json` | 账号与代理状态文件（含凭据） |
| `--out` | `urproxy-proxies.txt` | 成功代理 URI 列表（一行一个 `https://...`，可直接作为 Resin 的本地订阅内容） |
| `--signup-proxy` | 空 | 仅用于注册账号的出站代理 URL（用于更换注册源 IP） |
| `--max-creates-per-minute` | `5` | 每账号每分钟创建代理上限（免费版为 5） |
| `--probes` | `myip,ipinfo,ipwhois` | 通过代理探测的 HTTPS 端点 |
| `--probe-timeout` | `20s` | 单次出口探测超时 |
| `--no-scamalytics` | `false` | 禁用 Scamalytics 页面查询 |
| `--idc-keywords` | 空 | 额外的机房组织关键词，逗号分隔 |
| `--idc-asns` | 空 | 额外的机房 ASN 号（如 `64500,64501`） |

### `refresh`

对状态文件中已保存的账号重新执行“删旧代理 → 建新代理 → 探测”循环。

- `--account` 可为 `network_name` 或 `network_id`，逗号分隔；留空表示全部账号。
- 不传 `--location` / `--location-id` 时，沿用账号上次成功代理的位置。
- 其余参数与 `run` 一致（无 `--accounts` / `--signup-proxy`）。

### `check`

通过指定 HTTPS 代理请求多个探测端点，打印每个出口 IP、组织/ASN、`hosting`/Scamalytics 字段与判定结论；全部为非 IDC 才返回退出码 0。

```powershell
.\urproxy.exe check --proxy "https://<token>.<host>:<port>"
```

### `locations`

按关键词查询 Provider locations（`POST /network/find-provider-locations`），按提供商数量排序展示。位置不存在或暂无在线提供商时不会列出。

## 输出文件与安全

- `--state`（默认 `urproxy-state.json`）：保存账号的恢复短语、JWT、长期 API Key、当前/历史代理 URL、尝试过的提供商等。**等同于账号密码，切勿外传、提交或截图。** 文件权限在类 Unix 下设为 `0600`。
- `--out`（默认 `urproxy-proxies.txt`）：仅包含成功代理的完整 HTTPS URL（token 在主机名中），一行一条。Resin 支持把这种 `https://...` URI 行作为本地订阅内容导入。
- 命令行日志只显示账号名、IP、组织和失败原因，不打印恢复短语/API Key/完整代理 URL。

## IDC 判定逻辑

每次创建代理后，`urproxy` 会**并发通过该代理**请求 3 个 HTTPS 端点（`my-ip-info`、`ipinfo`、`ipwhois`），记录每个端点看到的出口 IP（URnetwork 标准代理按站点亲和选择 provider，不同站点可能看到不同出口）。然后对每个出口 IP 做直接查询：

1. `ip-api.com`：`hosting=true` 直接判定为 IDC；同时获取 org/ISP/ASN 作为判定与展示信息。
2. `Scamalytics`（默认启用）：解析页面中的 `Datacenter` 字段，任一为 `Yes` 判定为 IDC；同时记录 Residential Proxy 标记与分数。被挑战页/网络错误拦截时自动忽略（可通过 `--no-scamalytics` 完全关闭）。
3. 内置机房组织关键词与 ASN 名单（AWS、Google Cloud、Microsoft/Azure、Oracle、DigitalOcean、Vultr、Linode/Akamai、Hetzner、OVH、Contabo、M247、ColoCrossing、HostPapa、GoCodeIT、3xK Tech、Atlas Networks、腾讯云、阿里云、华为云等），并支持 `--idc-keywords` / `--idc-asns` 扩展。

判定规则：

- 任一探测点观察到 IDC 出口、探测失败/超时、或无法获得足够 IP 情报（未验证）→ **整个尝试不通过**，删除代理并重试。
- 所有探测点均成功且所有出口 IP 都被验证为非 IDC → **保留代理**并写入 `--out`。

> 免费代理不是 `unique_exit`：provider 掉线时平台会自动更换出口；`--pin` 通过指定提供商 `client_id` 尽量固定单一出口，但提供商本身下线后仍会失败，届时重新 `refresh` 即可。

## 限流与合规提醒

- **注册来源限流**（服务端 2026-12 规则）：即时账号每个 `/29` 地址桶每 24h 最多 5 个；每个 `/24`（IPv4）每小时 20 个、每天 50 个。超过后会返回 429/限流错误。需要更多账号时，用 `--signup-proxy` 指向不同的出口（例如你自己的代理池），或分天进行。
- **代理创建限流**：免费账号每分钟最多新建 5 条代理、同时只能有 1 条活跃代理。`urproxy` 会自动排队等待与清理旧代理。
- 请遵守 ur.io 的服务条款与当地法律，仅将代理用于你有权访问的网络与合法用途。
