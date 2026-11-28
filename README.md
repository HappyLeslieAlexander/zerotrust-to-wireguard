# zerotrust-to-wireguard

极简、零外部依赖的 Go 命令行工具：将 **Cloudflare Zero Trust（WARP Teams）** 设备提取为通用的 **WireGuard `.conf`** 配置文件。

全程本机直连 Cloudflare 官方接口，私钥本地使用 Go 标准库 `crypto/ecdh` 生成，不经过任何第三方服务。

## 特性

- **仅兼容 WireGuard 策略（严格 fail-closed 校验）**：自动核验 Zero Trust 后台下发的 `policy.tunnel_protocol` 与 `tunnel_type`。若注册响应未携带策略会自动补查；只要确认协议为 **MASQUE**（或其他非 WireGuard 协议），或无法确认协议、或导出/落盘失败，都会立即报错并**尝试自动删除本次注册的设备**；若缺少删除凭据或删除失败，会给出设备 ID 供手动清理。
- **双模式认证**：
  - **本机直连 OTP 邮箱验证码登录**：无需手动抢 60 秒 Team Token 有效期，验证完成后零延迟注册。
  - **手动 / 浏览器粘贴 Team Token**：完整兼容 Google / GitHub / Okta / Azure AD 等第三方 IdP SSO 登录（自动解析裸 JWT、`token=...` 或 `com.cloudflare.warp://...` 回调 URL）。
- **自定义主机名**：支持 `--name` 指定设备主机名，直接写入注册请求（必要时自动 `PATCH` 兜底），在 Cloudflare Zero Trust 后台 `Settings → WARP Client → Devices` 中清晰识别设备。
- **全平台最新官方客户端标识**：内置 **Linux（默认）、macOS、Windows、Android、iOS** 5 大平台预设，也支持任意自定义 `User-Agent`，并自动匹配所选平台最新的 `CF-Client-Version`（支持手动覆盖）。
- **默认写入 `Reserved`**：自动在 `[Peer]` 下输出 Cloudflare Zero Trust 必需的 `Reserved = a,b,c`（无空格格式以兼容 Shadowrocket 等客户端）；Unix（Linux / macOS）上新建与覆盖均先以 `0600` 权限写入同目录临时文件再原子发布（不支持硬链接的文件系统新建时回退到独占创建），Windows 上请确认 NTFS ACL 仅允许当前用户读取。

## 内置全平台客户端预设

可通过 `--list-profiles` 查看当前内置预设：

| 平台 (`--user-agent`) | `User-Agent` | `CF-Client-Version` | 注册 `type` | 说明 |
|---|---|---|---|---|
| `linux`（默认） | `WARP for Linux` | `l-2026.8.2115.0` | `Linux` | 默认预设 |
| `macos` | `WARP for macOS` | `m-2026.8.2115.0` | `macOS` | 别名 `mac` / `darwin` |
| `windows` | `WARP for Windows` | `w-2026.8.2115.0` | `Windows` | 别名 `win` |
| `android` | `WARP for Android` | `a-2.5.7` | `Android` | Cloudflare One Agent Android |
| `ios` | `WARP for iOS` | `i-1.12.7` | `iOS` | Cloudflare One Agent iOS |

> 传入自定义 `User-Agent` 字符串（例如 `"CloudflareOneAgent/1.12.7 CFNetwork/1568.100.1 Darwin/24.0.0"`）时，会原样保留该 `User-Agent`，并自动推断最匹配平台的最新 `CF-Client-Version`；也可通过 `--cf-client-version` 和 `--device-type` 显式覆盖。

## 安装

可直接从 [GitHub Releases](https://github.com/HappyLeslieAlexander/zerotrust-to-wireguard/releases) 下载对应平台（Linux / macOS / Windows，amd64 / arm64）的预编译二进制，或本地从源码编译（需要 Go 1.24+，无任何第三方依赖）：

```bash
git clone https://github.com/HappyLeslieAlexander/zerotrust-to-wireguard.git
cd zerotrust-to-wireguard
go build -o zerotrust-to-wireguard ./cmd/zerotrust-to-wireguard
```

## 使用示例

### 1. 交互模式（最简单）

直接运行，按提示选择平台、主机名以及登录方式（OTP 邮箱验证码 或 浏览器 SSO 粘贴 Token）：

```bash
./zerotrust-to-wireguard
```

### 2. 本机 OTP 邮箱登录（一行命令）

```bash
./zerotrust-to-wireguard \
  --org your-team \
  --email you@example.com \
  --name prod-linux-01
```

### 3. 浏览器 SSO 登录粘贴 Team Token（兼容 Google / GitHub / Okta）

先在浏览器打开 `https://<your-team>.cloudflareaccess.com/warp` 完成登录，在完成页面获取 60 秒有效的 Team Token（或 `com.cloudflare.warp://...` 回调链接），然后立即执行：

```bash
./zerotrust-to-wireguard \
  --token "com.cloudflare.warp://your-team.cloudflareaccess.com/auth?token=eyJ..." \
  --user-agent macos \
  --name my-macbook \
  --out ./my-macbook.conf
```

### 4. 自定义设备信息并输出到标准输出

```bash
./zerotrust-to-wireguard \
  --org your-team \
  --email you@example.com \
  --user-agent ios \
  --name my-iphone \
  --model "iPhone16,2" \
  --os-version "18.1" \
  --out -
```

## 常用参数一览

### 认证参数
- `--org`：Zero Trust 组织名（支持直接填 `xxx` 或完整 URL `https://xxx.cloudflareaccess.com/warp`）
- `--email`：本机 OTP 登录邮箱
- `--token`：Zero Trust Team Enrollment JWT（支持裸 JWT、`token=...` 或回调 URL，也支持环境变量 `CF_WARP_TOKEN`）

### 客户端与设备信息
- `--user-agent`：平台预设（`linux` / `macos` / `windows` / `android` / `ios`）或自定义 `User-Agent`（默认 `linux`）
- `--cf-client-version`：手动覆盖 `CF-Client-Version` 请求头
- `--device-type`：手动覆盖注册 JSON 中的 `type` 字段
- `--name`：自定义设备主机名（显示在 Cloudflare Zero Trust 后台设备列表）
- `--model`：上报的设备型号
- `--os-version`：上报的系统版本
- `--serial`：上报的设备序列号（默认自动生成随机 16 位十六进制）
- `--locale`：客户端语言区域（默认 `en_US`）
- `--private-key`：复用已有的 Base64 WireGuard 私钥（自动派生对应公钥并向 Cloudflare 注册；默认本地生成新密钥对）

### 网络与输出
- `--api-base`：覆盖 WARP API 基地址（默认 `https://api.cloudflareclient.com`）
- `--proxy`：指定 HTTP / HTTPS / SOCKS5 代理（默认自动读取 `HTTP_PROXY` / `HTTPS_PROXY`）
- `--out`：输出文件路径（传 `-` 打印到标准输出；默认 `<hostname>.conf`，Unix 上权限为 `0600`，Windows 上请手动确认 NTFS ACL）
- `--force`：允许覆盖已存在的输出文件
- `--list-profiles`：列出内置全平台预设及对应 `CF-Client-Version`
- `--version`：查看版本号

## 注意事项

1. **Zero Trust 与 `Reserved` 字段**：Cloudflare Zero Trust WireGuard 依赖包头 3 字节 `Reserved`（`client_id`）进行会话路由与策略关联，请使用支持 `Reserved` 字段的 WireGuard 客户端（如 Shadowrocket、WireSock、AmneziaWG、sing-box、mihomo、Surge 等）。
2. **Zero Trust 入口地址**：根据 [Cloudflare 官方说明](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/firewall/)，Cloudflare Zero Trust WireGuard 使用 `162.159.193.0/24`（`2606:4700:100::/48`）入口段，官方客户端会覆盖 `engage.cloudflareclient.com` 的 DNS 解析结果（实测公开 DNS 解析到消费版 WARP 的 `162.159.192.1`）。本工具默认优先使用 API 下发的 `endpoint.v4` 具体入口 IP（并拼接下发端口，如 `162.159.193.x:2408`；若 API 仅返回 `engage.cloudflareclient.com` 则自动回退到 Zero Trust 默认入口 `162.159.193.1` 并保留有效端口），同时在下一行以注释列出 API 下发的 IPv6 入口（`# Endpoint = [2606:...]:2408`）。如需切换到 IPv6 入口，请**先注释掉原有的 IPv4 `Endpoint` 行，再取消注释 IPv6 行**，确保 `[Peer]` 下只保留一个有效 `Endpoint`。
3. **协议限制**：请在 Cloudflare Zero Trust 后台确认对应 Device Profile 的 **Tunnel Protocol** 为 **WireGuard**；若为 MASQUE，本工具会拒绝导出并尝试自动删除本次注册的设备（失败时按提示手动清理）。
4. **安全保管**：生成的 `.conf` 文件包含你的 WireGuard 私钥，请勿提交到公开仓库或分享给他人（`.gitignore` 已默认忽略 `*.conf`）。

## License

详见 [LICENSE](./LICENSE)。
