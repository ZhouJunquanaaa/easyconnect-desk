# EasyConnect Desk

第三方 EasyConnect VPN 客户端（纯 Rust 内核 + Tauri v2 桌面端 + CLI，源码公开、禁止商用），**专为与 Clash Verge Rev / Mihomo / Surge 的 TUN 模式长期共存而设计**。

## 核心特性

- **零虚拟网卡（纯用户态 `smoltcp` TCP/IP 协议栈）**：绝不创建 `utun` / `Wintun` 虚拟网卡、不修改系统路由表、不接管系统 DNS、无需管理员权限，从根源避免与 Clash TUN 发生网卡或路由冲突。
- **底层隧道直连物理网卡 + 自动绕过 Clash Fake-IP**：自动识别并跳过 `utun*` / `Clash` / `Mihomo` / `Wintun` / `Tailscale` 等虚拟网卡，通过操作系统原生 socket 绑定（macOS `IP_BOUND_IF` / Windows `IP_UNICAST_IF` / Linux `SO_BINDTODEVICE`）直连 VPN 网关，并在检测到 Clash Fake-IP（`198.18.0.0/15`）时经物理网卡并发直连 DNS 解析真实网关 IP。
- **Clash Verge TUN 深度协同**：
  - 实时识别本机物理网卡与 Clash TUN 状态；
  - 一键生成 Clash Verge Rev **全局扩展脚本 (JS)** 与 **Merge YAML** 覆写，自动将 VPN 网关加入 `fake-ip-filter` 与 `DIRECT`，实现浏览器、终端、SSH、IDE、Docker 全机透明分流；
  - 内置系统 PAC 自动代理分流（自动链式接管已有手动代理，断开/退出自动还原）与 macOS `~/.ssh/config` 托管块。
- **完整协议与代理服务**：纯 Rust 特制 TLS 1.1 (`L3IP`) 隧道、账号密码 / TOTP / 短信 / 图形验证码 / TWFID 登录、服务端资源自动解析与客户端 ACL 防护、隧道侧远程 DNS（UDP + 300ms TCP 回退）、本地 SOCKS5 / HTTP 代理、TCP/UDP 端口转发、AES-256-GCM 加密多账号簿。
- **现代明亮桌面端 + 签名热更新**：默认清爽浅色主题（支持一键切换深色模式）、原生系统托盘/菜单栏常驻、内置 Tauri v2 Ed25519 签名自动热更新（应用内检测更新、查看更新日志、带进度条下载安装并重启）。

## 项目结构

```text
easyconnect-desk/
├── crates/
│   ├── ec-core/          # 纯 Rust VPN 引擎（特制 TLS 1.1、认证、smoltcp、DNS、代理、防冲突底层拨号、共存模块）
│   └── ec-cli/           # 独立命令行客户端 (ec-connect)
├── apps/
│   └── desktop/          # Tauri v2 + React/TypeScript 原生桌面端
└── .github/workflows/    # CI 测试与多平台签名热更新发布流水线
```

## 快速开始

### 1. 桌面端开发与构建

```bash
cd apps/desktop
pnpm install

# 开发模式运行
pnpm tauri dev

# 构建本机安装包
pnpm tauri build
```

### 2. 命令行版（CLI）

```bash
# 运行全部单元测试与集成测试
cargo test --workspace

# 编译命令行版
cargo build --release -p ec-cli

# 查看当前网卡与 Clash TUN 隔离诊断
./target/release/ec-connect --diagnose

# 打印 Clash Verge Rev 全局扩展脚本
./target/release/ec-connect --print-clash-script

# 交互式登录并启动本地代理（SOCKS5 :1080 / HTTP :1081）
./target/release/ec-connect --server vpn.example.edu.cn
```

## 发布新版本并触发客户端热更新

本仓库已配置 GitHub Actions 自动化发布流水线（[release.yml](.github/workflows/release.yml)）。发布新版本只需：

1. 同步更新 `Cargo.toml`、`apps/desktop/package.json`、`apps/desktop/src-tauri/tauri.conf.json` 中的版本号（例如 `0.1.1`）；
2. 提交并推送对应 Tag：

```bash
git tag v0.1.1
git push origin v0.1.1
```

GitHub Actions 会自动在 macOS (ARM64/x64)、Windows (x64) 和 Linux (x64) 上构建安装包、使用仓库 Secrets 中的 `TAURI_SIGNING_PRIVATE_KEY` 对热更新包签名，并生成 `latest.json` 上传至 GitHub Release；所有已安装的桌面端即可在应用内自动检测并一键热更新。

## 免责声明

本项目为个人学习研究用途的第三方非商用实现，与深信服公司无关。请遵守所在网络的使用规定，所有账号凭据仅保存在本机。

## 许可证

本项目采用 [PolyForm Noncommercial License 1.0.0](LICENSE)（`PolyForm-Noncommercial-1.0.0`）许可协议：

- **允许**：个人使用、学习研究、教学与非营利组织场景下的自由使用、修改与分发。
- **禁止商用**：严禁任何形式的商业用途（包括但不限于售卖、收费打包分发、商业服务/SaaS 集成或商业企业内部使用）。如需商业授权，请先联系作者。
- **保留声明**：分发或基于本项目修改时，必须附带 [LICENSE](LICENSE) 与 [NOTICE](NOTICE) 中的版权声明：
  `Required Notice: Copyright (c) 2026 EasyConnect Desk Contributors (https://github.com/ZhouJunquanaaa/easyconnect-desk)`
