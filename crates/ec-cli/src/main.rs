use anyhow::Result;
use async_trait::async_trait;
use clap::Parser;
use ec_core::coexist::clash_verge::build_clash_verge_integration;
use ec_core::config::{Config, CustomDnsEntry, PortForwardingRule};
use ec_core::error::{ChallengeKind, EcError, Result as EcResult};
use ec_core::protocol::auth::ChallengeHandler;
use ec_core::underlay::inspect_network_environment;
use ec_core::{LogHub, LogHubLayer, VpnEngine};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{error, info};
use tracing_subscriber::prelude::*;

#[derive(Parser, Debug)]
#[command(
    name = "ec-connect",
    version,
    about = "EasyConnect VPN 第三方非商用客户端（纯 Rust 用户态协议栈，零虚拟网卡，完美兼容 Clash Verge TUN）"
)]
struct Cli {
    /// 配置文件路径（默认自动加载 ~/.config/easyconnect-desk/config.toml）
    #[arg(short, long, env = "EC_DESK_CONFIG")]
    config: Option<PathBuf>,

    /// EasyConnect 服务端地址（例如 vpn.example.edu.cn）
    #[arg(long, env = "EC_DESK_SERVER_ADDRESS")]
    server: Option<String>,

    /// EasyConnect 服务端端口
    #[arg(long, env = "EC_DESK_SERVER_PORT")]
    port: Option<u16>,

    /// 登录账号
    #[arg(short, long, env = "EC_DESK_USERNAME")]
    username: Option<String>,

    /// 登录密码
    #[arg(short, long, env = "EC_DESK_PASSWORD")]
    password: Option<String>,

    /// TOTP 密钥（自动计算动态令牌）
    #[arg(long, env = "EC_DESK_TOTP_SECRET")]
    totp_secret: Option<String>,

    /// 使用抓包捕获的 TWFID 免密登录
    #[arg(long, env = "EC_DESK_TWF_ID")]
    twf_id: Option<String>,

    /// 本地 SOCKS5 代理监听地址（留空禁用）
    #[arg(long, env = "EC_DESK_SOCKS_BIND")]
    socks_bind: Option<String>,

    /// 本地 HTTP 代理监听地址（留空禁用）
    #[arg(long, env = "EC_DESK_HTTP_BIND")]
    http_bind: Option<String>,

    /// 非内网流量转发代理（如 http://127.0.0.1:7897）
    #[arg(long, env = "EC_DESK_DIAL_DIRECT_PROXY")]
    dial_direct_proxy: Option<String>,

    /// 强制绑定底层的物理网卡名（如 en0；默认自动跳过 Clash TUN 选择物理网卡）
    #[arg(long, env = "EC_DESK_BIND_INTERFACE")]
    bind_interface: Option<String>,

    /// 用于绕过 Clash Fake-IP 解析 VPN 网关的上游 DNS（如 223.5.5.5）
    #[arg(long, env = "EC_DESK_LOCAL_DNS_SERVER")]
    local_dns_server: Option<String>,

    /// TCP 端口转发，格式：127.0.0.1:2222-172.16.1.10:22（可重复）
    #[arg(long = "tcp-forward")]
    tcp_forward: Vec<String>,

    /// UDP 端口转发，格式：127.0.0.1:1053-10.0.0.1:53（可重复）
    #[arg(long = "udp-forward")]
    udp_forward: Vec<String>,

    /// 自定义 DNS 记录，格式：intranet.example.edu.cn:10.1.2.3（可重复）
    #[arg(long = "custom-dns")]
    custom_dns: Vec<String>,

    /// 强制走 VPN 代理的域名（可重复）
    #[arg(long = "proxy-domain")]
    proxy_domain: Vec<String>,

    /// 启动时自动启用系统 PAC 代理分流
    #[arg(long, default_value_t = false)]
    sys_proxy: bool,

    /// 启动时自动写入 ~/.ssh/config 内网分流块（macOS）
    #[arg(long, default_value_t = false)]
    ssh_config: bool,

    /// 仅打印当前网卡环境与 Clash Verge TUN 抗冲突诊断并退出
    #[arg(long, default_value_t = false)]
    diagnose: bool,

    /// 打印 Clash Verge Rev 全局扩展脚本（JS）并退出
    #[arg(long, default_value_t = false)]
    print_clash_script: bool,

    /// 输出详细调试日志
    #[arg(short, long, default_value_t = false)]
    debug: bool,
}

struct CliChallengeHandler;

#[async_trait]
impl ChallengeHandler for CliChallengeHandler {
    async fn handle_challenge(
        &self,
        kind: ChallengeKind,
        message: &str,
        captcha_image: Option<&[u8]>,
    ) -> EcResult<String> {
        if let Some(img) = captcha_image {
            let path = std::env::temp_dir().join("ec-desk-captcha.png");
            std::fs::write(&path, img)?;
            eprintln!("验证码图片已保存到: {}", path.display());
        }
        eprint!("[{kind}] {message}: ");
        io::stderr().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            return Err(EcError::Auth("验证码不能为空".into()));
        }
        Ok(trimmed)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let log_hub = Arc::new(LogHub::new());
    let filter = if cli.debug {
        "ec_core=debug,ec_cli=debug"
    } else {
        "ec_core=info,ec_cli=info"
    };
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(filter))
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .with(LogHubLayer::new(log_hub.clone()))
        .init();

    let mut cfg = match &cli.config {
        Some(path) => Config::load_from_path(path)?,
        None => Config::load_default_or_new(),
    };

    if let Some(v) = cli.server {
        cfg.server_address = v;
    }
    if let Some(v) = cli.port {
        cfg.server_port = v;
    }
    if let Some(v) = cli.username {
        cfg.username = v;
    }
    if let Some(v) = cli.password {
        cfg.password = v;
    }
    if let Some(v) = cli.totp_secret {
        cfg.totp_secret = v;
    }
    if let Some(v) = cli.twf_id {
        cfg.twf_id = v;
    }
    if let Some(v) = cli.socks_bind {
        cfg.socks_bind = v;
    }
    if let Some(v) = cli.http_bind {
        cfg.http_bind = v;
    }
    if let Some(v) = cli.dial_direct_proxy {
        cfg.dial_direct_proxy = v;
    }
    if let Some(v) = cli.bind_interface {
        cfg.bind_interface = v;
    }
    if let Some(v) = cli.local_dns_server {
        cfg.local_dns_server = v;
    }
    for rule in cli.tcp_forward {
        if let Some((bind, remote)) = rule.split_once('-') {
            cfg.port_forwarding.push(PortForwardingRule {
                network_type: "tcp".into(),
                bind_address: bind.to_string(),
                remote_address: remote.to_string(),
            });
        }
    }
    for rule in cli.udp_forward {
        if let Some((bind, remote)) = rule.split_once('-') {
            cfg.port_forwarding.push(PortForwardingRule {
                network_type: "udp".into(),
                bind_address: bind.to_string(),
                remote_address: remote.to_string(),
            });
        }
    }
    for entry in cli.custom_dns {
        if let Some((h, ip)) = entry.split_once(':') {
            cfg.custom_dns.push(CustomDnsEntry {
                host_name: h.to_string(),
                ip: ip.to_string(),
            });
        }
    }
    for d in cli.proxy_domain {
        cfg.custom_proxy_domain.push(d);
    }

    cfg.enable_system_pac = cli.sys_proxy;
    cfg.enable_ssh_config = cli.ssh_config;

    if cli.diagnose {
        let diag = inspect_network_environment(cfg.bypass_clash_fake_ip);
        println!("{}", serde_json::to_string_pretty(&diag)?);
        return Ok(());
    }

    if cli.print_clash_script {
        let info = build_clash_verge_integration(&cfg, &[]);
        println!("{}", info.extend_script_js);
        return Ok(());
    }

    if !cfg.has_credentials() && io::stdin().is_terminal() {
        println!("首次运行：尚未配置 EasyConnect 凭据");
        if cfg.server_address.trim().is_empty() {
            print!("VPN 网关地址（例如 vpn.example.edu.cn）: ");
            io::stdout().flush()?;
            let mut s = String::new();
            io::stdin().read_line(&mut s)?;
            cfg.server_address = s.trim().to_string();
        }
        if cfg.username.trim().is_empty() {
            print!("账号: ");
            io::stdout().flush()?;
            let mut u = String::new();
            io::stdin().read_line(&mut u)?;
            cfg.username = u.trim().to_string();
        }
        if cfg.password.is_empty() {
            cfg.password = rpassword::prompt_password("密码（输入不回显）: ")?;
        }
        if cfg.has_credentials() {
            match cfg.save_default() {
                Ok(p) => println!("凭据已保存到 {}（权限 600）", p.display()),
                Err(e) => eprintln!("保存凭据失败: {e}"),
            }
        }
    }

    let manage_coexist = cli.sys_proxy || cli.ssh_config;
    let engine = VpnEngine::new(cfg.clone(), log_hub, manage_coexist);

    info!("Start EasyConnect Desk CLI v{}", env!("CARGO_PKG_VERSION"));
    if let Err(e) = engine.start(cfg, Some(Arc::new(CliChallengeHandler))).await {
        error!("连接失败: {e}");
        engine.shutdown_all().await;
        std::process::exit(1);
    }

    let status = engine.status();
    info!(
        client_ip = ?status.client_ip,
        socks = ?status.socks_addr,
        http = ?status.http_addr,
        physical_nic = ?status.diagnostics.selected_physical_interface,
        clash_tun = status.diagnostics.clash_tun_detected,
        "EasyConnect Desk 已就绪（纯用户态协议栈，未创建虚拟网卡）"
    );

    wait_for_shutdown_signal().await;
    info!("正在优雅关闭 EasyConnect Desk…");
    engine.shutdown_all().await;
    info!("已安全退出，Bye~");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut sighup = signal(SignalKind::hangup()).expect("SIGHUP handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
            _ = sighup.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
