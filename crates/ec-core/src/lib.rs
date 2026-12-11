pub mod account_book;
pub mod coexist;
pub mod config;
pub mod dialer;
pub mod error;
pub mod protocol;
pub mod proxy;
pub mod resolve;
pub mod stack;
pub mod underlay;

use crate::coexist::clash_verge::{build_clash_verge_integration, ClashVergeIntegration};
use crate::coexist::pac::{SysProxyManager, SysProxySnapshot};
use crate::coexist::ssh_config::SshConfigManager;
use crate::config::Config;
use crate::dialer::SplitDialer;
use crate::error::{EcError, Result};
use crate::protocol::auth::{ChallengeHandler, FailingChallengeHandler};
use crate::protocol::l3_tunnel::{L3Receiver, L3Sender};
use crate::protocol::resources::{DomainResourceIndex, IpResource, IpResourceIndex};
use crate::protocol::EasyConnectSession;
use crate::proxy::forward::{serve_tcp_forward, serve_udp_forward};
use crate::proxy::http::serve_http_proxy;
use crate::proxy::keepalive::spawn_tunnel_keepalive;
use crate::proxy::socks5::{serve_socks5, SocksAuth};
use crate::resolve::TunnelResolver;
use crate::stack::{StackStats, StatsSnapshot, VpnStack};
use crate::underlay::{inspect_network_environment, NetworkDiagnostics, UnderlayDialer};
use chrono::Local;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch, Mutex as AsyncMutex};
use tracing::{error, info, warn};

const MAX_LOG_ENTRIES: usize = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    Stopped,
    Starting,
    Running,
    Reconnecting,
    Error,
}

impl EngineState {
    pub fn label_zh(self) -> &'static str {
        match self {
            EngineState::Stopped => "未连接",
            EngineState::Starting => "连接中…",
            EngineState::Running => "已连接",
            EngineState::Reconnecting => "重连中…",
            EngineState::Error => "连接失败",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourceSummary {
    pub dns_servers: Vec<String>,
    pub domain_rules: Vec<String>,
    pub ip_rules_count: usize,
    pub ip_rules_preview: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatus {
    pub state: EngineState,
    pub state_text: String,
    pub server: String,
    pub username: String,
    pub client_ip: Option<String>,
    pub socks_addr: Option<String>,
    pub http_addr: Option<String>,
    pub started_at: Option<i64>,
    pub last_error: Option<String>,
    pub stats: StatsSnapshot,
    pub diagnostics: NetworkDiagnostics,
    pub sys_proxy: SysProxySnapshot,
    pub ssh_rule: String,
    pub resources: ResourceSummary,
}

/// Shared ring-buffer log collector + live broadcast stream for the Desktop UI.
pub struct LogHub {
    entries: Mutex<VecDeque<LogEntry>>,
    tx: broadcast::Sender<LogEntry>,
}

impl Default for LogHub {
    fn default() -> Self {
        Self::new()
    }
}

impl LogHub {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            entries: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            tx,
        }
    }

    pub fn push(&self, level: &str, message: String) {
        let entry = LogEntry {
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            message,
        };
        {
            let mut g = self.entries.lock();
            if g.len() >= MAX_LOG_ENTRIES {
                g.pop_front();
            }
            g.push_back(entry.clone());
        }
        let _ = self.tx.send(entry);
    }

    pub fn recent(&self, limit: usize) -> Vec<LogEntry> {
        let g = self.entries.lock();
        let n = limit.min(g.len());
        g.iter().skip(g.len() - n).cloned().collect()
    }

    pub fn clear(&self) {
        self.entries.lock().clear();
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.tx.subscribe()
    }
}

/// `tracing` layer that mirrors all `ec_core` / app log events into `LogHub`.
pub struct LogHubLayer {
    hub: Arc<LogHub>,
}

impl LogHubLayer {
    pub fn new(hub: Arc<LogHub>) -> Self {
        Self { hub }
    }
}

struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        } else if !self.0.is_empty() {
            self.0.push_str(&format!(" {}={value:?}", field.name()));
        } else {
            self.0 = format!("{}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0 = value.to_string();
        } else if !self.0.is_empty() {
            self.0.push_str(&format!(" {}={value}", field.name()));
        } else {
            self.0 = format!("{}={value}", field.name());
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogHubLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let level = event.metadata().level();
        if *level > tracing::Level::INFO {
            return;
        }
        let mut visitor = MessageVisitor(String::new());
        event.record(&mut visitor);
        if !visitor.0.is_empty() {
            self.hub.push(level.as_str(), visitor.0);
        }
    }
}

struct ActiveSessionHandle {
    shutdown_tx: watch::Sender<bool>,
    supervisor_handle: tokio::task::JoinHandle<()>,
}

struct EngineMutable {
    state: EngineState,
    config: Config,
    client_ip: Option<Ipv4Addr>,
    started_at: Option<i64>,
    last_error: Option<String>,
    stats: Option<Arc<StackStats>>,
    underlay: Option<Arc<UnderlayDialer>>,
    resources: ResourceSummary,
}

/// High-level in-process VPN engine shared by both the Tauri v2 Desktop App and `ec-cli`.
pub struct VpnEngine {
    inner: Arc<RwLock<EngineMutable>>,
    action_lock: AsyncMutex<()>,
    active: AsyncMutex<Option<ActiveSessionHandle>>,
    pub sys_proxy: Arc<SysProxyManager>,
    pub ssh_config: Arc<SshConfigManager>,
    pub logs: Arc<LogHub>,
    status_tx: broadcast::Sender<EngineStatus>,
    manage_coexist: bool,
}

impl VpnEngine {
    pub fn new(initial_config: Config, logs: Arc<LogHub>, manage_coexist: bool) -> Arc<Self> {
        let (status_tx, _) = broadcast::channel(64);
        Arc::new(Self {
            inner: Arc::new(RwLock::new(EngineMutable {
                state: EngineState::Stopped,
                config: initial_config,
                client_ip: None,
                started_at: None,
                last_error: None,
                stats: None,
                underlay: None,
                resources: ResourceSummary::default(),
            })),
            action_lock: AsyncMutex::new(()),
            active: AsyncMutex::new(None),
            sys_proxy: Arc::new(SysProxyManager::new()),
            ssh_config: Arc::new(SshConfigManager::new()),
            logs,
            status_tx,
            manage_coexist,
        })
    }

    pub fn subscribe_status(&self) -> broadcast::Receiver<EngineStatus> {
        self.status_tx.subscribe()
    }

    pub fn config(&self) -> Config {
        self.inner.read().config.clone()
    }

    pub fn update_config(&self, cfg: Config) {
        self.inner.write().config = cfg;
        self.emit_status();
    }

    pub fn status(&self) -> EngineStatus {
        let g = self.inner.read();
        let diagnostics = g
            .underlay
            .as_ref()
            .map(|u| u.diagnostics())
            .unwrap_or_else(|| inspect_network_environment(g.config.bypass_clash_fake_ip));

        EngineStatus {
            state: g.state,
            state_text: g.state.label_zh().to_string(),
            server: g.config.server_host_port(),
            username: g.config.username.clone(),
            client_ip: g.client_ip.map(|ip| ip.to_string()),
            socks_addr: g.config.effective_socks_addr(),
            http_addr: g.config.effective_http_addr(),
            started_at: g.started_at,
            last_error: g.last_error.clone(),
            stats: g
                .stats
                .as_ref()
                .map(|s| s.snapshot())
                .unwrap_or_default(),
            diagnostics,
            sys_proxy: self.sys_proxy.snapshot(),
            ssh_rule: self.ssh_config.state().to_string(),
            resources: g.resources.clone(),
        }
    }

    pub fn clash_verge_integration(&self) -> ClashVergeIntegration {
        let g = self.inner.read();
        build_clash_verge_integration(&g.config, &g.resources.domain_rules)
    }

    fn effective_pac_domains(&self) -> Vec<String> {
        let g = self.inner.read();
        let mut domains = g.config.custom_proxy_domain.clone();
        for d in &g.resources.domain_rules {
            if !domains.contains(d) {
                domains.push(d.clone());
            }
        }
        domains
    }

    pub fn toggle_sys_proxy(self: &Arc<Self>, enable: bool) {
        let cfg = self.config();
        let running = self.inner.read().state == EngineState::Running;
        if !enable {
            self.sys_proxy.restore();
        } else if running {
            let http_addr = cfg
                .effective_http_addr()
                .unwrap_or_else(|| "127.0.0.1:1081".into());
            let socks_addr = cfg
                .effective_socks_addr()
                .unwrap_or_else(|| "127.0.0.1:1080".into());
            let domains = self.effective_pac_domains();
            self.sys_proxy.apply(&http_addr, &socks_addr, &domains);
        }
        self.emit_status();
    }

    pub fn toggle_ssh_config(self: &Arc<Self>, enable: bool) {
        let cfg = self.config();
        let running = self.inner.read().state == EngineState::Running;
        if !enable {
            self.ssh_config.remove();
        } else if running {
            if let Some(socks_addr) = cfg.effective_socks_addr() {
                self.ssh_config.apply(&socks_addr);
            }
        }
        self.emit_status();
    }

    /// Connect to EasyConnect VPN in-process (zero TUN device, physical NIC underlay binding).
    pub async fn start(
        self: &Arc<Self>,
        cfg: Config,
        challenge_handler: Option<Arc<dyn ChallengeHandler>>,
    ) -> Result<()> {
        let _guard = self.action_lock.lock().await;
        cfg.validate_credentials()?;

        if self.active.lock().await.is_some() {
            return Ok(());
        }

        if self.manage_coexist {
            let _ = self.sys_proxy.ensure_pac_server().await;
        }

        {
            let mut g = self.inner.write();
            g.config = cfg.clone();
            g.state = EngineState::Starting;
            g.client_ip = None;
            g.started_at = None;
            g.last_error = None;
            g.stats = None;
            g.resources = ResourceSummary::default();
        }
        self.emit_status();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handler: Arc<dyn ChallengeHandler> =
            challenge_handler.unwrap_or_else(|| Arc::new(FailingChallengeHandler));

        let established = match self.establish_once(&cfg, handler.as_ref(), shutdown_rx.clone()).await {
            Ok(v) => v,
            Err(e) => {
                error!(error = %e, "VPN connection setup failed");
                {
                    let mut g = self.inner.write();
                    g.state = EngineState::Error;
                    g.last_error = Some(e.to_string());
                }
                self.emit_status();
                return Err(e);
            }
        };

        let engine = self.clone();
        let cfg_clone = cfg.clone();
        let supervisor_handle = tokio::spawn(async move {
            engine
                .supervise_session(cfg_clone, handler, established, shutdown_rx)
                .await;
        });

        *self.active.lock().await = Some(ActiveSessionHandle {
            shutdown_tx,
            supervisor_handle,
        });
        Ok(())
    }

    pub async fn stop(self: &Arc<Self>) {
        let _guard = self.action_lock.lock().await;
        self.stop_unlocked().await;
    }

    pub async fn restart(
        self: &Arc<Self>,
        cfg: Config,
        challenge_handler: Option<Arc<dyn ChallengeHandler>>,
    ) -> Result<()> {
        {
            let _guard = self.action_lock.lock().await;
            self.stop_unlocked().await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        self.start(cfg, challenge_handler).await
    }

    pub async fn shutdown_all(self: &Arc<Self>) {
        self.stop().await;
        if self.manage_coexist {
            self.sys_proxy.shutdown();
            self.ssh_config.remove();
        }
    }

    async fn stop_unlocked(self: &Arc<Self>) {
        let handle = self.active.lock().await.take();
        if let Some(h) = handle {
            info!("stopping EasyConnect session...");
            let _ = h.shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(5), h.supervisor_handle).await;
        }
        if self.manage_coexist {
            self.sys_proxy.restore();
            self.ssh_config.remove();
        }
        {
            let mut g = self.inner.write();
            g.state = EngineState::Stopped;
            g.client_ip = None;
            g.started_at = None;
            g.stats = None;
        }
        self.emit_status();
    }

    async fn establish_once(
        self: &Arc<Self>,
        cfg: &Config,
        challenge_handler: &dyn ChallengeHandler,
        parent_shutdown: watch::Receiver<bool>,
    ) -> Result<RunningSession> {
        let underlay = Arc::new(UnderlayDialer::new(
            Some(cfg.bind_interface.clone()),
            cfg.auto_detect_interface,
            cfg.bypass_clash_fake_ip,
            Some(cfg.local_dns_server.clone()),
        )?);
        {
            self.inner.write().underlay = Some(underlay.clone());
        }

        let diag = underlay.diagnostics();
        if diag.clash_tun_detected {
            info!(
                clash_tun = ?diag.clash_tun_interface,
                physical_nic = ?diag.selected_physical_interface,
                "Clash Verge TUN detected — underlay bound to physical NIC (zero conflict)"
            );
        }

        let session = EasyConnectSession::setup(cfg, underlay.clone(), challenge_handler).await?;
        let client_ip = session.client_ip;

        let mut l3_sender = L3Sender::connect(session.l3_params.clone()).await?;
        let mut l3_receiver = L3Receiver::connect(session.l3_params.clone()).await?;

        let (inner_shutdown_tx, inner_shutdown_rx) = watch::channel(false);
        session.spawn_session_keepalive(inner_shutdown_rx.clone());

        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(512);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(512);
        let stack = VpnStack::start(client_ip, inbound_rx, outbound_tx, inner_shutdown_rx.clone());

        let (fatal_tx, fatal_rx) = mpsc::channel::<EcError>(4);

        let mut sd_send = inner_shutdown_rx.clone();
        let fatal_tx_send = fatal_tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sd_send.changed() => {
                        if *sd_send.borrow() { break; }
                    }
                    maybe_pkt = outbound_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break };
                        if let Err(e) = l3_sender.send_packet(&pkt).await {
                            let _ = fatal_tx_send.send(e).await;
                            break;
                        }
                    }
                }
            }
        });

        let mut sd_recv = inner_shutdown_rx.clone();
        let fatal_tx_recv = fatal_tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sd_recv.changed() => {
                        if *sd_recv.borrow() { break; }
                    }
                    res = l3_receiver.recv_packet() => {
                        match res {
                            Ok(pkt) => {
                                if inbound_tx.send(pkt).await.is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                let _ = fatal_tx_recv.send(e).await;
                                break;
                            }
                        }
                    }
                }
            }
        });

        let remote_dns = if cfg.disable_remote_dns {
            None
        } else if cfg.remote_dns_server.eq_ignore_ascii_case("auto") {
            session.resources.primary_dns()
        } else {
            cfg.remote_dns_server.parse::<Ipv4Addr>().ok()
        };

        let secondary_dns = if cfg.secondary_dns_server.eq_ignore_ascii_case("auto") {
            Some(
                session
                    .resources
                    .secondary_dns()
                    .unwrap_or(Ipv4Addr::new(114, 114, 114, 114)),
            )
        } else {
            cfg.secondary_dns_server.parse::<Ipv4Addr>().ok()
        };

        let domain_index = Arc::new(DomainResourceIndex::new(
            session.resources.domain_resources.clone(),
        ));
        let ip_index = Arc::new(IpResourceIndex::new(session.resources.ip_resources.clone()));
        let has_ip_whitelist = !cfg.disable_server_config;

        let resolver = Arc::new(TunnelResolver::new(
            stack.clone(),
            remote_dns,
            secondary_dns,
            cfg.dns_ttl,
            domain_index.clone(),
            session.resources.dns_resources.clone(),
        ));
        for custom in &cfg.custom_dns {
            if let Ok(ip) = custom.ip.parse() {
                resolver.set_permanent_dns(&custom.host_name, ip);
            }
        }

        let dialer = Arc::new(SplitDialer::new(
            stack.clone(),
            resolver.clone(),
            ip_index,
            has_ip_whitelist,
            cfg.proxy_all,
            &cfg.dial_direct_proxy,
        ));

        if !cfg.socks_bind.trim().is_empty() {
            let bind = cfg.socks_bind.clone();
            let d = dialer.clone();
            let auth = SocksAuth {
                username: cfg.socks_user.clone(),
                password: cfg.socks_passwd.clone(),
            };
            let sd = inner_shutdown_rx.clone();
            let ftx = fatal_tx.clone();
            tokio::spawn(async move {
                if let Err(e) = serve_socks5(bind, d, auth, sd).await {
                    let _ = ftx.send(e).await;
                }
            });
        }

        if !cfg.http_bind.trim().is_empty() {
            let bind = cfg.http_bind.clone();
            let d = dialer.clone();
            let sd = inner_shutdown_rx.clone();
            let ftx = fatal_tx.clone();
            tokio::spawn(async move {
                if let Err(e) = serve_http_proxy(bind, d, sd).await {
                    let _ = ftx.send(e).await;
                }
            });
        }

        if !cfg.dns_server_bind.trim().is_empty() {
            let bind = cfg.dns_server_bind.clone();
            let r = resolver.clone();
            let sd = inner_shutdown_rx.clone();
            tokio::spawn(async move {
                if let Err(e) = r.serve_local_dns(bind, sd).await {
                    warn!(error = %e, "local DNS server stopped");
                }
            });
        }

        for pf in &cfg.port_forwarding {
            let st = stack.clone();
            let bind = pf.bind_address.clone();
            let remote = pf.remote_address.clone();
            let sd = inner_shutdown_rx.clone();
            match pf.network_type.as_str() {
                "tcp" => {
                    tokio::spawn(async move {
                        if let Err(e) = serve_tcp_forward(st, bind, remote, sd).await {
                            warn!(error = %e, "TCP port forward exited");
                        }
                    });
                }
                "udp" => {
                    tokio::spawn(async move {
                        if let Err(e) = serve_udp_forward(st, bind, remote, sd).await {
                            warn!(error = %e, "UDP port forward exited");
                        }
                    });
                }
                _ => {}
            }
        }

        if !cfg.disable_keep_alive {
            spawn_tunnel_keepalive(
                resolver.clone(),
                dialer.clone(),
                cfg.keep_alive_url.clone(),
                inner_shutdown_rx.clone(),
            );
        }

        let resources_summary = ResourceSummary {
            dns_servers: session
                .resources
                .dns_servers
                .iter()
                .map(|ip| ip.to_string())
                .collect(),
            domain_rules: domain_index.all_domains(),
            ip_rules_count: session.resources.ip_resources.len(),
            ip_rules_preview: session
                .resources
                .ip_resources
                .iter()
                .take(40)
                .map(format_ip_rule)
                .collect(),
        };

        {
            let mut g = self.inner.write();
            g.state = EngineState::Running;
            g.client_ip = Some(client_ip);
            g.started_at = Some(chrono::Utc::now().timestamp());
            g.last_error = None;
            g.stats = Some(stack.stats());
            g.resources = resources_summary;
        }

        if self.manage_coexist {
            if cfg.enable_system_pac {
                let http_addr = cfg
                    .effective_http_addr()
                    .unwrap_or_else(|| "127.0.0.1:1081".into());
                let socks_addr = cfg
                    .effective_socks_addr()
                    .unwrap_or_else(|| "127.0.0.1:1080".into());
                let pac_domains = self.effective_pac_domains();
                self.sys_proxy.apply(&http_addr, &socks_addr, &pac_domains);
            }
            if cfg.enable_ssh_config {
                if let Some(socks_addr) = cfg.effective_socks_addr() {
                    self.ssh_config.apply(&socks_addr);
                }
            }
        }

        self.emit_status();
        let _ = parent_shutdown;

        Ok(RunningSession {
            _session: session,
            inner_shutdown_tx,
            fatal_rx,
        })
    }

    async fn supervise_session(
        self: Arc<Self>,
        cfg: Config,
        handler: Arc<dyn ChallengeHandler>,
        mut current: RunningSession,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut backoff = Duration::from_secs(3);

        loop {
            let reason = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        let _ = current.inner_shutdown_tx.send(true);
                        return;
                    }
                    continue;
                }
                maybe_err = current.fatal_rx.recv() => {
                    match maybe_err {
                        Some(err) => err,
                        None => return,
                    }
                }
            };

            let _ = current.inner_shutdown_tx.send(true);
            drop(current);

            if *shutdown_rx.borrow() {
                return;
            }

            if !cfg.auto_reconnect {
                error!(error = %reason, "VPN session terminated");
                if self.manage_coexist {
                    self.sys_proxy.restore();
                    self.ssh_config.remove();
                }
                {
                    let mut g = self.inner.write();
                    g.state = EngineState::Error;
                    g.last_error = Some(reason.to_string());
                    g.client_ip = None;
                    g.stats = None;
                }
                self.emit_status();
                return;
            }

            warn!(error = %reason, retry_in_secs = backoff.as_secs(), "VPN tunnel interrupted, auto-reconnecting...");
            {
                let mut g = self.inner.write();
                g.state = EngineState::Reconnecting;
                g.last_error = Some(format!("{reason}（正在自动重连…）"));
            }
            self.emit_status();

            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(backoff) => {}
            }

            loop {
                if *shutdown_rx.borrow() {
                    return;
                }
                match self
                    .establish_once(&cfg, handler.as_ref(), shutdown_rx.clone())
                    .await
                {
                    Ok(next) => {
                        info!("VPN auto-reconnect succeeded");
                        backoff = Duration::from_secs(3);
                        current = next;
                        break;
                    }
                    Err(err) => {
                        if matches!(err, EcError::Auth(_) | EcError::ChallengeRequired { .. }) {
                            error!(error = %err, "auto-reconnect halted due to authentication error");
                            if self.manage_coexist {
                                self.sys_proxy.restore();
                                self.ssh_config.remove();
                            }
                            let mut g = self.inner.write();
                            g.state = EngineState::Error;
                            g.last_error = Some(err.to_string());
                            drop(g);
                            self.emit_status();
                            return;
                        }
                        warn!(error = %err, "reconnect retry failed, backing off");
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                        tokio::select! {
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() { return; }
                            }
                            _ = tokio::time::sleep(backoff) => {}
                        }
                    }
                }
            }
        }
    }

    fn emit_status(&self) {
        let _ = self.status_tx.send(self.status());
    }
}

struct RunningSession {
    _session: EasyConnectSession,
    inner_shutdown_tx: watch::Sender<bool>,
    fatal_rx: mpsc::Receiver<EcError>,
}

fn format_ip_rule(r: &IpResource) -> String {
    let ip_part = if r.ip_min == r.ip_max {
        r.ip_min.to_string()
    } else {
        format!("{} ~ {}", r.ip_min, r.ip_max)
    };
    let port_part = if r.port_min == 1 && r.port_max == 65535 {
        "*".to_string()
    } else if r.port_min == r.port_max {
        r.port_min.to_string()
    } else {
        format!("{}-{}", r.port_min, r.port_max)
    };
    format!("{ip_part}:{port_part} ({:?})", r.protocol)
}
