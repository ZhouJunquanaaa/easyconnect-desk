pub mod auth;
pub mod l3_tunnel;
pub mod resources;
pub mod sangfor_tls;

use crate::config::Config;
use crate::error::Result;
use crate::protocol::auth::{authenticate, update_session, AuthCredentials, ChallengeHandler, PortalHttpClient};
use crate::protocol::l3_tunnel::{request_client_ip, L3SessionParams};
use crate::protocol::resources::{parse_line_list_from_config, parse_server_resources, ServerResources};
use crate::protocol::sangfor_tls::SangforTlsStream;
use crate::underlay::UnderlayDialer;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tracing::{debug, info, warn};

/// Authenticated EasyConnect session ready to drive the userspace `smoltcp` TCP/IP stack.
pub struct EasyConnectSession {
    pub host: String,
    pub port: u16,
    pub twf_id: String,
    pub client_ip: Ipv4Addr,
    pub resources: ServerResources,
    pub l3_params: L3SessionParams,
    /// Must remain open for the lifetime of the session so Sangfor keeps L3 streams valid.
    _request_ip_conn: SangforTlsStream<TcpStream>,
    underlay: Arc<UnderlayDialer>,
}

impl EasyConnectSession {
    /// Complete the full EasyConnect handshake:
    /// 1. Authenticate (`TWFID` via password/TOTP/SMS/captcha or pre-captured `twf_id`)
    /// 2. Optional multi-line latency probe (`/por/conf.csp`)
    /// 3. Acquire 48-byte ECAgent token (via TLS ServerHello SessionID)
    /// 4. Fetch & parse server resources (`/por/rclist.csp`) + apply private subnet defaults
    /// 5. Request VPN virtual IPv4 address (`RequestIP` over custom TLS 1.1 `L3IP`)
    pub async fn setup(
        cfg: &Config,
        underlay: Arc<UnderlayDialer>,
        challenge_handler: &dyn ChallengeHandler,
    ) -> Result<Self> {
        let mut host = cfg.server_address.trim().to_string();
        let mut port = cfg.server_port;
        let mut http = PortalHttpClient::new(underlay.clone(), host.clone(), port);

        let mut twf_id = if !cfg.twf_id.trim().is_empty() {
            info!("using provided TWFID for sessionless login");
            cfg.twf_id.trim().to_string()
        } else {
            authenticate(
                &http,
                &AuthCredentials {
                    username: &cfg.username,
                    password: &cfg.password,
                    totp_secret: &cfg.totp_secret,
                },
                challenge_handler,
            )
            .await?
        };

        // Optional multi-line probe (at most once)
        if !cfg.disable_multi_line && cfg.twf_id.trim().is_empty() {
            match http.get("/por/conf.csp", Some(&twf_id), None).await {
                Ok(conf_resp) => {
                    let conf_str = String::from_utf8_lossy(&conf_resp.body);
                    if let Ok(lines) = parse_line_list_from_config(&conf_str) {
                        info!(?lines, "multi-line candidates found");
                        if let Some((best_host, best_port)) =
                            find_best_line(&lines, &underlay).await
                        {
                            info!(line = %format!("{best_host}:{best_port}"), "best multi-line selected");
                            if best_host != host || best_port != port {
                                host = best_host;
                                port = best_port;
                                http = PortalHttpClient::new(underlay.clone(), host.clone(), port);
                                twf_id = authenticate(
                                    &http,
                                    &AuthCredentials {
                                        username: &cfg.username,
                                        password: &cfg.password,
                                        totp_secret: &cfg.totp_secret,
                                    },
                                    challenge_handler,
                                )
                                .await?;
                            }
                        }
                    }
                }
                Err(e) => debug!(error = %e, "conf.csp multi-line probe skipped"),
            }
        }

        // Acquire 48-byte binary tunnel token
        let token = http.request_ec_agent_token(&twf_id).await?;
        let after_token = Instant::now();

        // Fetch server resources
        let mut resources = if !cfg.disable_server_config {
            match http.get("/por/rclist.csp", Some(&twf_id), None).await {
                Ok(rc_resp) => {
                    let xml = String::from_utf8_lossy(&rc_resp.body);
                    match parse_server_resources(&xml, !cfg.skip_domain_resource) {
                        Ok(r) => r,
                        Err(e) => {
                            warn!(error = %e, "failed to parse server resources, using defaults");
                            ServerResources::default()
                        }
                    }
                }
                Err(e) => {
                    warn!(error = %e, "failed to request /por/rclist.csp");
                    ServerResources::default()
                }
            }
        } else {
            ServerResources::default()
        };

        if !cfg.disable_private_subnets {
            resources.apply_default_private_subnets();
        }
        resources.add_custom_proxy_domains(&cfg.custom_proxy_domain);

        // Sangfor may reject RequestIP if sent less than 1 second after token exchange
        let elapsed = after_token.elapsed();
        if elapsed < Duration::from_secs(1) {
            tokio::time::sleep(Duration::from_secs(1) - elapsed).await;
        }

        let (client_ip, ip_reverse, request_ip_conn) =
            request_client_ip(underlay.clone(), &host, port, token).await?;

        let l3_params = L3SessionParams {
            host: host.clone(),
            port,
            token,
            client_ip,
            ip_reverse,
            underlay: underlay.clone(),
        };

        Ok(Self {
            host,
            port,
            twf_id,
            client_ip,
            resources,
            l3_params,
            _request_ip_conn: request_ip_conn,
            underlay,
        })
    }

    /// Spawn periodic `/por/update_session.csp` keepalive until `shutdown_rx` signals.
    pub fn spawn_session_keepalive(&self, mut shutdown_rx: watch::Receiver<bool>) {
        let http = PortalHttpClient::new(self.underlay.clone(), self.host.clone(), self.port);
        let twf_id = self.twf_id.clone();

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.tick().await; // skip immediate tick
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        match update_session(&http, &twf_id).await {
                            Ok(true) => debug!("update_session keepalive OK"),
                            Ok(false) => {
                                info!("server does not support update_session (404), stopping session keepalive");
                                break;
                            }
                            Err(e) => warn!(error = %e, "update_session keepalive failed"),
                        }
                    }
                }
            }
        });
    }
}

async fn find_best_line(
    lines: &[String],
    underlay: &Arc<UnderlayDialer>,
) -> Option<(String, u16)> {
    let mut tasks = Vec::new();
    for line in lines {
        let Some((h, p_str)) = line.rsplit_once(':') else {
            continue;
        };
        let Ok(p) = p_str.parse::<u16>() else {
            continue;
        };
        let h = h.to_string();
        let underlay = underlay.clone();
        tasks.push(tokio::spawn(async move {
            let mut total = Duration::ZERO;
            for _ in 0..3 {
                let start = Instant::now();
                if underlay
                    .connect_tcp(&h, p, Duration::from_secs(1))
                    .await
                    .is_err()
                {
                    return None;
                }
                total += start.elapsed();
            }
            Some((total / 3, h, p))
        }));
    }

    let mut best: Option<(Duration, String, u16)> = None;
    for t in tasks {
        if let Ok(Some(cand)) = t.await {
            if best.as_ref().map(|b| cand.0 < b.0).unwrap_or(true) {
                best = Some(cand);
            }
        }
    }
    best.map(|(_, h, p)| (h, p))
}
