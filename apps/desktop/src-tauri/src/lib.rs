mod tray;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ec_core::account_book::{AccountBook, AccountSummary};
use ec_core::coexist::clash_verge::ClashVergeIntegration;
use ec_core::config::Config;
use ec_core::error::{ChallengeKind, EcError, Result as EcResult};
use ec_core::protocol::auth::ChallengeHandler;
use ec_core::underlay::{inspect_network_environment, NetworkDiagnostics};
use ec_core::{EngineState, EngineStatus, LogEntry, LogHub, LogHubLayer, VpnEngine};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tokio::sync::oneshot;
use tracing::info;
use tracing_subscriber::prelude::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeEventPayload {
    pub kind: ChallengeKind,
    pub message: String,
    pub captcha_base64: Option<String>,
}

/// Bridges async EasyConnect secondary auth challenges (SMS / TOTP / graphic captcha)
/// to a React modal inside the desktop window.
pub struct GuiChallengeHandler {
    app: AppHandle,
    pending: Mutex<Option<oneshot::Sender<Option<String>>>>,
}

impl GuiChallengeHandler {
    fn new(app: AppHandle) -> Self {
        Self {
            app,
            pending: Mutex::new(None),
        }
    }

    pub fn submit(&self, code: Option<String>) {
        if let Some(tx) = self.pending.lock().take() {
            let _ = tx.send(code);
        }
    }
}

#[async_trait]
impl ChallengeHandler for GuiChallengeHandler {
    async fn handle_challenge(
        &self,
        kind: ChallengeKind,
        message: &str,
        captcha_image: Option<&[u8]>,
    ) -> EcResult<String> {
        let (tx, rx) = oneshot::channel();
        *self.pending.lock() = Some(tx);

        let payload = ChallengeEventPayload {
            kind,
            message: message.to_string(),
            captcha_base64: captcha_image.map(|bytes| BASE64.encode(bytes)),
        };
        tray::show_main_window(&self.app);
        let _ = self.app.emit("auth-challenge", payload);

        match rx.await {
            Ok(Some(code)) if !code.trim().is_empty() => Ok(code.trim().to_string()),
            _ => Err(EcError::Auth("用户取消了二次验证".into())),
        }
    }
}

pub struct AppState {
    pub engine: Arc<VpnEngine>,
    pub accounts: Arc<AccountBook>,
    pub challenge_handler: Arc<GuiChallengeHandler>,
}

#[tauri::command]
fn get_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[tauri::command]
fn get_status(state: State<'_, AppState>) -> EngineStatus {
    state.engine.status()
}

#[tauri::command]
fn get_config(state: State<'_, AppState>) -> Config {
    state.engine.config()
}

#[tauri::command]
fn save_config(state: State<'_, AppState>, config: Config) -> Result<(), String> {
    config.validate_basic().map_err(|e| e.to_string())?;
    config.save_default().map_err(|e| e.to_string())?;
    state.engine.update_config(config);
    Ok(())
}

#[tauri::command]
async fn connect_vpn(state: State<'_, AppState>) -> Result<(), String> {
    let cfg = state.engine.config();
    state
        .engine
        .start(cfg, Some(state.challenge_handler.clone()))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn disconnect_vpn(state: State<'_, AppState>) -> Result<(), String> {
    state.engine.stop().await;
    Ok(())
}

#[tauri::command]
async fn reconnect_vpn(state: State<'_, AppState>) -> Result<(), String> {
    let cfg = state.engine.config();
    state
        .engine
        .restart(cfg, Some(state.challenge_handler.clone()))
        .await
        .map_err(|e| e.to_string())
}

/// Gracefully shuts down VPN tunnel and restores System PAC & SSH config before hot-update relaunch.
#[tauri::command]
async fn prepare_for_relaunch(state: State<'_, AppState>) -> Result<(), String> {
    info!("preparing for hot-update relaunch: restoring system proxy & SSH rules");
    state.engine.shutdown_all().await;
    Ok(())
}

#[tauri::command]
fn submit_challenge(state: State<'_, AppState>, code: String) {
    state.challenge_handler.submit(Some(code));
}

#[tauri::command]
fn cancel_challenge(state: State<'_, AppState>) {
    state.challenge_handler.submit(None);
}

#[tauri::command]
fn get_diagnostics(state: State<'_, AppState>) -> NetworkDiagnostics {
    let cfg = state.engine.config();
    let st = state.engine.status();
    if st.state == EngineState::Running {
        st.diagnostics
    } else {
        inspect_network_environment(cfg.bypass_clash_fake_ip)
    }
}

#[tauri::command]
fn get_clash_verge_integration(state: State<'_, AppState>) -> ClashVergeIntegration {
    state.engine.clash_verge_integration()
}

#[tauri::command]
fn toggle_sys_proxy(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    let mut cfg = state.engine.config();
    cfg.enable_system_pac = enabled;
    cfg.save_default().map_err(|e| e.to_string())?;
    state.engine.update_config(cfg);
    state.engine.toggle_sys_proxy(enabled);
    Ok(())
}

#[tauri::command]
fn toggle_ssh_config(state: State<'_, AppState>, enabled: bool) -> Result<(), String> {
    let mut cfg = state.engine.config();
    cfg.enable_ssh_config = enabled;
    cfg.save_default().map_err(|e| e.to_string())?;
    state.engine.update_config(cfg);
    state.engine.toggle_ssh_config(enabled);
    Ok(())
}

#[tauri::command]
fn list_accounts(state: State<'_, AppState>) -> Vec<AccountSummary> {
    state.accounts.list()
}

#[tauri::command]
async fn save_account(
    state: State<'_, AppState>,
    server_address: Option<String>,
    server_port: Option<u16>,
    username: String,
    password: String,
    note: Option<String>,
    activate_and_connect: bool,
) -> Result<(), String> {
    state
        .accounts
        .add_or_update(&username, &password, note)
        .map_err(|e| e.to_string())?;

    let mut cfg = state.engine.config();
    if let Some(srv) = server_address {
        let trimmed = srv.trim();
        if !trimmed.is_empty() {
            cfg.server_address = trimmed.to_string();
        }
    }
    if let Some(port) = server_port {
        if port > 0 {
            cfg.server_port = port;
        }
    }
    cfg.username = username.trim().to_string();
    cfg.password = password;
    cfg.save_default().map_err(|e| e.to_string())?;
    state.engine.update_config(cfg.clone());

    if activate_and_connect {
        let cur = state.engine.status().state;
        if matches!(
            cur,
            EngineState::Running | EngineState::Starting | EngineState::Reconnecting
        ) {
            state
                .engine
                .restart(cfg, Some(state.challenge_handler.clone()))
                .await
                .map_err(|e| e.to_string())?;
        } else {
            state
                .engine
                .start(cfg, Some(state.challenge_handler.clone()))
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[tauri::command]
async fn switch_account(state: State<'_, AppState>, username: String) -> Result<(), String> {
    let password = state
        .accounts
        .password(&username)
        .map_err(|e| e.to_string())?;
    let mut cfg = state.engine.config();
    cfg.username = username;
    cfg.password = password;
    cfg.save_default().map_err(|e| e.to_string())?;
    state.engine.update_config(cfg.clone());

    let cur = state.engine.status().state;
    if matches!(
        cur,
        EngineState::Running | EngineState::Starting | EngineState::Reconnecting
    ) {
        state
            .engine
            .restart(cfg, Some(state.challenge_handler.clone()))
            .await
            .map_err(|e| e.to_string())?;
    } else {
        state
            .engine
            .start(cfg, Some(state.challenge_handler.clone()))
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn delete_account(state: State<'_, AppState>, username: String) -> Result<(), String> {
    if state.engine.config().username == username {
        return Err("不能删除当前正在使用的账号，请先切换到其他账号".into());
    }
    state
        .accounts
        .remove(&username)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_logs(state: State<'_, AppState>, limit: usize) -> Vec<LogEntry> {
    state.engine.logs.recent(limit)
}

#[tauri::command]
fn clear_logs(state: State<'_, AppState>) {
    state.engine.logs.clear();
}

pub fn run() {
    let log_hub = Arc::new(LogHub::new());
    let _ = tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new("ec_core=info,ec_desktop=info"))
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .with(LogHubLayer::new(log_hub.clone()))
        .try_init();

    let cfg = Config::load_default_or_new();
    let engine = VpnEngine::new(cfg.clone(), log_hub, true);

    let accounts = match AccountBook::open_default() {
        Ok(book) => {
            if book.list().is_empty() && !cfg.username.is_empty() && !cfg.password.is_empty() {
                let _ = book.add_or_update(&cfg.username, &cfg.password, None);
            }
            Arc::new(book)
        }
        Err(_) => Arc::new(
            AccountBook::open_at(std::env::temp_dir().join("ec-desk-accounts"))
                .expect("fallback account book"),
        ),
    };

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .setup(move |app| {
            let handle = app.handle().clone();
            let challenge_handler = Arc::new(GuiChallengeHandler::new(handle.clone()));
            let state = AppState {
                engine: engine.clone(),
                accounts: accounts.clone(),
                challenge_handler: challenge_handler.clone(),
            };

            let tray_handles = Arc::new(tray::setup_tray(&handle, &state)?);
            app.manage(state);

            // Stream live engine status & 1-second traffic stats to frontend + tray
            let mut status_rx = engine.subscribe_status();
            let engine_for_status = engine.clone();
            let handle_for_status = handle.clone();
            let tray_for_status = tray_handles.clone();
            tauri::async_runtime::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tokio::select! {
                        Ok(st) = status_rx.recv() => {
                            let pac_on = engine_for_status.config().enable_system_pac;
                            tray::update_tray(&handle_for_status, &tray_for_status, &st, pac_on);
                            let _ = handle_for_status.emit("vpn-status", &st);
                        }
                        _ = ticker.tick() => {
                            let st = engine_for_status.status();
                            if st.state == EngineState::Running {
                                let _ = handle_for_status.emit("vpn-status", &st);
                            }
                        }
                    }
                }
            });

            // Stream live log lines to frontend
            let mut log_rx = engine.logs.subscribe();
            let handle_for_logs = handle.clone();
            tauri::async_runtime::spawn(async move {
                while let Ok(entry) = log_rx.recv().await {
                    let _ = handle_for_logs.emit("vpn-log", &entry);
                }
            });

            // Optional auto-connect on launch
            let init_cfg = engine.config();
            if init_cfg.auto_connect && init_cfg.has_credentials() {
                let eng = engine.clone();
                let ch = challenge_handler.clone();
                tauri::async_runtime::spawn(async move {
                    info!("auto_connect enabled: connecting to VPN...");
                    let _ = eng.start(init_cfg, Some(ch)).await;
                });
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_app_version,
            get_status,
            get_config,
            save_config,
            connect_vpn,
            disconnect_vpn,
            reconnect_vpn,
            prepare_for_relaunch,
            submit_challenge,
            cancel_challenge,
            get_diagnostics,
            get_clash_verge_integration,
            toggle_sys_proxy,
            toggle_ssh_config,
            list_accounts,
            save_account,
            switch_account,
            delete_account,
            get_logs,
            clear_logs,
        ])
        .build(tauri::generate_context!())
        .expect("error building EasyConnect Desk");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::ExitRequested { .. } = event {
            let st = app_handle.state::<AppState>();
            tauri::async_runtime::block_on(async {
                st.engine.shutdown_all().await;
            });
        }
    });
}
