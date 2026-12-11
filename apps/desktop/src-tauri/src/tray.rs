use crate::AppState;
use ec_core::{EngineState, EngineStatus};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

pub const TRAY_ID: &str = "ec-main-tray";

pub struct TrayHandles {
    pub status_item: MenuItem<tauri::Wry>,
    pub toggle_item: MenuItem<tauri::Wry>,
    pub pac_item: CheckMenuItem<tauri::Wry>,
}

pub fn setup_tray(app: &AppHandle, state: &AppState) -> tauri::Result<TrayHandles> {
    let status_item = MenuItem::with_id(app, "tray_status", "状态：未连接", false, None::<&str>)?;
    let toggle_item = MenuItem::with_id(app, "tray_toggle", "连接 VPN", true, None::<&str>)?;
    let reconnect_item = MenuItem::with_id(app, "tray_reconnect", "重新连接", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let pac_checked = state.engine.config().enable_system_pac;
    let pac_item = CheckMenuItem::with_id(
        app,
        "tray_pac",
        "浏览器自动 PAC 分流",
        true,
        pac_checked,
        None::<&str>,
    )?;
    let show_item = MenuItem::with_id(app, "tray_show", "打开主界面", true, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "退出 EasyConnect Desk", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &toggle_item,
            &reconnect_item,
            &sep1,
            &pac_item,
            &show_item,
            &sep2,
            &quit_item,
        ],
    )?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("EasyConnect Desk（零虚拟网卡）")
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            let app_handle = app.clone();
            match id {
                "tray_toggle" => {
                    tauri::async_runtime::spawn(async move {
                        let st = app_handle.state::<AppState>();
                        let cur = st.engine.status().state;
                        if matches!(
                            cur,
                            EngineState::Running | EngineState::Starting | EngineState::Reconnecting
                        ) {
                            st.engine.stop().await;
                        } else {
                            let cfg = st.engine.config();
                            if cfg.has_credentials() {
                                let _ = st
                                    .engine
                                    .start(cfg, Some(st.challenge_handler.clone()))
                                    .await;
                            } else {
                                show_main_window(&app_handle);
                            }
                        }
                    });
                }
                "tray_reconnect" => {
                    tauri::async_runtime::spawn(async move {
                        let st = app_handle.state::<AppState>();
                        let cfg = st.engine.config();
                        if cfg.has_credentials() {
                            let _ = st
                                .engine
                                .restart(cfg, Some(st.challenge_handler.clone()))
                                .await;
                        } else {
                            show_main_window(&app_handle);
                        }
                    });
                }
                "tray_pac" => {
                    let st = app_handle.state::<AppState>();
                    let mut cfg = st.engine.config();
                    cfg.enable_system_pac = !cfg.enable_system_pac;
                    let enabled = cfg.enable_system_pac;
                    let _ = cfg.save_default();
                    st.engine.update_config(cfg);
                    st.engine.toggle_sys_proxy(enabled);
                }
                "tray_show" => {
                    show_main_window(&app_handle);
                }
                "tray_quit" => {
                    tauri::async_runtime::spawn(async move {
                        let st = app_handle.state::<AppState>();
                        st.engine.shutdown_all().await;
                        app_handle.exit(0);
                    });
                }
                _ => {}
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if !cfg!(target_os = "macos") {
                    show_main_window(tray.app_handle());
                }
            }
        });

    #[cfg(target_os = "macos")]
    {
        builder = builder.title("EC");
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(icon) = app.default_window_icon().cloned() {
            builder = builder.icon(icon);
        }
    }

    let _tray = builder.build(app)?;

    Ok(TrayHandles {
        status_item,
        toggle_item,
        pac_item,
    })
}

pub fn update_tray(app: &AppHandle, handles: &TrayHandles, st: &EngineStatus, pac_enabled: bool) {
    let status_text = match (&st.state, &st.client_ip) {
        (EngineState::Running, Some(ip)) => format!("状态：已连接 · {ip}"),
        _ => format!("状态：{}", st.state_text),
    };
    let _ = handles.status_item.set_text(status_text);

    let toggle_text = if matches!(
        st.state,
        EngineState::Running | EngineState::Starting | EngineState::Reconnecting
    ) {
        "断开连接"
    } else {
        "连接 VPN"
    };
    let _ = handles.toggle_item.set_text(toggle_text);
    let _ = handles.pac_item.set_checked(pac_enabled);

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        #[cfg(target_os = "macos")]
        {
            let title = match st.state {
                EngineState::Running => "EC ●",
                EngineState::Starting | EngineState::Reconnecting => "EC ◌",
                EngineState::Error => "EC !",
                EngineState::Stopped => "EC",
            };
            let _ = tray.set_title(Some(title));
        }
        let tip = match &st.client_ip {
            Some(ip) => format!("EasyConnect Desk（{} · {}）", st.state_text, ip),
            None => format!("EasyConnect Desk（{}）", st.state_text),
        };
        let _ = tray.set_tooltip(Some(tip));
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}
