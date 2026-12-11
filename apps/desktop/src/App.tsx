import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { relaunch } from "@tauri-apps/plugin-process";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { AccountsView } from "./components/AccountsView";
import { ChallengeModal } from "./components/ChallengeModal";
import { CoexistView } from "./components/CoexistView";
import { DashboardView } from "./components/DashboardView";
import { LogsView } from "./components/LogsView";
import { RulesView } from "./components/RulesView";
import { SettingsView } from "./components/SettingsView";
import { Sidebar } from "./components/Sidebar";
import { UpdateModal } from "./components/UpdateModal";
import type {
  AccountSummary,
  ChallengePayload,
  ClashVergeIntegration,
  Config,
  EngineStatus,
  LogEntry,
  NavTab,
  ThemeMode,
} from "./types";

function loadInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem("ec-desk-theme");
    if (saved === "dark" || saved === "light") return saved;
  } catch {
    // ignore storage errors
  }
  return "light";
}

export function App() {
  const [tab, setTab] = useState<NavTab>("dashboard");
  const [theme, setTheme] = useState<ThemeMode>(loadInitialTheme);
  const [appVersion, setAppVersion] = useState("0.1.0");
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [config, setConfig] = useState<Config | null>(null);
  const [accounts, setAccounts] = useState<AccountSummary[]>([]);
  const [clashInfo, setClashInfo] = useState<ClashVergeIntegration | null>(null);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [challenge, setChallenge] = useState<ChallengePayload | null>(null);

  // Hot-update state
  const [pendingUpdate, setPendingUpdate] = useState<Update | null>(null);
  const [showUpdateModal, setShowUpdateModal] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [downloadedBytes, setDownloadedBytes] = useState(0);
  const [totalBytes, setTotalBytes] = useState(0);

  // Live throughput rates (bytes/sec)
  const [txRate, setTxRate] = useState(0);
  const [rxRate, setRxRate] = useState(0);
  const prevBytesRef = useRef<{ tx: number; rx: number; ts: number } | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("ec-desk-theme", theme);
    } catch {
      // ignore
    }
  }, [theme]);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => {
      setToast((cur) => (cur === msg ? null : cur));
    }, 2800);
  }, []);

  const updateThroughput = useCallback((st: EngineStatus) => {
    const now = Date.now();
    const prev = prevBytesRef.current;
    if (st.state !== "running") {
      prevBytesRef.current = null;
      setTxRate(0);
      setRxRate(0);
      return;
    }
    if (prev && now > prev.ts) {
      const dt = (now - prev.ts) / 1000;
      const dtx = Math.max(0, st.stats.bytes_tx - prev.tx);
      const drx = Math.max(0, st.stats.bytes_rx - prev.rx);
      setTxRate(Math.round(dtx / dt));
      setRxRate(Math.round(drx / dt));
    }
    prevBytesRef.current = { tx: st.stats.bytes_tx, rx: st.stats.bytes_rx, ts: now };
  }, []);

  const checkForUpdates = useCallback(
    async (silent: boolean) => {
      setCheckingUpdate(true);
      setUpdateError(null);
      try {
        const update = await check();
        if (update) {
          setPendingUpdate(update);
          setShowUpdateModal(true);
        } else if (!silent) {
          showToast("当前已是最新版本");
        }
      } catch (err) {
        if (!silent) {
          showToast(`检查更新失败: ${String(err)}`);
        }
      } finally {
        setCheckingUpdate(false);
      }
    },
    [showToast]
  );

  const installPendingUpdate = async () => {
    if (!pendingUpdate) return;
    setInstallingUpdate(true);
    setUpdateError(null);
    setDownloadedBytes(0);
    setTotalBytes(0);
    try {
      let received = 0;
      await pendingUpdate.downloadAndInstall((event) => {
        if (event.event === "Started") {
          setTotalBytes(event.data.contentLength ?? 0);
        } else if (event.event === "Progress") {
          received += event.data.chunkLength;
          setDownloadedBytes(received);
        } else if (event.event === "Finished") {
          setDownloadedBytes((cur) => (totalBytes > 0 ? totalBytes : cur));
        }
      });
      await invoke("prepare_for_relaunch");
      await relaunch();
    } catch (err) {
      setUpdateError(`下载或安装更新失败: ${String(err)}`);
      setInstallingUpdate(false);
    }
  };

  const refreshAll = useCallback(async () => {
    try {
      const [ver, st, cfg, accs, clash, recentLogs] = await Promise.all([
        invoke<string>("get_app_version"),
        invoke<EngineStatus>("get_status"),
        invoke<Config>("get_config"),
        invoke<AccountSummary[]>("list_accounts"),
        invoke<ClashVergeIntegration>("get_clash_verge_integration"),
        invoke<LogEntry[]>("get_logs", { limit: 300 }),
      ]);
      setAppVersion(ver);
      setStatus(st);
      updateThroughput(st);
      setConfig(cfg);
      setAccounts(accs);
      setClashInfo(clash);
      setLogs(recentLogs);
      return cfg;
    } catch (err) {
      showToast(`加载状态失败: ${String(err)}`);
      return null;
    }
  }, [showToast, updateThroughput]);

  useEffect(() => {
    void refreshAll().then((cfg) => {
      if (cfg?.auto_check_updates) {
        void checkForUpdates(true);
      }
    });

    const unlistenStatus = listen<EngineStatus>("vpn-status", (event) => {
      setStatus(event.payload);
      updateThroughput(event.payload);
      void invoke<ClashVergeIntegration>("get_clash_verge_integration")
        .then(setClashInfo)
        .catch(() => {});
    });

    const unlistenLog = listen<LogEntry>("vpn-log", (event) => {
      setLogs((prev) => {
        const next = [...prev, event.payload];
        return next.length > 600 ? next.slice(next.length - 600) : next;
      });
    });

    const unlistenChallenge = listen<ChallengePayload>("auth-challenge", (event) => {
      setChallenge(event.payload);
    });

    return () => {
      void unlistenStatus.then((f) => f());
      void unlistenLog.then((f) => f());
      void unlistenChallenge.then((f) => f());
    };
  }, [refreshAll, updateThroughput, checkForUpdates]);

  const handleCopy = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`已复制${label}`);
    } catch {
      showToast("复制失败，请手动选中复制");
    }
  };

  const handleConnect = async () => {
    setBusy(true);
    try {
      await invoke("connect_vpn");
      showToast("VPN 已连接");
    } catch (e) {
      showToast(`连接失败: ${String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDisconnect = async () => {
    setBusy(true);
    try {
      await invoke("disconnect_vpn");
      showToast("已断开 VPN");
    } finally {
      setBusy(false);
    }
  };

  const handleReconnect = async () => {
    setBusy(true);
    try {
      await invoke("reconnect_vpn");
      showToast("已重新连接");
    } catch (e) {
      showToast(`重连失败: ${String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveConfig = async (next: Config) => {
    try {
      await invoke("save_config", { config: next });
      setConfig(next);
      const clash = await invoke<ClashVergeIntegration>("get_clash_verge_integration");
      setClashInfo(clash);
      showToast("配置已保存");
    } catch (e) {
      showToast(`保存失败: ${String(e)}`);
    }
  };

  const handleTogglePac = async (enabled: boolean) => {
    try {
      await invoke("toggle_sys_proxy", { enabled });
      const [cfg, st] = await Promise.all([
        invoke<Config>("get_config"),
        invoke<EngineStatus>("get_status"),
      ]);
      setConfig(cfg);
      setStatus(st);
      showToast(enabled ? "已开启浏览器 PAC 分流" : "已关闭浏览器 PAC 分流");
    } catch (e) {
      showToast(`操作失败: ${String(e)}`);
    }
  };

  const handleToggleSsh = async (enabled: boolean) => {
    try {
      await invoke("toggle_ssh_config", { enabled });
      const [cfg, st] = await Promise.all([
        invoke<Config>("get_config"),
        invoke<EngineStatus>("get_status"),
      ]);
      setConfig(cfg);
      setStatus(st);
      showToast(enabled ? "已开启 SSH 内网自动分流" : "已关闭 SSH 内网自动分流");
    } catch (e) {
      showToast(`操作失败: ${String(e)}`);
    }
  };

  const handleSaveAccount = async (
    serverAddress: string,
    serverPort: number,
    username: string,
    password: string,
    note: string | null,
    activateAndConnect: boolean
  ) => {
    setBusy(true);
    try {
      await invoke("save_account", {
        serverAddress,
        serverPort,
        username,
        password,
        note,
        activateAndConnect,
      });
      await refreshAll();
      showToast(activateAndConnect ? "配置已保存并连接" : "账号已加密保存");
    } catch (e) {
      showToast(`操作失败: ${String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleSwitchAccount = async (username: string) => {
    setBusy(true);
    try {
      await invoke("switch_account", { username });
      await refreshAll();
      showToast(`已切换到账号 ${username}`);
    } catch (e) {
      showToast(`切换失败: ${String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteAccount = async (username: string) => {
    try {
      await invoke("delete_account", { username });
      const accs = await invoke<AccountSummary[]>("list_accounts");
      setAccounts(accs);
      showToast(`已删除账号 ${username}`);
    } catch (e) {
      showToast(String(e));
    }
  };

  const handleSaveAdvancedAuth = async (totpSecret: string, twfId: string) => {
    if (!config) return;
    await handleSaveConfig({ ...config, totp_secret: totpSecret, twf_id: twfId });
  };

  const handleClearLogs = async () => {
    await invoke("clear_logs");
    setLogs([]);
  };

  const toggleTheme = () => setTheme((cur) => (cur === "light" ? "dark" : "light"));

  const progressPercent =
    totalBytes > 0 ? Math.min(100, Math.round((downloadedBytes / totalBytes) * 100)) : null;

  return (
    <div className="app-shell">
      <Sidebar
        active={tab}
        onSelect={setTab}
        status={status}
        theme={theme}
        onToggleTheme={toggleTheme}
        appVersion={appVersion}
        availableUpdateVersion={pendingUpdate?.version ?? null}
        onOpenUpdater={() => setShowUpdateModal(true)}
      />

      <main className="main-content">
        {!status || !config ? (
          <div className="card">正在初始化 EasyConnect Desk Rust 内核…</div>
        ) : (
          <>
            {tab === "dashboard" && (
              <DashboardView
                status={status}
                txRate={txRate}
                rxRate={rxRate}
                busy={busy}
                onConnect={handleConnect}
                onDisconnect={handleDisconnect}
                onReconnect={handleReconnect}
                onCopy={handleCopy}
                onNavigate={setTab}
              />
            )}

            {tab === "coexist" && (
              <CoexistView
                status={status}
                config={config}
                clashInfo={clashInfo}
                onRefresh={() => void refreshAll()}
                onTogglePac={handleTogglePac}
                onToggleSsh={handleToggleSsh}
                onCopy={handleCopy}
              />
            )}

            {tab === "accounts" && (
              <AccountsView
                accounts={accounts}
                currentUsername={config.username}
                config={config}
                busy={busy}
                onSaveAccount={handleSaveAccount}
                onSwitchAccount={handleSwitchAccount}
                onDeleteAccount={handleDeleteAccount}
                onSaveAdvancedAuth={handleSaveAdvancedAuth}
              />
            )}

            {tab === "rules" && (
              <RulesView
                config={config}
                status={status}
                onSaveConfig={handleSaveConfig}
              />
            )}

            {tab === "logs" && (
              <LogsView logs={logs} onClear={handleClearLogs} onCopy={handleCopy} />
            )}

            {tab === "settings" && (
              <SettingsView
                config={config}
                status={status}
                appVersion={appVersion}
                theme={theme}
                checkingUpdate={checkingUpdate}
                onToggleTheme={toggleTheme}
                onCheckUpdate={() => void checkForUpdates(false)}
                onSaveConfig={handleSaveConfig}
              />
            )}
          </>
        )}
      </main>

      {challenge && (
        <ChallengeModal
          challenge={challenge}
          onSubmit={async (code) => {
            await invoke("submit_challenge", { code });
            setChallenge(null);
          }}
          onCancel={async () => {
            await invoke("cancel_challenge");
            setChallenge(null);
          }}
        />
      )}

      {showUpdateModal && pendingUpdate && (
        <UpdateModal
          currentVersion={appVersion}
          newVersion={pendingUpdate.version}
          notes={pendingUpdate.body ?? ""}
          installing={installingUpdate}
          progressPercent={progressPercent}
          downloadedBytes={downloadedBytes}
          totalBytes={totalBytes}
          error={updateError}
          onInstall={() => void installPendingUpdate()}
          onDismiss={() => setShowUpdateModal(false)}
        />
      )}

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
