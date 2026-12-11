import { useEffect, useState } from "react";
import { RefreshCw, Save, Sparkles } from "lucide-react";
import type { Config, EngineStatus, ThemeMode } from "../types";

interface SettingsViewProps {
  config: Config;
  status: EngineStatus;
  appVersion: string;
  theme: ThemeMode;
  checkingUpdate: boolean;
  onToggleTheme: () => void;
  onCheckUpdate: () => void;
  onSaveConfig: (next: Config) => Promise<void>;
}

export function SettingsView({
  config,
  status,
  appVersion,
  theme,
  checkingUpdate,
  onToggleTheme,
  onCheckUpdate,
  onSaveConfig,
}: SettingsViewProps) {
  const [draft, setDraft] = useState<Config>(config);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setDraft(config);
  }, [config]);

  const physicalInterfaces = status.diagnostics.interfaces.filter(
    (i) => !i.is_virtual && !i.is_loopback && i.ipv4.length > 0
  );

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await onSaveConfig(draft);
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={handleSave}>
      <div className="page-header">
        <div>
          <h1 className="page-title">高级设置</h1>
          <p className="page-desc">
            配置底层防 Clash TUN 冲突参数、本地代理端口、界面外观与热更新策略（保存后重连生效）
          </p>
        </div>
        <button type="submit" className="btn btn-primary" disabled={saving}>
          <Save size={15} />
          {saving ? "保存中…" : "保存设置"}
        </button>
      </div>

      {/* Hot Updater & Appearance */}
      <div className="card">
        <div className="card-title">
          <span>
            <Sparkles size={14} style={{ verticalAlign: "-2px", marginRight: 6 }} />
            软件热更新与外观
          </span>
          <span className="badge badge-muted mono">当前版本 v{appVersion}</span>
        </div>

        <div className="toggle-row">
          <div>
            <div className="toggle-title">检查签名热更新（GitHub Releases）</div>
            <div className="toggle-desc">
              使用 Ed25519 签名校验自动下载新版更新包并重启生效（重启前自动恢复系统代理与 SSH 配置）
            </div>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            disabled={checkingUpdate}
            onClick={onCheckUpdate}
          >
            <RefreshCw size={13} />
            {checkingUpdate ? "检测中…" : "立即检查更新"}
          </button>
        </div>

        <div className="toggle-row">
          <div>
            <div className="toggle-title">启动时自动检查更新</div>
            <div className="toggle-desc">应用启动后静默检查是否有新版可用</div>
          </div>
          <button
            type="button"
            className={`switch ${draft.auto_check_updates ? "on" : ""}`}
            onClick={() =>
              setDraft({ ...draft, auto_check_updates: !draft.auto_check_updates })
            }
          />
        </div>

        <div className="toggle-row">
          <div>
            <div className="toggle-title">界面明暗主题</div>
            <div className="toggle-desc">
              当前：{theme === "light" ? "明亮浅色主题（默认）" : "柔和深色主题"}
            </div>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onToggleTheme}>
            切换到{theme === "light" ? "深色模式" : "浅色模式"}
          </button>
        </div>
      </div>

      {/* Anti-Conflict Underlay Settings */}
      <div className="card">
        <div className="card-title">防 Clash Verge TUN 冲突底层设置</div>
        <div className="form-grid" style={{ marginBottom: 12 }}>
          <div className="field">
            <label>底层直连物理网卡（跳过 utun / Clash 虚拟网卡）</label>
            <select
              className="select mono"
              value={draft.bind_interface}
              onChange={(e) => setDraft({ ...draft, bind_interface: e.target.value })}
            >
              <option value="">
                自动检测物理网卡（当前推荐：
                {status.diagnostics.selected_physical_interface ?? "无"}）
              </option>
              {physicalInterfaces.map((iface) => (
                <option key={iface.name} value={iface.name}>
                  {iface.name} ({iface.ipv4.join(", ")})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label>底层直连 DNS（绕过 Clash Fake-IP 解析网关）</label>
            <input
              className="input mono"
              placeholder="留空自动并发竞速 223.5.5.5 / 119.29.29.29"
              value={draft.local_dns_server}
              onChange={(e) => setDraft({ ...draft, local_dns_server: e.target.value })}
            />
          </div>
        </div>

        <div className="toggle-row">
          <div>
            <div className="toggle-title">自动绑定物理网卡 (auto_detect_interface)</div>
            <div className="toggle-desc">
              强烈建议保持开启：通过 IP_BOUND_IF / IP_UNICAST_IF 将底层 VPN 隧道锁定在物理网卡，彻底防止 Clash TUN 抢占连接。
            </div>
          </div>
          <button
            type="button"
            className={`switch ${draft.auto_detect_interface ? "on" : ""}`}
            onClick={() =>
              setDraft({ ...draft, auto_detect_interface: !draft.auto_detect_interface })
            }
          />
        </div>

        <div className="toggle-row">
          <div>
            <div className="toggle-title">自动绕过 Clash Fake-IP (198.18.0.0/15)</div>
            <div className="toggle-desc">
              检测到 Clash TUN 激活或系统返回 198.18.x.x Fake-IP 时，自动经物理网卡直连公共 DNS 解析真实 VPN 网关 IP。
            </div>
          </div>
          <button
            type="button"
            className={`switch ${draft.bypass_clash_fake_ip ? "on" : ""}`}
            onClick={() =>
              setDraft({ ...draft, bypass_clash_fake_ip: !draft.bypass_clash_fake_ip })
            }
          />
        </div>
      </div>

      {/* Server & Local Proxy Settings */}
      <div className="card">
        <div className="card-title">VPN 网关与本地代理端口</div>
        <div className="form-grid">
          <div className="field">
            <label>VPN 网关地址</label>
            <input
              className="input mono"
              placeholder="vpn.example.edu.cn"
              value={draft.server_address}
              onChange={(e) => setDraft({ ...draft, server_address: e.target.value })}
            />
          </div>
          <div className="field">
            <label>网关端口</label>
            <input
              className="input mono"
              type="number"
              min={1}
              max={65535}
              value={draft.server_port}
              onChange={(e) =>
                setDraft({ ...draft, server_port: Number(e.target.value) || 443 })
              }
            />
          </div>
          <div className="field">
            <label>本地 SOCKS5 代理监听地址</label>
            <input
              className="input mono"
              value={draft.socks_bind}
              onChange={(e) => setDraft({ ...draft, socks_bind: e.target.value })}
            />
          </div>
          <div className="field">
            <label>本地 HTTP 代理监听地址</label>
            <input
              className="input mono"
              value={draft.http_bind}
              onChange={(e) => setDraft({ ...draft, http_bind: e.target.value })}
            />
          </div>
          <div className="field full">
            <label>非内网流量出口代理（可选，如 http://127.0.0.1:7897）</label>
            <input
              className="input mono"
              placeholder="使用 Clash Verge TUN 时留空即可（DIRECT 流量会由 TUN 自动接管）"
              value={draft.dial_direct_proxy}
              onChange={(e) => setDraft({ ...draft, dial_direct_proxy: e.target.value })}
            />
          </div>
        </div>
      </div>

      {/* Behavior & Lifecycle */}
      <div className="card">
        <div className="card-title">连接与保活行为</div>
        <div className="toggle-row">
          <div>
            <div className="toggle-title">启动应用时自动连接 VPN</div>
            <div className="toggle-desc">已保存网关与凭据时，启动桌面端即自动建立连接</div>
          </div>
          <button
            type="button"
            className={`switch ${draft.auto_connect ? "on" : ""}`}
            onClick={() => setDraft({ ...draft, auto_connect: !draft.auto_connect })}
          />
        </div>
        <div className="toggle-row">
          <div>
            <div className="toggle-title">隧道异常自动重连</div>
            <div className="toggle-desc">网络休眠唤醒或短时断网后，自动指数退避重连</div>
          </div>
          <button
            type="button"
            className={`switch ${draft.auto_reconnect ? "on" : ""}`}
            onClick={() => setDraft({ ...draft, auto_reconnect: !draft.auto_reconnect })}
          />
        </div>
        <div className="toggle-row">
          <div>
            <div className="toggle-title">开启隧道侧远程 DNS</div>
            <div className="toggle-desc">优先通过内网 DNS 服务器解析内网域名</div>
          </div>
          <button
            type="button"
            className={`switch ${!draft.disable_remote_dns ? "on" : ""}`}
            onClick={() =>
              setDraft({ ...draft, disable_remote_dns: !draft.disable_remote_dns })
            }
          />
        </div>
      </div>
    </form>
  );
}
