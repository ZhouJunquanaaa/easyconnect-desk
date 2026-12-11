import {
  ArrowDownUp,
  Copy,
  Power,
  RefreshCw,
  ShieldCheck,
  Wifi,
} from "lucide-react";
import type { EngineStatus, NavTab } from "../types";

interface DashboardViewProps {
  status: EngineStatus;
  txRate: number;
  rxRate: number;
  busy: boolean;
  onConnect: () => void;
  onDisconnect: () => void;
  onReconnect: () => void;
  onCopy: (text: string, label: string) => void;
  onNavigate: (tab: NavTab) => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatDuration(startedAt: number | null): string {
  if (!startedAt) return "—";
  const sec = Math.max(0, Math.floor(Date.now() / 1000) - startedAt);
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export function DashboardView({
  status,
  txRate,
  rxRate,
  busy,
  onConnect,
  onDisconnect,
  onReconnect,
  onCopy,
  onNavigate,
}: DashboardViewProps) {
  const isActive =
    status.state === "running" ||
    status.state === "starting" ||
    status.state === "reconnecting";
  const diag = status.diagnostics;
  const readyToConnect = Boolean(status.server && status.username);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">连接概览</h1>
          <p className="page-desc">
            纯 Rust 用户态 EasyConnect 客户端 — 无需管理员权限，永不创建虚拟网卡
          </p>
        </div>
        {diag.clash_tun_detected && (
          <span className="badge badge-purple">
            Clash TUN 共存中 ({diag.clash_tun_interface})
          </span>
        )}
      </div>

      {status.last_error && <div className="error-box">{status.last_error}</div>}

      {/* Hero Connection Card */}
      <div className="card hero-card">
        <div className="hero-left">
          <div className={`hero-orb ${status.state}`}>
            <Power size={24} />
          </div>
          <div>
            <div className="hero-state">
              <span>{status.state_text}</span>
              {status.client_ip && (
                <span className="badge badge-ok mono">{status.client_ip}</span>
              )}
            </div>
            <div className="hero-sub">
              {readyToConnect ? (
                <>
                  账号 <strong className="mono">{status.username}</strong> · 网关{" "}
                  <span className="mono">{status.server}</span>
                  {status.state === "running" && (
                    <> · 已运行 {formatDuration(status.started_at)}</>
                  )}
                </>
              ) : (
                <>
                  尚未配置 VPN 网关或账号，请先前往{" "}
                  <a
                    href="#accounts"
                    style={{ color: "var(--accent-text)", textDecoration: "underline" }}
                    onClick={(e) => {
                      e.preventDefault();
                      onNavigate("accounts");
                    }}
                  >
                    账号与网关
                  </a>{" "}
                  完成配置
                </>
              )}
            </div>
          </div>
        </div>

        <div className="hero-actions">
          {!isActive ? (
            <button
              className="btn btn-primary"
              disabled={busy || !readyToConnect}
              onClick={onConnect}
            >
              <Power size={15} />
              连接 VPN
            </button>
          ) : (
            <>
              <button className="btn btn-danger" disabled={busy} onClick={onDisconnect}>
                断开
              </button>
              <button className="btn btn-ghost" disabled={busy} onClick={onReconnect}>
                <RefreshCw size={14} />
                重连
              </button>
            </>
          )}
        </div>
      </div>

      {/* Clash Verge TUN Anti-Conflict Banner */}
      <div className={`shield-banner ${diag.selected_physical_interface ? "" : "warn"}`}>
        <ShieldCheck
          size={20}
          style={{
            color: diag.selected_physical_interface ? "var(--ok)" : "var(--warn)",
            flexShrink: 0,
            marginTop: 1,
          }}
        />
        <div style={{ flex: 1 }}>
          <div className="shield-title">
            {diag.clash_tun_detected
              ? `防网卡冲突保护已生效 · 已自动避开 Clash TUN (${diag.clash_tun_interface}${
                  diag.clash_tun_ip ? ` · ${diag.clash_tun_ip}` : ""
                })`
              : "防网卡冲突保护已就绪 · 纯用户态 smoltcp 协议栈（0 虚拟网卡）"}
          </div>
          <div className="shield-body">
            {diag.selected_physical_interface ? (
              <>
                底层 VPN 隧道直连物理网卡{" "}
                <strong className="mono" style={{ color: "var(--text)" }}>
                  {diag.selected_physical_interface}
                </strong>
                {diag.selected_physical_ip && (
                  <span className="mono"> ({diag.selected_physical_ip})</span>
                )}
                ，{diag.bypass_fake_ip_enabled ? "已开启绕过 Clash Fake-IP 解析" : "使用系统 DNS"}
                ，不改系统路由表、不接管系统 DNS。
              </>
            ) : (
              "未检测到活跃的物理 IPv4 网卡，将使用默认路由连接。"
            )}
          </div>
        </div>
        <button className="btn btn-ghost btn-sm" onClick={() => onNavigate("coexist")}>
          Clash 协同配置
        </button>
      </div>

      {/* Live Metrics */}
      <div className="grid-4" style={{ marginBottom: 14 }}>
        <div className="metric-card">
          <div className="metric-label">
            <span>下载 / 上传速率</span>
            <ArrowDownUp size={13} />
          </div>
          <div className="metric-value mono" style={{ fontSize: 15 }}>
            ↓ {formatBytes(rxRate)}/s
          </div>
          <div className="metric-sub mono">↑ {formatBytes(txRate)}/s</div>
        </div>

        <div className="metric-card">
          <div className="metric-label">
            <span>累计隧道流量</span>
            <Wifi size={13} />
          </div>
          <div className="metric-value mono" style={{ fontSize: 15 }}>
            {formatBytes(status.stats.bytes_rx + status.stats.bytes_tx)}
          </div>
          <div className="metric-sub mono">
            ↓ {formatBytes(status.stats.bytes_rx)} · ↑ {formatBytes(status.stats.bytes_tx)}
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-label">
            <span>活跃连接数</span>
          </div>
          <div className="metric-value mono">{status.stats.active_tcp}</div>
          <div className="metric-sub">
            累计 TCP {status.stats.total_tcp_conns} · UDP {status.stats.active_udp}
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-label">
            <span>内网分流规则</span>
          </div>
          <div className="metric-value mono">
            {status.resources.domain_rules.length + status.resources.ip_rules_count}
          </div>
          <div className="metric-sub">
            {status.resources.dns_servers.length > 0
              ? `内网 DNS ${status.resources.dns_servers[0]}`
              : "连接后自动同步"}
          </div>
        </div>
      </div>

      {/* Local Endpoints & Coexistence Quick Summary */}
      <div className="grid-2">
        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-title">本地代理入口</div>
          <div className="toggle-row">
            <div>
              <div className="toggle-title">SOCKS5 代理</div>
              <div className="toggle-desc mono">{status.socks_addr ?? "已禁用"}</div>
            </div>
            {status.socks_addr && (
              <button
                className="btn btn-ghost btn-sm"
                onClick={() => onCopy(`socks5h://${status.socks_addr}`, "SOCKS5 地址")}
              >
                <Copy size={13} />
                复制
              </button>
            )}
          </div>
          <div className="toggle-row">
            <div>
              <div className="toggle-title">HTTP / HTTPS 代理</div>
              <div className="toggle-desc mono">{status.http_addr ?? "已禁用"}</div>
            </div>
            {status.http_addr && (
              <button
                className="btn btn-ghost btn-sm"
                onClick={() => onCopy(`http://${status.http_addr}`, "HTTP 代理地址")}
              >
                <Copy size={13} />
                复制
              </button>
            )}
          </div>
        </div>

        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-title">系统共存状态</div>
          <div className="toggle-row">
            <div>
              <div className="toggle-title">浏览器自动 PAC 分流</div>
              <div className="toggle-desc">
                {status.sys_proxy.state === "on"
                  ? status.sys_proxy.chain_proxy
                    ? `链式接管中（外网继续走 ${status.sys_proxy.chain_proxy}）`
                    : "已启用（外网 DIRECT 由 Clash TUN 接管）"
                  : status.sys_proxy.state === "conflict"
                  ? status.sys_proxy.conflict_reason ?? "PAC 被其他程序占用"
                  : status.sys_proxy.state === "unsupported"
                  ? "当前平台请使用 Clash Verge 扩展脚本"
                  : "未启用"}
              </div>
            </div>
            <span
              className={`badge ${
                status.sys_proxy.state === "on"
                  ? "badge-ok"
                  : status.sys_proxy.state === "conflict"
                  ? "badge-warn"
                  : "badge-muted"
              }`}
            >
              {status.sys_proxy.state === "on"
                ? "已生效"
                : status.sys_proxy.state === "conflict"
                ? "有冲突"
                : "未开启"}
            </span>
          </div>
          <div className="toggle-row">
            <div>
              <div className="toggle-title">SSH 自动分流 (~/.ssh/config)</div>
              <div className="toggle-desc">
                {status.ssh_rule === "on"
                  ? "内网 10/8、172.16/12 自动走 SOCKS5（断开即移除）"
                  : status.ssh_rule === "unsupported"
                  ? "仅 macOS 自动写入，其他系统可手动配置"
                  : "连接后自动写入托管块"}
              </div>
            </div>
            <span
              className={`badge ${status.ssh_rule === "on" ? "badge-ok" : "badge-muted"}`}
            >
              {status.ssh_rule === "on" ? "已生效" : "待命"}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
