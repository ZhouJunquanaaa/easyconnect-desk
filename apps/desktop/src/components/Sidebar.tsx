import {
  Activity,
  ArrowUpCircle,
  Moon,
  Network,
  ScrollText,
  Settings,
  Shield,
  ShieldCheck,
  Sun,
  Users,
} from "lucide-react";
import type { EngineStatus, NavTab, ThemeMode } from "../types";

interface SidebarProps {
  active: NavTab;
  onSelect: (tab: NavTab) => void;
  status: EngineStatus | null;
  theme: ThemeMode;
  onToggleTheme: () => void;
  appVersion: string;
  availableUpdateVersion: string | null;
  onOpenUpdater: () => void;
}

const NAV_ITEMS: { id: NavTab; label: string; icon: typeof Activity }[] = [
  { id: "dashboard", label: "连接概览", icon: Activity },
  { id: "coexist", label: "Clash 协同", icon: ShieldCheck },
  { id: "accounts", label: "账号与网关", icon: Users },
  { id: "rules", label: "分流与转发", icon: Network },
  { id: "logs", label: "运行日志", icon: ScrollText },
  { id: "settings", label: "高级设置", icon: Settings },
];

export function Sidebar({
  active,
  onSelect,
  status,
  theme,
  onToggleTheme,
  appVersion,
  availableUpdateVersion,
  onOpenUpdater,
}: SidebarProps) {
  const state = status?.state ?? "stopped";
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-mark">
          <Shield size={18} strokeWidth={2.4} />
        </div>
        <div>
          <div className="brand-title">EasyConnect Desk</div>
          <div className="brand-sub">v{appVersion} · 零虚拟网卡</div>
        </div>
      </div>

      <nav className="nav-list">
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            className={`nav-item ${active === id ? "active" : ""}`}
            onClick={() => onSelect(id)}
          >
            <Icon size={16} />
            <span>{label}</span>
          </button>
        ))}
      </nav>

      {availableUpdateVersion && (
        <button className="sidebar-update-btn" onClick={onOpenUpdater}>
          <ArrowUpCircle size={15} />
          <span>发现新版本 v{availableUpdateVersion}</span>
        </button>
      )}

      <div className="sidebar-footer">
        <div className="sidebar-footer-top">
          <div className="sidebar-status">
            <span className={`dot ${state}`} />
            <span>{status?.state_text ?? "加载中…"}</span>
          </div>
          <button
            className="icon-btn"
            onClick={onToggleTheme}
            title={theme === "light" ? "切换到深色主题" : "切换到浅色主题"}
            aria-label="切换明暗主题"
          >
            {theme === "light" ? <Moon size={13} /> : <Sun size={13} />}
          </button>
        </div>
        <div className="sidebar-meta mono">
          {status?.client_ip
            ? `内网 ${status.client_ip}`
            : status?.diagnostics.selected_physical_interface
            ? `物理网卡 ${status.diagnostics.selected_physical_interface}`
            : "等待连接"}
        </div>
      </div>
    </aside>
  );
}
