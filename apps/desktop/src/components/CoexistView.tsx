import { useState } from "react";
import { CheckCircle2, Copy, RefreshCw, ShieldAlert } from "lucide-react";
import type { ClashVergeIntegration, Config, EngineStatus } from "../types";

interface CoexistViewProps {
  status: EngineStatus;
  config: Config;
  clashInfo: ClashVergeIntegration | null;
  onRefresh: () => void;
  onTogglePac: (enabled: boolean) => void;
  onToggleSsh: (enabled: boolean) => void;
  onCopy: (text: string, label: string) => void;
}

export function CoexistView({
  status,
  config,
  clashInfo,
  onRefresh,
  onTogglePac,
  onToggleSsh,
  onCopy,
}: CoexistViewProps) {
  const [snippetTab, setSnippetTab] = useState<"js" | "yaml">("js");
  const diag = status.diagnostics;

  const snippet =
    snippetTab === "js"
      ? clashInfo?.extend_script_js ?? ""
      : clashInfo?.merge_yaml ?? "";

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Clash Verge TUN 协同中心</h1>
          <p className="page-desc">
            实测物理网卡与虚拟 TUN 隔离状态，一键生成 Clash Verge Rev 全局扩展脚本，实现全机零冲突分流
          </p>
        </div>
        <button className="btn btn-ghost btn-sm" onClick={onRefresh}>
          <RefreshCw size={13} />
          重新检测网卡
        </button>
      </div>

      {/* Coexistence Switches */}
      <div className="card">
        <div className="card-title">本机自动接管开关（无需管理员权限）</div>
        <div className="toggle-row">
          <div>
            <div className="toggle-title">浏览器自动 PAC 分流</div>
            <div className="toggle-desc">
              仅内网域名与私网网段走 EasyConnect Desk，其余流量 DIRECT（由 Clash Verge TUN 照常接管）或自动链式转发到已有手动代理。
              {status.sys_proxy.conflict_reason && (
                <div style={{ color: "var(--warn-text)", marginTop: 4 }}>
                  <ShieldAlert size={12} style={{ verticalAlign: "-2px", marginRight: 4 }} />
                  {status.sys_proxy.conflict_reason}
                </div>
              )}
            </div>
          </div>
          <button
            className={`switch ${config.enable_system_pac ? "on" : ""}`}
            onClick={() => onTogglePac(!config.enable_system_pac)}
            aria-label="切换系统 PAC 分流"
          />
        </div>
        <div className="toggle-row">
          <div>
            <div className="toggle-title">SSH 内网自动分流 (~/.ssh/config)</div>
            <div className="toggle-desc">
              macOS 连接后自动向 ~/.ssh/config 写入托管块，使终端 ssh、scp、VS Code Remote-SSH 免配置直连内网服务器，断开自动清理。
            </div>
          </div>
          <button
            className={`switch ${config.enable_ssh_config ? "on" : ""}`}
            onClick={() => onToggleSsh(!config.enable_ssh_config)}
            aria-label="切换 SSH 自动分流"
          />
        </div>
      </div>

      {/* Clash Verge Rev Integration Script Generator */}
      <div className="card">
        <div className="card-title">
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span>Clash Verge Rev 全机透明分流配置</span>
            {clashInfo?.clash_verge_detected && (
              <span className="badge badge-ok">
                <CheckCircle2 size={12} />
                已检测到本机 Clash Verge Rev
              </span>
            )}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <div className="tab-bar">
              <button
                className={`tab-btn ${snippetTab === "js" ? "active" : ""}`}
                onClick={() => setSnippetTab("js")}
              >
                全局扩展脚本 (JS · 推荐)
              </button>
              <button
                className={`tab-btn ${snippetTab === "yaml" ? "active" : ""}`}
                onClick={() => setSnippetTab("yaml")}
              >
                Merge 覆写 (YAML)
              </button>
            </div>
            <button
              className="btn btn-primary btn-sm"
              onClick={() =>
                onCopy(
                  snippet,
                  snippetTab === "js" ? "Clash Verge 全局扩展脚本" : "Merge YAML 覆写配置"
                )
              }
            >
              <Copy size={13} />
              一键复制
            </button>
          </div>
        </div>
        <p style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 10 }}>
          将下方脚本粘贴到 Clash Verge Rev 的「订阅 → 全局扩展脚本」并启用后，不仅浏览器，连终端
          curl / git / Python / 数据库客户端 / Docker 等<strong>所有应用</strong>都能通过 Clash
          TUN 透明访问内网，同时自动将 VPN 网关{" "}
          <code className="mono">{config.server_address || "vpn.example.edu.cn"}</code> 加入
          Fake-IP 排除列表与直连规则，彻底杜绝环路和网卡冲突。
        </p>
        <pre className="code-block">{snippet}</pre>
      </div>

      {/* Host Network Interfaces Table */}
      <div className="card">
        <div className="card-title">
          <span>本机网卡隔离视图</span>
          <span className="badge badge-accent">
            当前底层绑定：{diag.selected_physical_interface ?? "自动"}
          </span>
        </div>
        <table className="data-table">
          <thead>
            <tr>
              <th>网卡名称</th>
              <th>IPv4 地址</th>
              <th>分类识别</th>
              <th>抗冲突策略</th>
            </tr>
          </thead>
          <tbody>
            {diag.interfaces
              .filter((i) => !i.is_loopback && i.ipv4.length > 0)
              .map((iface) => (
                <tr key={iface.name}>
                  <td className="mono" style={{ fontWeight: 600 }}>
                    {iface.name}
                  </td>
                  <td className="mono">{iface.ipv4.join(", ")}</td>
                  <td>
                    {iface.is_clash_tun ? (
                      <span className="badge badge-purple">Clash / Mihomo TUN</span>
                    ) : iface.is_virtual ? (
                      <span className="badge badge-muted">虚拟网卡</span>
                    ) : (
                      <span className="badge badge-ok">物理网卡</span>
                    )}
                  </td>
                  <td>
                    {iface.is_recommended_physical ? (
                      <span style={{ color: "var(--ok-text)", fontWeight: 600 }}>
                        ✓ 已选为 VPN 底层直连出口
                      </span>
                    ) : iface.is_clash_tun ? (
                      <span style={{ color: "var(--purple-text)" }}>已自动绕开，互不干扰</span>
                    ) : iface.is_virtual ? (
                      <span style={{ color: "var(--text-dim)" }}>自动跳过</span>
                    ) : (
                      <span style={{ color: "var(--text-muted)" }}>备用物理网卡</span>
                    )}
                  </td>
                </tr>
              ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
