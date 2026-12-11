import { useState } from "react";
import { Plus, Trash2, X } from "lucide-react";
import type { Config, EngineStatus } from "../types";

interface RulesViewProps {
  config: Config;
  status: EngineStatus;
  onSaveConfig: (next: Config) => Promise<void>;
}

export function RulesView({ config, status, onSaveConfig }: RulesViewProps) {
  const [pfProto, setPfProto] = useState<"tcp" | "udp">("tcp");
  const [pfBind, setPfBind] = useState("127.0.0.1:2222");
  const [pfRemote, setPfRemote] = useState("");

  const [newDomain, setNewDomain] = useState("");
  const [dnsHost, setDnsHost] = useState("");
  const [dnsIp, setDnsIp] = useState("");

  const addForward = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pfBind.trim() || !pfRemote.trim()) return;
    const next: Config = {
      ...config,
      port_forwarding: [
        ...config.port_forwarding,
        {
          network_type: pfProto,
          bind_address: pfBind.trim(),
          remote_address: pfRemote.trim(),
        },
      ],
    };
    await onSaveConfig(next);
    setPfRemote("");
  };

  const removeForward = async (index: number) => {
    const next: Config = {
      ...config,
      port_forwarding: config.port_forwarding.filter((_, i) => i !== index),
    };
    await onSaveConfig(next);
  };

  const addDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    const d = newDomain.trim().toLowerCase();
    if (!d || config.custom_proxy_domain.includes(d)) return;
    await onSaveConfig({
      ...config,
      custom_proxy_domain: [...config.custom_proxy_domain, d],
    });
    setNewDomain("");
  };

  const removeDomain = async (domain: string) => {
    await onSaveConfig({
      ...config,
      custom_proxy_domain: config.custom_proxy_domain.filter((d) => d !== domain),
    });
  };

  const addCustomDns = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dnsHost.trim() || !dnsIp.trim()) return;
    await onSaveConfig({
      ...config,
      custom_dns: [
        ...config.custom_dns,
        { host_name: dnsHost.trim(), ip: dnsIp.trim() },
      ],
    });
    setDnsHost("");
    setDnsIp("");
  };

  const removeCustomDns = async (idx: number) => {
    await onSaveConfig({
      ...config,
      custom_dns: config.custom_dns.filter((_, i) => i !== idx),
    });
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">分流与端口转发</h1>
          <p className="page-desc">
            管理本地 TCP/UDP 端口转发、自定义内网域名、静态 DNS 及服务端下发资源（修改后重连生效）
          </p>
        </div>
      </div>

      {/* Port Forwarding */}
      <div className="card">
        <div className="card-title">TCP / UDP 端口转发（将内网服务器直接映射到本地端口）</div>
        <form
          onSubmit={addForward}
          style={{ display: "flex", gap: 8, marginBottom: 12, flexWrap: "wrap" }}
        >
          <select
            className="select"
            style={{ width: 92 }}
            value={pfProto}
            onChange={(e) => setPfProto(e.target.value as "tcp" | "udp")}
          >
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
          <input
            className="input mono"
            style={{ flex: 1, minWidth: 160 }}
            placeholder="本地监听，如 127.0.0.1:2222"
            value={pfBind}
            onChange={(e) => setPfBind(e.target.value)}
          />
          <input
            className="input mono"
            style={{ flex: 1, minWidth: 180 }}
            placeholder="内网目标，如 172.16.1.10:22"
            value={pfRemote}
            onChange={(e) => setPfRemote(e.target.value)}
          />
          <button
            type="submit"
            className="btn btn-primary btn-sm"
            disabled={!pfBind.trim() || !pfRemote.trim()}
          >
            <Plus size={14} />
            添加
          </button>
        </form>

        {config.port_forwarding.length === 0 ? (
          <p style={{ fontSize: 12, color: "var(--text-dim)" }}>
            暂无端口转发规则。添加后可用 ssh -p 2222 user@127.0.0.1 或数据库工具直连内网服务。
          </p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>协议</th>
                <th>本地监听</th>
                <th>内网目标</th>
                <th style={{ textAlign: "right" }}>删除</th>
              </tr>
            </thead>
            <tbody>
              {config.port_forwarding.map((pf, idx) => (
                <tr key={`${pf.network_type}-${pf.bind_address}-${idx}`}>
                  <td>
                    <span className="badge badge-accent">{pf.network_type.toUpperCase()}</span>
                  </td>
                  <td className="mono">{pf.bind_address}</td>
                  <td className="mono">{pf.remote_address}</td>
                  <td style={{ textAlign: "right" }}>
                    <button
                      className="btn btn-ghost btn-sm"
                      onClick={() => removeForward(idx)}
                    >
                      <Trash2 size={13} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Custom Proxy Domains & Custom DNS */}
      <div className="grid-2">
        <div className="card">
          <div className="card-title">自定义强制走 VPN 域名</div>
          <form onSubmit={addDomain} style={{ display: "flex", gap: 8, marginBottom: 10 }}>
            <input
              className="input mono"
              placeholder="如 example.edu.cn 或 cnki.net"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
            />
            <button type="submit" className="btn btn-primary btn-sm" disabled={!newDomain.trim()}>
              添加
            </button>
          </form>
          {config.custom_proxy_domain.length === 0 ? (
            <p style={{ fontSize: 12, color: "var(--text-dim)" }}>
              默认自动应用服务端下发的授权域名规则，也可在此补充自定义域名。
            </p>
          ) : (
            <div className="chip-list">
              {config.custom_proxy_domain.map((d) => (
                <span className="chip mono" key={d}>
                  {d}
                  <button onClick={() => removeDomain(d)} title="移除">
                    <X size={12} />
                  </button>
                </span>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title">自定义静态 DNS</div>
          <form onSubmit={addCustomDns} style={{ display: "flex", gap: 6, marginBottom: 10 }}>
            <input
              className="input mono"
              placeholder="域名"
              value={dnsHost}
              onChange={(e) => setDnsHost(e.target.value)}
            />
            <input
              className="input mono"
              placeholder="IPv4"
              value={dnsIp}
              onChange={(e) => setDnsIp(e.target.value)}
            />
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={!dnsHost.trim() || !dnsIp.trim()}
            >
              添加
            </button>
          </form>
          {config.custom_dns.length === 0 ? (
            <p style={{ fontSize: 12, color: "var(--text-dim)" }}>暂无自定义 DNS 映射</p>
          ) : (
            <div className="chip-list">
              {config.custom_dns.map((entry, idx) => (
                <span className="chip mono" key={`${entry.host_name}-${idx}`}>
                  {entry.host_name} → {entry.ip}
                  <button onClick={() => removeCustomDns(idx)}>
                    <X size={12} />
                  </button>
                </span>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Live Server-pushed Resources */}
      <div className="card">
        <div className="card-title">
          <span>服务端下发的内网授权资源（当前会话）</span>
          <span className="badge badge-muted">
            域名 {status.resources.domain_rules.length} · IP 规则 {status.resources.ip_rules_count}
          </span>
        </div>
        {status.resources.domain_rules.length === 0 &&
        status.resources.ip_rules_preview.length === 0 ? (
          <p style={{ fontSize: 12, color: "var(--text-dim)" }}>
            连接 VPN 后，将自动展示服务端下发的内网 DNS、授权域名与 IP 网段规则。
          </p>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {status.resources.dns_servers.length > 0 && (
              <div style={{ fontSize: 12.5 }}>
                <span style={{ color: "var(--text-muted)" }}>内网 DNS 服务器：</span>
                <span className="mono">{status.resources.dns_servers.join(", ")}</span>
              </div>
            )}
            <div className="chip-list">
              {status.resources.domain_rules.slice(0, 30).map((d) => (
                <span className="chip mono" key={d}>
                  {d}
                </span>
              ))}
              {status.resources.ip_rules_preview.slice(0, 15).map((r, i) => (
                <span
                  className="chip mono"
                  key={`ip-${i}`}
                  style={{ color: "var(--accent-text)" }}
                >
                  {r}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
