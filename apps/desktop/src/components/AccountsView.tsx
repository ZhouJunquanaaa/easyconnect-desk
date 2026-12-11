import { useEffect, useState } from "react";
import { KeyRound, Plus, Trash2, UserCheck } from "lucide-react";
import type { AccountSummary, Config } from "../types";

interface AccountsViewProps {
  accounts: AccountSummary[];
  currentUsername: string;
  config: Config;
  busy: boolean;
  onSaveAccount: (
    serverAddress: string,
    serverPort: number,
    username: string,
    password: string,
    note: string | null,
    connectNow: boolean
  ) => Promise<void>;
  onSwitchAccount: (username: string) => Promise<void>;
  onDeleteAccount: (username: string) => Promise<void>;
  onSaveAdvancedAuth: (totpSecret: string, twfId: string) => Promise<void>;
}

export function AccountsView({
  accounts,
  currentUsername,
  config,
  busy,
  onSaveAccount,
  onSwitchAccount,
  onDeleteAccount,
  onSaveAdvancedAuth,
}: AccountsViewProps) {
  const [serverAddress, setServerAddress] = useState(config.server_address);
  const [serverPort, setServerPort] = useState(config.server_port || 443);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [note, setNote] = useState("");
  const [totpSecret, setTotpSecret] = useState(config.totp_secret);
  const [twfId, setTwfId] = useState(config.twf_id);

  useEffect(() => {
    setServerAddress(config.server_address);
    setServerPort(config.server_port || 443);
    setTotpSecret(config.totp_secret);
    setTwfId(config.twf_id);
  }, [config]);

  const canSave = Boolean(serverAddress.trim() && username.trim() && password);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canSave) return;
    await onSaveAccount(
      serverAddress.trim(),
      serverPort,
      username.trim(),
      password,
      note.trim() || null,
      true
    );
    setUsername("");
    setPassword("");
    setNote("");
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">账号与网关</h1>
          <p className="page-desc">
            配置 EasyConnect VPN 网关与多账号簿，密码经 AES-256-GCM 加密保存在本机 ~/.config/easyconnect-desk/
          </p>
        </div>
      </div>

      {/* Gateway + Add/Update Account */}
      <div className="card">
        <div className="card-title">
          <span>配置 VPN 网关并添加账号</span>
        </div>
        <form onSubmit={handleAdd}>
          <div className="form-grid" style={{ marginBottom: 12 }}>
            <div className="field">
              <label>EasyConnect VPN 网关域名 / IP</label>
              <input
                className="input mono"
                placeholder="例如 vpn.example.edu.cn"
                value={serverAddress}
                onChange={(e) => setServerAddress(e.target.value)}
                autoComplete="off"
              />
            </div>
            <div className="field">
              <label>网关端口</label>
              <input
                className="input mono"
                type="number"
                min={1}
                max={65535}
                value={serverPort}
                onChange={(e) => setServerPort(Number(e.target.value) || 443)}
              />
            </div>
            <div className="field">
              <label>登录账号</label>
              <input
                className="input mono"
                placeholder="用户名 / 学号 / 工号"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="off"
              />
            </div>
            <div className="field">
              <label>登录密码</label>
              <input
                className="input"
                type="password"
                placeholder="VPN 登录密码"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="new-password"
              />
            </div>
            <div className="field full">
              <label>备注（可选）</label>
              <input
                className="input"
                placeholder="例如：个人主账号 / 实验室账号"
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />
            </div>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="submit" className="btn btn-primary" disabled={busy || !canSave}>
              <Plus size={15} />
              保存并立即连接
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              disabled={busy || !canSave}
              onClick={async () => {
                await onSaveAccount(
                  serverAddress.trim(),
                  serverPort,
                  username.trim(),
                  password,
                  note.trim() || null,
                  false
                );
                setUsername("");
                setPassword("");
                setNote("");
              }}
            >
              仅保存不连接
            </button>
          </div>
        </form>
      </div>

      {/* Saved Accounts List */}
      <div className="card">
        <div className="card-title">
          <span>已保存的账号 ({accounts.length})</span>
        </div>
        {accounts.length === 0 ? (
          <p style={{ color: "var(--text-dim)", fontSize: 12.5 }}>
            暂无已保存的账号，请在上方填写你的 EasyConnect 网关地址和登录凭据。
          </p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>账号</th>
                <th>备注</th>
                <th>状态</th>
                <th style={{ textAlign: "right" }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {accounts.map((acc) => {
                const isCur = acc.username === currentUsername;
                return (
                  <tr key={acc.username}>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {acc.username}
                    </td>
                    <td style={{ color: "var(--text-muted)" }}>{acc.note || "—"}</td>
                    <td>
                      {isCur ? (
                        <span className="badge badge-ok">
                          <UserCheck size={12} />
                          当前账号
                        </span>
                      ) : (
                        <span className="badge badge-muted">已加密保存</span>
                      )}
                    </td>
                    <td style={{ textAlign: "right" }}>
                      <div style={{ display: "inline-flex", gap: 6 }}>
                        <button
                          className="btn btn-primary btn-sm"
                          disabled={busy}
                          onClick={() => onSwitchAccount(acc.username)}
                        >
                          {isCur ? "使用此账号重连" : "切换并连接"}
                        </button>
                        <button
                          className="btn btn-ghost btn-sm"
                          disabled={busy || isCur}
                          title={isCur ? "请先切换到其他账号后再删除" : "删除账号"}
                          onClick={() => onDeleteAccount(acc.username)}
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* TOTP & TWFID */}
      <div className="card">
        <div className="card-title">
          <span>
            <KeyRound size={14} style={{ verticalAlign: "-2px", marginRight: 6 }} />
            进阶认证（TOTP / TWFID 免密登录，可选）
          </span>
        </div>
        <div className="form-grid" style={{ marginBottom: 12 }}>
          <div className="field">
            <label>TOTP 密钥（Base32，自动生成动态码）</label>
            <input
              className="input mono"
              placeholder="留空则在需要时弹窗输入"
              value={totpSecret}
              onChange={(e) => setTotpSecret(e.target.value)}
            />
          </div>
          <div className="field">
            <label>TWFID 会话 Cookie（16 位免密登录）</label>
            <input
              className="input mono"
              placeholder="留空则使用账号密码登录"
              value={twfId}
              onChange={(e) => setTwfId(e.target.value)}
            />
          </div>
        </div>
        <button
          className="btn btn-ghost btn-sm"
          onClick={() => onSaveAdvancedAuth(totpSecret.trim(), twfId.trim())}
        >
          保存进阶认证选项
        </button>
      </div>
    </div>
  );
}
