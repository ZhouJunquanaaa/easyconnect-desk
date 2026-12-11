import { useState } from "react";
import type { ChallengePayload } from "../types";

interface ChallengeModalProps {
  challenge: ChallengePayload;
  onSubmit: (code: string) => void;
  onCancel: () => void;
}

export function ChallengeModal({ challenge, onSubmit, onCancel }: ChallengeModalProps) {
  const [code, setCode] = useState("");

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!code.trim()) return;
    onSubmit(code.trim());
    setCode("");
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <h3 style={{ fontSize: 16, marginBottom: 6 }}>二次身份验证</h3>
        <p style={{ fontSize: 12.5, color: "var(--text-muted)", marginBottom: 14 }}>
          {challenge.message}
        </p>

        {challenge.captcha_base64 && (
          <div style={{ marginBottom: 12, textAlign: "center" }}>
            <img
              src={`data:image/png;base64,${challenge.captcha_base64}`}
              alt="图形验证码"
              style={{
                maxWidth: "100%",
                borderRadius: 8,
                border: "1px solid var(--border)",
                background: "#fff",
              }}
            />
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="field" style={{ marginBottom: 14 }}>
            <input
              className="input mono"
              autoFocus
              placeholder="请输入验证码"
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
          </div>
          <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
            <button type="button" className="btn btn-ghost" onClick={onCancel}>
              取消
            </button>
            <button type="submit" className="btn btn-primary" disabled={!code.trim()}>
              提交验证
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
