import { Download, RefreshCw, Sparkles } from "lucide-react";

interface UpdateModalProps {
  currentVersion: string;
  newVersion: string;
  notes: string;
  installing: boolean;
  progressPercent: number | null;
  downloadedBytes: number;
  totalBytes: number;
  error: string | null;
  onInstall: () => void;
  onDismiss: () => void;
}

function fmtSize(bytes: number): string {
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function UpdateModal({
  currentVersion,
  newVersion,
  notes,
  installing,
  progressPercent,
  downloadedBytes,
  totalBytes,
  error,
  onInstall,
  onDismiss,
}: UpdateModalProps) {
  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
          <Sparkles size={18} style={{ color: "var(--accent)" }} />
          <h3 style={{ fontSize: 16 }}>发现新版本可用</h3>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
          <span className="badge badge-muted mono">v{currentVersion}</span>
          <span style={{ color: "var(--text-dim)" }}>→</span>
          <span className="badge badge-accent mono">v{newVersion}</span>
        </div>

        <div
          className="code-block"
          style={{
            maxHeight: 160,
            marginBottom: 14,
            whiteSpace: "pre-wrap",
            fontFamily: "inherit",
          }}
        >
          {notes.trim() || "包含性能优化与问题修复，建议升级到最新版本。"}
        </div>

        {error && <div className="error-box">{error}</div>}

        {installing && (
          <div style={{ marginBottom: 14 }}>
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                fontSize: 12,
                color: "var(--text-muted)",
                marginBottom: 6,
              }}
            >
              <span>正在下载并校验签名更新包…</span>
              <span className="mono">
                {progressPercent !== null
                  ? `${progressPercent}% (${fmtSize(downloadedBytes)} / ${fmtSize(totalBytes)})`
                  : fmtSize(downloadedBytes)}
              </span>
            </div>
            <div className="progress-track">
              <div
                className="progress-fill"
                style={{ width: `${progressPercent ?? 100}%` }}
              />
            </div>
          </div>
        )}

        <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
          <button
            type="button"
            className="btn btn-ghost"
            disabled={installing}
            onClick={onDismiss}
          >
            稍后再说
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={installing}
            onClick={onInstall}
          >
            {installing ? <RefreshCw size={14} /> : <Download size={14} />}
            {installing ? "正在更新…" : "立即下载并重启更新"}
          </button>
        </div>
      </div>
    </div>
  );
}
