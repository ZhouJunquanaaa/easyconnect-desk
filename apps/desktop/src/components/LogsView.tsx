import { useEffect, useRef, useState } from "react";
import { Copy, Trash2 } from "lucide-react";
import type { LogEntry } from "../types";

interface LogsViewProps {
  logs: LogEntry[];
  onClear: () => void;
  onCopy: (text: string, label: string) => void;
}

export function LogsView({ logs, onClear, onCopy }: LogsViewProps) {
  const [levelFilter, setLevelFilter] = useState<"ALL" | "INFO" | "WARN" | "ERROR">("ALL");
  const [keyword, setKeyword] = useState("");
  const bottomRef = useRef<HTMLDivElement>(null);

  const filtered = logs.filter((entry) => {
    if (levelFilter !== "ALL" && entry.level !== levelFilter) return false;
    if (
      keyword.trim() &&
      !entry.message.toLowerCase().includes(keyword.trim().toLowerCase())
    ) {
      return false;
    }
    return true;
  });

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "auto" });
  }, [filtered.length]);

  const copyAll = () => {
    const text = filtered
      .map((l) => `[${l.timestamp}] [${l.level}] ${l.message}`)
      .join("\n");
    onCopy(text, "日志内容");
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">实时运行日志</h1>
          <p className="page-desc">Rust 内核进程内直出日志（共 {logs.length} 条）</p>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <input
            className="input"
            style={{ width: 180, padding: "6px 10px" }}
            placeholder="过滤关键词…"
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
          />
          <div className="tab-bar">
            {(["ALL", "INFO", "WARN", "ERROR"] as const).map((lvl) => (
              <button
                key={lvl}
                className={`tab-btn ${levelFilter === lvl ? "active" : ""}`}
                onClick={() => setLevelFilter(lvl)}
              >
                {lvl}
              </button>
            ))}
          </div>
          <button className="btn btn-ghost btn-sm" onClick={copyAll}>
            <Copy size={13} />
            复制
          </button>
          <button className="btn btn-ghost btn-sm" onClick={onClear}>
            <Trash2 size={13} />
            清空
          </button>
        </div>
      </div>

      <div className="log-console">
        {filtered.length === 0 ? (
          <div style={{ color: "var(--text-dim)" }}>（暂无匹配日志）</div>
        ) : (
          filtered.map((entry, idx) => (
            <div className="log-line" key={`${entry.timestamp}-${idx}`}>
              <span className="log-ts">{entry.timestamp}</span>
              <span className={`log-lvl ${entry.level}`}>{entry.level}</span>
              <span>{entry.message}</span>
            </div>
          ))
        )}
        <div ref={bottomRef} />
      </div>
    </div>
  );
}
