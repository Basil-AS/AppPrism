import type { KnowledgeInfo, WorkerStatus } from "../api/types";
import { IconDiff, IconGlobe, IconLibrary, IconPrism, IconQueue } from "./Icons";

export type NavRoute = "library" | "queue" | "diff" | "sources" | "run";

export function Sidebar({
  route,
  onNavigate,
  libraryCount,
  activeJobCount,
  worker,
  knowledge,
  version,
}: {
  route: NavRoute;
  onNavigate: (next: NavRoute) => void;
  libraryCount: number;
  activeJobCount: number;
  worker: WorkerStatus | null;
  knowledge: KnowledgeInfo | null;
  version: string;
}) {
  const dotClass = !worker
    ? "dot"
    : !worker.available
      ? "dot err"
      : worker.isolation_level === "container"
        ? "dot ok"
        : "dot warn";
  const workerLabel = !worker
    ? "Checking..."
    : !worker.available
      ? "Unavailable"
      : worker.isolation_level === "container"
        ? `${worker.backend} (container)`
        : worker.isolation_level === "namespace_sandbox"
          ? "bwrap sandbox"
          : "process sandbox";

  return (
    <aside className="sidebar" aria-label="Workspace navigation">
      <div className="brand">
        <span className="brand-mark">
          <IconPrism />
        </span>
        <div>
          <div className="brand-name">AppPrism</div>
          <div className="brand-sub">Evidence Workspace</div>
        </div>
      </div>

      <nav className="nav">
        <button
          type="button"
          className={`nav-item ${route === "library" || route === "run" ? "active" : ""}`}
          onClick={() => onNavigate("library")}
        >
          <span className="nav-item-left">
            <IconLibrary />
            <span>Library</span>
          </span>
          <span className="nav-count">{libraryCount}</span>
        </button>

        <button
          type="button"
          className={`nav-item ${route === "queue" ? "active" : ""}`}
          onClick={() => onNavigate("queue")}
        >
          <span className="nav-item-left">
            <IconQueue />
            <span>Queue</span>
          </span>
          {activeJobCount > 0 ? <span className="nav-count">{activeJobCount}</span> : null}
        </button>

        <button
          type="button"
          className={`nav-item ${route === "diff" ? "active" : ""}`}
          onClick={() => onNavigate("diff")}
        >
          <span className="nav-item-left">
            <IconDiff />
            <span>Compare</span>
          </span>
        </button>

        <button
          type="button"
          className={`nav-item ${route === "sources" ? "active" : ""}`}
          onClick={() => onNavigate("sources")}
        >
          <span className="nav-item-left">
            <IconGlobe />
            <span>Sources</span>
          </span>
        </button>
      </nav>

      <div className="sidebar-footer">
        <div className="status-panel">
          <div className="status-row" title={worker?.reason ?? "Probing worker..."}>
            <span className="status-label">Worker</span>
            <span className="status-value">
              <span className={dotClass} aria-hidden="true" />
              <span>{workerLabel}</span>
            </span>
          </div>
          <div className="status-row">
            <span className="status-label">Knowledge</span>
            <span className="status-value tabular">
              {knowledge ? `v${knowledge.version} · ${knowledge.rule_count}` : "—"}
            </span>
          </div>
        </div>
        <div className="version-line">AppPrism v{version}</div>
      </div>
    </aside>
  );
}
