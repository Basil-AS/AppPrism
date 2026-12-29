import { useMemo, useState } from "react";
import type { ArtifactItem } from "../api/types";
import { formatBytes, formatShortDate } from "../api/workspace";
import { Badge, IsolationBadge, JobStatusBadge, SignatureBadge } from "../components/Badge";
import { IconUpload } from "../components/Icons";

export function LibraryPage({
  items,
  loading,
  error,
  analyzingSha,
  onAnalyze,
  onOpenRun,
  onDelete,
  onOpenImport,
}: {
  items: ArtifactItem[];
  loading: boolean;
  error: string | null;
  analyzingSha: string | null;
  onAnalyze: (sha256: string) => void;
  onOpenRun: (runId: string) => void;
  onDelete: (sha256: string) => void;
  onOpenImport: () => void;
}) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | "analyzed" | "pending">("all");
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (statusFilter === "analyzed" && !item.latest_run_id) return false;
      if (statusFilter === "pending" && item.latest_run_id) return false;
      if (!q) return true;
      return (
        item.sha256.toLowerCase().includes(q) ||
        (item.package_name ?? "").toLowerCase().includes(q) ||
        (item.reference ?? "").toLowerCase().includes(q) ||
        (item.source ?? "").toLowerCase().includes(q) ||
        item.container_kind.toLowerCase().includes(q)
      );
    });
  }, [items, query, statusFilter]);

  const analyzedCount = items.filter((i) => Boolean(i.latest_run_id)).length;
  const totalFindings = items.reduce((sum, i) => sum + (i.finding_count ?? 0), 0);

  return (
    <>
      <div className="summary-strip">
        <div className="metric">
          <div className="metric-label">Artifacts</div>
          <div className="metric-value">{items.length}</div>
          <div className="metric-sub">{analyzedCount} analyzed</div>
        </div>
        <div className="metric">
          <div className="metric-label">Total Findings (latest runs)</div>
          <div className="metric-value">{totalFindings}</div>
          <div className="metric-sub">Static candidates (E0/E1)</div>
        </div>
        <div className="metric">
          <div className="metric-label">Bundles</div>
          <div className="metric-value">
            {items.filter((i) => i.container_kind !== "apk").length}
          </div>
          <div className="metric-sub">APKS / XAPK / APKM</div>
        </div>
      </div>

      {error ? <div className="banner banner-err">{error}</div> : null}

      <section className="panel">
        <div className="panel-header">
          <div className="toolbar-group">
            <input
              type="search"
              className="input search-input"
              placeholder="Search package, filename, or SHA-256..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="Search library"
            />
            <div className="chips" role="group" aria-label="Filter artifacts">
              {(["all", "analyzed", "pending"] as const).map((key) => (
                <button
                  key={key}
                  type="button"
                  className={`chip ${statusFilter === key ? "active" : ""}`}
                  onClick={() => setStatusFilter(key)}
                >
                  {key === "all" ? "All" : key === "analyzed" ? "Analyzed" : "Not analyzed"}
                </button>
              ))}
            </div>
          </div>
          <span className="cell-secondary tabular">
            Showing {filtered.length} of {items.length}
          </span>
        </div>

        {loading && items.length === 0 ? (
          <div className="empty-state">
            <p>Loading local artifact library...</p>
          </div>
        ) : filtered.length === 0 ? (
          <div className="empty-state">
            <h2>{items.length === 0 ? "Your library is empty" : "No matching artifacts"}</h2>
            <p>
              {items.length === 0
                ? "Import an Android APK or split bundle (.apks, .xapk, .apkm) to inspect manifests, DEX callsites, SDKs, native libraries, and signatures locally."
                : "Adjust your search query or status filter."}
            </p>
            {items.length === 0 ? (
              <button type="button" className="btn btn-primary" onClick={onOpenImport}>
                <IconUpload />
                <span>Import APK / Bundle</span>
              </button>
            ) : null}
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Application</th>
                  <th>Version</th>
                  <th>Package / Format</th>
                  <th>Signature</th>
                  <th>Findings</th>
                  <th>Status</th>
                  <th className="text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((item) => {
                  const displayName =
                    item.package_name || item.reference || `Artifact ${item.sha256.slice(0, 12)}`;
                  const topCats = Object.entries(item.category_counts ?? {})
                    .sort((a, b) => b[1] - a[1])
                    .slice(0, 3);
                  return (
                    <tr key={item.sha256}>
                      <td className="col-app">
                        <div className="cell-primary">{displayName}</div>
                        <div className="cell-secondary mono">
                          {item.sha256.slice(0, 16)}… · {item.source ?? "local"} ·{" "}
                          {formatShortDate(item.imported_at)}
                        </div>
                      </td>
                      <td className="tabular">
                        {item.version_name || item.version_code ? (
                          <>
                            <div className="cell-primary">{item.version_name ?? "—"}</div>
                            <div className="cell-secondary">code {item.version_code ?? "—"}</div>
                          </>
                        ) : (
                          <span className="cell-secondary">—</span>
                        )}
                      </td>
                      <td>
                        <Badge>{item.container_kind}</Badge>
                        <div className="cell-secondary tabular">
                          {item.member_count ?? 1} APK · {formatBytes(item.size)}
                        </div>
                      </td>
                      <td>
                        {item.latest_run_id ? (
                          <SignatureBadge state={item.signature_state} />
                        ) : (
                          <span className="cell-secondary">—</span>
                        )}
                      </td>
                      <td>
                        {item.latest_run_id ? (
                          <div className="tag-list">
                            <Badge tone="accent">{item.finding_count ?? 0} total</Badge>
                            {topCats.map(([cat, count]) => (
                              <Badge key={cat}>
                                {cat}: {count}
                              </Badge>
                            ))}
                          </div>
                        ) : (
                          <span className="cell-secondary">—</span>
                        )}
                      </td>
                      <td>
                        {item.latest_status ? (
                          <div className="tag-list">
                            <JobStatusBadge status={item.latest_status} />
                            {item.isolation_level ? (
                              <IsolationBadge level={item.isolation_level} />
                            ) : null}
                          </div>
                        ) : (
                          <Badge>Imported</Badge>
                        )}
                      </td>
                      <td className="text-right">
                        <div className="cell-actions">
                          {item.latest_run_id ? (
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              onClick={() => onOpenRun(item.latest_run_id!)}
                            >
                              Open report
                            </button>
                          ) : null}
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={analyzingSha === item.sha256}
                            onClick={() => onAnalyze(item.sha256)}
                          >
                            {analyzingSha === item.sha256
                              ? "Queueing..."
                              : item.latest_run_id
                                ? "Re-run"
                                : "Analyze"}
                          </button>
                          {confirmDelete === item.sha256 ? (
                            <>
                              <button
                                type="button"
                                className="btn btn-danger btn-sm"
                                onClick={() => {
                                  setConfirmDelete(null);
                                  onDelete(item.sha256);
                                }}
                              >
                                Confirm
                              </button>
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={() => setConfirmDelete(null)}
                              >
                                Cancel
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => setConfirmDelete(item.sha256)}
                            >
                              Delete
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
