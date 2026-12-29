import { useEffect, useState } from "react";
import type { DiffReport, RunSummary } from "../api/types";
import { formatShortDate } from "../api/workspace";
import { Badge, TierBadge } from "../components/Badge";

function runLabel(run: RunSummary): string {
  const pkg = run.package_name ?? run.artifact_sha256.slice(0, 12);
  const ver = run.version_name ?? "—";
  return `${pkg} · v${ver} (${run.id.slice(0, 6)}) — ${formatShortDate(run.created_at)}`;
}

export function DiffPage({
  runs,
  baseId,
  targetId,
  report,
  loading,
  error,
  onCompare,
}: {
  runs: RunSummary[];
  baseId: string;
  targetId: string;
  report: DiffReport | null;
  loading: boolean;
  error: string | null;
  onCompare: (base: string, target: string) => void;
}) {
  const [selectedBase, setSelectedBase] = useState(baseId);
  const [selectedTarget, setSelectedTarget] = useState(targetId);

  useEffect(() => {
    setSelectedBase(baseId);
  }, [baseId]);

  useEffect(() => {
    setSelectedTarget(targetId);
  }, [targetId]);

  return (
    <>
      <section className="panel">
        <div className="panel-body">
          <div className="toolbar">
            <div className="toolbar-group">
              <label className="cell-secondary" htmlFor="diff-base-select">
                Base run
              </label>
              <select
                id="diff-base-select"
                className="select"
                value={selectedBase}
                onChange={(e) => setSelectedBase(e.target.value)}
              >
                <option value="">Select base run...</option>
                {runs.map((r) => (
                  <option key={r.id} value={r.id}>
                    {runLabel(r)}
                  </option>
                ))}
              </select>
            </div>
            <div className="toolbar-group">
              <label className="cell-secondary" htmlFor="diff-target-select">
                Target run
              </label>
              <select
                id="diff-target-select"
                className="select"
                value={selectedTarget}
                onChange={(e) => setSelectedTarget(e.target.value)}
              >
                <option value="">Select target run...</option>
                {runs.map((r) => (
                  <option key={r.id} value={r.id}>
                    {runLabel(r)}
                  </option>
                ))}
              </select>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              disabled={!selectedBase || !selectedTarget || loading}
              onClick={() => onCompare(selectedBase, selectedTarget)}
            >
              {loading ? "Comparing..." : "Compare runs"}
            </button>
          </div>
        </div>
      </section>

      {error ? <div className="banner banner-err">{error}</div> : null}

      {runs.length < 2 ? (
        <section className="panel">
          <div className="empty-state">
            <h3>At least two analysis runs are required</h3>
            <p>Analyze two app versions or re-evaluate a run to compare changes here.</p>
          </div>
        </section>
      ) : !report ? (
        <section className="panel">
          <div className="empty-state">
            <h3>Choose two runs to compare</h3>
            <p>
              AppPrism compares manifest flags, permissions, SDKs, domains, native libraries,
              and semantic findings while flagging toolchain or scope changes.
            </p>
          </div>
        </section>
      ) : (
        <>
          {report.scope_changed ? (
            <div className="banner banner-warn">
              Scope changed: package name or APK member count differs between the selected runs.
            </div>
          ) : null}
          {report.toolchain_changed ? (
            <div className="banner banner-warn">
              Toolchain changed: extractor version or KB digest differs. Some changes may come
              from updated rules rather than app code.
            </div>
          ) : null}

          <div className="summary-strip">
            <div className="metric">
              <div className="metric-label">Permissions</div>
              <div className="metric-value">
                +{report.permissions.added.length} / −{report.permissions.removed.length}
              </div>
              <div className="metric-sub">{report.permissions.unchanged_count} unchanged</div>
            </div>
            <div className="metric">
              <div className="metric-label">SDKs</div>
              <div className="metric-value">
                +{report.sdks.added.length} / −{report.sdks.removed.length}
              </div>
              <div className="metric-sub">{report.sdks.unchanged.length} unchanged</div>
            </div>
            <div className="metric">
              <div className="metric-label">Domains</div>
              <div className="metric-value">
                +{report.domains.added.length} / −{report.domains.removed.length}
              </div>
              <div className="metric-sub">{report.domains.unchanged_count} unchanged</div>
            </div>
            <div className="metric">
              <div className="metric-label">Findings</div>
              <div className="metric-value">
                +{report.findings.added.length} / −{report.findings.removed.length}
              </div>
              <div className="metric-sub">{report.findings.unchanged_count} unchanged</div>
            </div>
          </div>

          <div className="two-col">
            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Manifest &amp; Signature Changes</h2>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Field</th>
                      <th>Base</th>
                      <th>Target</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.manifest_changes.length === 0 ? (
                      <tr>
                        <td colSpan={3} className="cell-secondary">
                          No manifest or signature changes.
                        </td>
                      </tr>
                    ) : (
                      report.manifest_changes.map((chg) => (
                        <tr key={chg.field}>
                          <td className="mono">{chg.field}</td>
                          <td className="mono diff-removed">{JSON.stringify(chg.base)}</td>
                          <td className="mono diff-added">{JSON.stringify(chg.target)}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Permissions &amp; Domains Delta</h2>
              </div>
              <div className="panel-body">
                <div className="tag-list">
                  {report.permissions.added.map((p) => (
                    <Badge key={`pa-${p}`} tone="ok">
                      + {p}
                    </Badge>
                  ))}
                  {report.permissions.removed.map((p) => (
                    <Badge key={`pr-${p}`} tone="err">
                      − {p}
                    </Badge>
                  ))}
                  {report.domains.added.map((d) => (
                    <Badge key={`da-${d}`} tone="info">
                      + {d}
                    </Badge>
                  ))}
                  {report.domains.removed.map((d) => (
                    <Badge key={`dr-${d}`} tone="warn">
                      − {d}
                    </Badge>
                  ))}
                  {report.permissions.added.length === 0 &&
                  report.permissions.removed.length === 0 &&
                  report.domains.added.length === 0 &&
                  report.domains.removed.length === 0 ? (
                    <span className="cell-secondary">No permission or domain deltas.</span>
                  ) : null}
                </div>
              </div>
            </section>
          </div>

          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">
                Findings Delta (+{report.findings.added.length} / −
                {report.findings.removed.length})
              </h2>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Delta</th>
                    <th>Tier</th>
                    <th>Rule</th>
                    <th>Claim</th>
                    <th>Observed Value</th>
                  </tr>
                </thead>
                <tbody>
                  {report.findings.added.map((f, idx) => (
                    <tr key={`add-${f.rule_id}-${idx}`}>
                      <td>
                        <Badge tone="ok">Added</Badge>
                      </td>
                      <td>
                        <TierBadge tier={f.evidence_tier} />
                      </td>
                      <td className="mono">{f.rule_id}</td>
                      <td className="col-claim">{f.claim}</td>
                      <td className="mono col-observed">{f.observed_value}</td>
                    </tr>
                  ))}
                  {report.findings.removed.map((f, idx) => (
                    <tr key={`rem-${f.rule_id}-${idx}`}>
                      <td>
                        <Badge tone="err">Removed</Badge>
                      </td>
                      <td>
                        <TierBadge tier={f.evidence_tier} />
                      </td>
                      <td className="mono">{f.rule_id}</td>
                      <td className="col-claim">{f.claim}</td>
                      <td className="mono col-observed">{f.observed_value}</td>
                    </tr>
                  ))}
                  {report.findings.added.length === 0 &&
                  report.findings.removed.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="cell-secondary">
                        No semantic finding differences detected.
                      </td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </>
  );
}
