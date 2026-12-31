import { Fragment, useMemo, useState } from "react";
import type {
  ExportFormat,
  FindingV2,
  MemberReportV2,
  RunDetail,
  RunSummary,
} from "../api/types";
import { formatShortDate } from "../api/workspace";
import {
  Badge,
  IsolationBadge,
  JobStatusBadge,
  SignatureBadge,
  TierBadge,
} from "../components/Badge";
import { IconArrowLeft, IconDownload } from "../components/Icons";

type DetailTab = "findings" | "manifest" | "sdks" | "native" | "history";

export function RunDetailPage({
  run,
  history,
  loading,
  error,
  busyAction,
  onBack,
  onSelectRun,
  onReevaluate,
  onExport,
  onCompare,
}: {
  run: RunDetail | null;
  history: RunSummary[];
  loading: boolean;
  error: string | null;
  busyAction: string | null;
  onBack: () => void;
  onSelectRun: (runId: string) => void;
  onReevaluate: (runId: string) => void;
  onExport: (runId: string, format: ExportFormat) => void;
  onCompare: (baseRunId: string, targetRunId: string) => void;
}) {
  const [tab, setTab] = useState<DetailTab>("findings");
  const [memberIdx, setMemberIdx] = useState(0);
  const [categoryFilter, setCategoryFilter] = useState<string>("all");
  const [tierFilter, setTierFilter] = useState<"all" | "E0" | "E1">("all");
  const [search, setSearch] = useState("");
  const [domainFilter, setDomainFilter] = useState("");
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [copiedSha, setCopiedSha] = useState(false);

  const members = run?.document.members ?? [];
  const activeMember: MemberReportV2 | undefined = members[memberIdx] ?? members[0];

  const categories = useMemo(() => {
    const counts = new Map<string, number>();
    for (const f of activeMember?.findings ?? []) {
      counts.set(f.category_id, (counts.get(f.category_id) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [activeMember]);

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (activeMember?.findings ?? []).filter((f) => {
      if (categoryFilter !== "all" && f.category_id !== categoryFilter) return false;
      if (tierFilter !== "all" && f.evidence_tier !== tierFilter) return false;
      if (!q) return true;
      return (
        f.rule_id.toLowerCase().includes(q) ||
        f.claim.toLowerCase().includes(q) ||
        f.observed_value.toLowerCase().includes(q) ||
        f.location.toLowerCase().includes(q)
      );
    });
  }, [activeMember, categoryFilter, tierFilter, search]);

  const filteredDomains = useMemo(() => {
    const q = domainFilter.trim().toLowerCase();
    return (activeMember?.domains ?? []).filter((d) => !q || d.toLowerCase().includes(q));
  }, [activeMember, domainFilter]);

  if (loading && !run) {
    return (
      <section className="panel">
        <div className="empty-state">
          <p>Loading analysis report...</p>
        </div>
      </section>
    );
  }

  if (!run) {
    return (
      <section className="panel">
        <div className="empty-state">
          <h2>Report not found</h2>
          {error ? <p>{error}</p> : null}
          <button type="button" className="btn" onClick={onBack}>
            Back to library
          </button>
        </div>
      </section>
    );
  }

  const manifest = activeMember?.manifest ?? {};
  const nsc = activeMember?.network_security_config ?? null;
  const sig = activeMember?.signature ?? {};
  const native = activeMember?.native ?? {};

  function copyDigest() {
    if (!run) return;
    navigator.clipboard?.writeText(run.artifact_sha256).then(() => {
      setCopiedSha(true);
      setTimeout(() => setCopiedSha(false), 1500);
    });
  }

  return (
    <>
      <div className="toolbar">
        <div className="toolbar-group">
          <button type="button" className="btn btn-ghost" onClick={onBack}>
            <IconArrowLeft />
            <span>Library</span>
          </button>
          <span className="cell-secondary mono">
            {run.artifact_sha256.slice(0, 16)}…
          </span>
          <button type="button" className="btn btn-sm" onClick={copyDigest}>
            {copiedSha ? "Copied" : "Copy SHA-256"}
          </button>
        </div>
        <div className="toolbar-group">
          <button
            type="button"
            className="btn btn-sm"
            disabled={!run.has_observations || busyAction === "reevaluate"}
            onClick={() => onReevaluate(run.id)}
            title={
              run.has_observations
                ? "Re-evaluate stored observations against active KB v2 without re-parsing APKs"
                : "No observations stored for this run"
            }
          >
            {busyAction === "reevaluate" ? "Re-evaluating..." : "Re-evaluate KB"}
          </button>
          {history.length >= 2 ? (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                const other = history.find((item) => item.id !== run.id);
                if (other) onCompare(other.id, run.id);
              }}
            >
              Compare runs
            </button>
          ) : null}
          {(["json", "sarif", "markdown", "html"] as ExportFormat[]).map((fmt) => (
            <button
              key={fmt}
              type="button"
              className="btn btn-sm"
              disabled={busyAction === `export-${fmt}`}
              onClick={() => onExport(run.id, fmt)}
            >
              <IconDownload />
              <span>{fmt.toUpperCase()}</span>
            </button>
          ))}
        </div>
      </div>

      {error ? <div className="banner banner-err">{error}</div> : null}

      <div className="banner banner-info">
        <span>
          Static evidence report (ceiling: <strong>E0 / E1</strong>). All matches are static
          candidates and do not prove runtime execution.
        </span>
        <div className="tag-list">
          <JobStatusBadge status={run.status} />
          <SignatureBadge state={run.signature_state} />
          <IsolationBadge backend={run.isolation_backend} level={run.isolation_level} />
        </div>
      </div>

      <div className="summary-strip">
        <div className="metric">
          <div className="metric-label">Package</div>
          <div className="metric-value">{run.package_name ?? "—"}</div>
          <div className="metric-sub">
            v{run.version_name ?? "—"} (code {run.version_code ?? "—"})
          </div>
        </div>
        <div className="metric">
          <div className="metric-label">Findings</div>
          <div className="metric-value">{run.finding_count}</div>
          <div className="metric-sub">
            KB v{run.knowledge_version} · {run.extractor_version}
          </div>
        </div>
        <div className="metric">
          <div className="metric-label">DEX Coverage</div>
          <div className="metric-value">
            {activeMember?.coverage.parsed_dex_files ?? 0}/{activeMember?.coverage.dex_files ?? 0}
          </div>
          <div className="metric-sub">
            {(activeMember?.coverage.methods ?? 0).toLocaleString()} methods ·{" "}
            {(activeMember?.coverage.callsites ?? 0).toLocaleString()} callsites
          </div>
        </div>
        <div className="metric">
          <div className="metric-label">Domains &amp; SDKs</div>
          <div className="metric-value">
            {activeMember?.domains.length ?? 0} / {activeMember?.sdks.length ?? 0}
          </div>
          <div className="metric-sub">
            {(native.frameworks ?? []).length > 0
              ? (native.frameworks ?? []).join(", ")
              : "Java/Kotlin native"}
          </div>
        </div>
      </div>

      {members.length > 1 ? (
        <div className="chips" role="group" aria-label="APK split member selector">
          {members.map((m, idx) => (
            <button
              key={m.sha256}
              type="button"
              className={`chip ${idx === memberIdx ? "active" : ""}`}
              onClick={() => {
                setMemberIdx(idx);
                setCategoryFilter("all");
                setExpandedKey(null);
              }}
            >
              {m.member_name} ({m.findings.length})
            </button>
          ))}
        </div>
      ) : null}

      <div className="tabs" role="tablist" aria-label="Report sections">
        {(
          [
            ["findings", `Findings (${activeMember?.findings.length ?? 0})`],
            ["manifest", "Manifest & Permissions"],
            ["sdks", `SDKs & Domains (${activeMember?.domains.length ?? 0})`],
            ["native", `Native & Splits (${native.libraries?.length ?? 0})`],
            ["history", `History (${history.length})`],
          ] as [DetailTab, string][]
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={tab === key}
            className={`tab ${tab === key ? "active" : ""}`}
            onClick={() => setTab(key)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "findings" ? (
        <section className="panel">
          <div className="panel-header">
            <div className="toolbar-group">
              <input
                type="search"
                className="input search-input"
                placeholder="Filter rule, claim, value, or location..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                aria-label="Filter findings"
              />
              <select
                className="select"
                value={tierFilter}
                onChange={(e) => setTierFilter(e.target.value as "all" | "E0" | "E1")}
                aria-label="Evidence tier filter"
              >
                <option value="all">All tiers (E0 + E1)</option>
                <option value="E1">E1 — code/symbol</option>
                <option value="E0">E0 — manifest/string</option>
              </select>
            </div>
            <div className="chips">
              <button
                type="button"
                className={`chip ${categoryFilter === "all" ? "active" : ""}`}
                onClick={() => setCategoryFilter("all")}
              >
                All ({activeMember?.findings.length ?? 0})
              </button>
              {categories.map(([cat, count]) => (
                <button
                  key={cat}
                  type="button"
                  className={`chip ${categoryFilter === cat ? "active" : ""}`}
                  onClick={() => setCategoryFilter(cat)}
                >
                  {cat} ({count})
                </button>
              ))}
            </div>
          </div>

          {filteredFindings.length === 0 ? (
            <div className="empty-state">
              <p>No findings match the current filter.</p>
            </div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Tier</th>
                    <th>Category</th>
                    <th>Claim &amp; Rule</th>
                    <th>Observed value</th>
                    <th>Confidence</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFindings.map((finding: FindingV2, idx) => {
                    const rowKey = `${finding.rule_id}-${finding.location}-${idx}`;
                    const expanded = expandedKey === rowKey;
                    return (
                      <Fragment key={rowKey}>
                        <tr
                          onClick={() => setExpandedKey(expanded ? null : rowKey)}
                          className="clickable-row"
                        >
                          <td>
                            <TierBadge tier={finding.evidence_tier} />
                          </td>
                          <td>
                            <Badge>{finding.category_id}</Badge>
                          </td>
                          <td className="col-claim">
                            <div className="cell-primary">{finding.claim}</div>
                            <div className="cell-secondary mono">{finding.rule_id}</div>
                          </td>
                          <td className="mono col-observed">{finding.observed_value}</td>
                          <td>
                            <Badge
                              tone={
                                finding.confidence === "high"
                                  ? "accent"
                                  : finding.confidence === "medium"
                                    ? "info"
                                    : "neutral"
                              }
                            >
                              {finding.confidence}
                            </Badge>
                          </td>
                        </tr>
                        {expanded ? (
                          <tr>
                            <td colSpan={5}>
                              <dl className="finding-detail">
                                <div>
                                  <dt>Exact Coordinate</dt>
                                  <dd className="mono">{finding.location}</dd>
                                </div>
                                {finding.resolved_args ? (
                                  <div>
                                    <dt>Resolved Arguments</dt>
                                    <dd className="mono">
                                      {JSON.stringify(finding.resolved_args)}
                                    </dd>
                                  </div>
                                ) : null}
                                <div>
                                  <dt>Data Categories</dt>
                                  <dd>{finding.data_categories.join(", ") || "—"}</dd>
                                </div>
                                <div>
                                  <dt>Sources</dt>
                                  <dd>{finding.source_ids.join(", ") || "—"}</dd>
                                </div>
                                <div>
                                  <dt>Limitations</dt>
                                  <dd>{finding.limitations}</dd>
                                </div>
                              </dl>
                            </td>
                          </tr>
                        ) : null}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : null}

      {tab === "manifest" ? (
        <div className="two-col">
          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">Security Flags &amp; SDK Targets</h2>
            </div>
            <div className="table-wrap">
              <table>
                <tbody>
                  <tr>
                    <td>Min / Target / Compile SDK</td>
                    <td className="mono">
                      {manifest.min_sdk ?? "—"} / {manifest.target_sdk ?? "—"} /{" "}
                      {manifest.compile_sdk ?? "—"}
                    </td>
                  </tr>
                  <tr>
                    <td>debuggable</td>
                    <td>
                      <Badge tone={manifest.debuggable ? "err" : "ok"}>
                        {String(Boolean(manifest.debuggable))}
                      </Badge>
                    </td>
                  </tr>
                  <tr>
                    <td>allowBackup</td>
                    <td>
                      <Badge tone={manifest.allow_backup ? "warn" : "neutral"}>
                        {manifest.allow_backup === null || manifest.allow_backup === undefined
                          ? "default"
                          : String(manifest.allow_backup)}
                      </Badge>
                    </td>
                  </tr>
                  <tr>
                    <td>usesCleartextTraffic</td>
                    <td>
                      <Badge tone={manifest.uses_cleartext_traffic ? "warn" : "ok"}>
                        {manifest.uses_cleartext_traffic === null ||
                        manifest.uses_cleartext_traffic === undefined
                          ? "default"
                          : String(manifest.uses_cleartext_traffic)}
                      </Badge>
                    </td>
                  </tr>
                  <tr>
                    <td>NSC trusts user certs</td>
                    <td>
                      <Badge tone={nsc?.trusts_user_certs ? "err" : "ok"}>
                        {nsc ? String(Boolean(nsc.trusts_user_certs)) : "no NSC"}
                      </Badge>
                    </td>
                  </tr>
                  <tr>
                    <td>Signature verifier</td>
                    <td className="mono">
                      {sig.verifier_name
                        ? `${sig.verifier_name} ${sig.verifier_version ?? ""}`
                        : "unverified"}
                      {sig.schemes?.length ? ` (${sig.schemes.join(", ")})` : ""}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">Permission ↔ API Usage</h2>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Permission</th>
                    <th>Evidence</th>
                    <th>Matched rules</th>
                  </tr>
                </thead>
                <tbody>
                  {(activeMember?.permission_usage ?? []).length === 0 ? (
                    <tr>
                      <td colSpan={3} className="cell-secondary">
                        No declared permissions found.
                      </td>
                    </tr>
                  ) : (
                    (activeMember?.permission_usage ?? []).map((row) => (
                      <tr key={row.permission}>
                        <td className="mono">{row.permission}</td>
                        <td>
                          <Badge
                            tone={
                              row.evidence_status === "api_reference_found"
                                ? "accent"
                                : row.evidence_status === "declared_only"
                                  ? "warn"
                                  : "neutral"
                            }
                          >
                            {row.evidence_status}
                          </Badge>
                        </td>
                        <td className="mono">
                          {row.matched_rules.length > 0 ? row.matched_rules.join(", ") : "—"}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">
                Components ({manifest.components?.length ?? 0})
              </h2>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Kind</th>
                    <th>Name</th>
                    <th>Exported</th>
                    <th>Permission</th>
                  </tr>
                </thead>
                <tbody>
                  {(manifest.components ?? []).length === 0 ? (
                    <tr>
                      <td colSpan={4} className="cell-secondary">
                        No declared components.
                      </td>
                    </tr>
                  ) : (
                    (manifest.components ?? []).slice(0, 120).map((comp, idx) => (
                      <tr key={`${comp.kind}-${comp.name}-${idx}`}>
                        <td>
                          <Badge>{comp.kind}</Badge>
                        </td>
                        <td className="mono">{comp.name}</td>
                        <td>
                          <Badge tone={comp.exported ? "warn" : "neutral"}>
                            {comp.exported === null ? "unknown" : String(comp.exported)}
                          </Badge>
                        </td>
                        <td className="mono">{comp.permission ?? "—"}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      ) : null}

      {tab === "sdks" ? (
        <div className="two-col">
          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">
                Detected SDKs &amp; Trackers ({activeMember?.sdks.length ?? 0})
              </h2>
            </div>
            <div className="panel-body">
              {(activeMember?.sdks.length ?? 0) === 0 ? (
                <p className="cell-secondary">No tracker or analytics SDK rules matched.</p>
              ) : (
                <div className="tag-list">
                  {activeMember?.sdks.map((sdk) => (
                    <Badge key={sdk} tone="accent">
                      {sdk}
                    </Badge>
                  ))}
                </div>
              )}
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">Observed Domains ({filteredDomains.length})</h2>
              <input
                type="search"
                className="input"
                placeholder="Filter domains..."
                value={domainFilter}
                onChange={(e) => setDomainFilter(e.target.value)}
                aria-label="Filter domains"
              />
            </div>
            <div className="table-wrap">
              <table>
                <tbody>
                  {filteredDomains.length === 0 ? (
                    <tr>
                      <td className="cell-secondary">No observed domains.</td>
                    </tr>
                  ) : (
                    filteredDomains.map((dom) => (
                      <tr key={dom}>
                        <td className="mono">{dom}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      ) : null}

      {tab === "native" ? (
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">
              ELF Libraries &amp; Frameworks ({native.libraries?.length ?? 0})
            </h2>
            <div className="tag-list">
              {(native.frameworks ?? []).map((fw) => (
                <Badge key={fw} tone="info">
                  {fw}
                </Badge>
              ))}
              {(native.abis ?? []).map((abi) => (
                <Badge key={abi}>{abi}</Badge>
              ))}
            </div>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Path</th>
                  <th>ABI</th>
                  <th>Hardening (PIE / NX / RELRO)</th>
                  <th>JNI Exports / Imports</th>
                </tr>
              </thead>
              <tbody>
                {(native.libraries ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={4} className="cell-secondary">
                      No native shared libraries present in this member.
                    </td>
                  </tr>
                ) : (
                  (native.libraries ?? []).map((lib) => (
                    <tr key={lib.path}>
                      <td className="mono">{lib.path}</td>
                      <td>{lib.abi ?? "—"}</td>
                      <td>
                        <div className="tag-list">
                          <Badge tone={lib.pie ? "ok" : "warn"}>
                            PIE: {lib.pie ? "on" : "off"}
                          </Badge>
                          <Badge tone={lib.nx ? "ok" : "warn"}>
                            NX: {lib.nx ? "on" : "off"}
                          </Badge>
                          <Badge>{lib.relro ?? "unknown"}</Badge>
                        </div>
                      </td>
                      <td className="cell-secondary mono">
                        {(lib.jni_exports ?? []).slice(0, 6).join(", ") || "—"}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      {tab === "history" ? (
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Analysis Run Lineage</h2>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Created</th>
                  <th>Run ID</th>
                  <th>KB / Extractor</th>
                  <th>Isolation</th>
                  <th>Findings</th>
                  <th>Parent</th>
                  <th className="text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => (
                  <tr key={item.id}>
                    <td>{formatShortDate(item.created_at)}</td>
                    <td className="mono">{item.id.slice(0, 8)}</td>
                    <td className="mono">
                      v{item.knowledge_version} / {item.extractor_version}
                    </td>
                    <td>
                      <IsolationBadge
                        backend={item.isolation_backend}
                        level={item.isolation_level}
                      />
                    </td>
                    <td className="tabular">{item.finding_count}</td>
                    <td className="mono">
                      {item.parent_run_id ? item.parent_run_id.slice(0, 8) : "root"}
                    </td>
                    <td className="text-right">
                      <div className="cell-actions">
                        {item.id === run.id ? (
                          <Badge tone="accent">Active</Badge>
                        ) : (
                          <>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => onSelectRun(item.id)}
                            >
                              Open
                            </button>
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => onCompare(item.id, run.id)}
                            >
                              Diff
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}
    </>
  );
}
