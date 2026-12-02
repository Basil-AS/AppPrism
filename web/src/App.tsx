import { useEffect, useMemo, useRef, useState } from "react";
import type { ChangeEvent, DragEvent, ReactNode } from "react";
import type { ApiClient } from "./session";
import {
  importFiles,
  loadArtifacts,
  MAX_ARTIFACT_BYTES,
  appendSelectedFiles,
  type ArtifactSummary,
  validateArtifactFile,
} from "./catalog";
import { downloadFdroidVersion, loadFdroidVersions, searchFdroid, type FdroidApp, type FdroidVersion } from "./sources";
import { analyzeArtifact, loadWorkerReadiness, type AnalysisRun, type WorkerReadiness } from "./analysis";

type SessionStatus = "starting" | "ready" | "unavailable";

const containers: Record<ArtifactSummary["container_kind"], string> = {
  apk: "APK",
  bundletool_apks: "APKS · bundletool",
  sai_apks: "APKS · SAI",
  xapk: "XAPK",
  apkm: "APKM",
};

export function App({
  sessionStatus,
  api,
}: {
  sessionStatus: SessionStatus;
  api?: ApiClient;
}) {
  const [artifacts, setArtifacts] = useState<ArtifactSummary[]>([]);
  const [search, setSearch] = useState("");
  const [error, setError] = useState<string>();
  const [loading, setLoading] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [selected, setSelected] = useState<File[]>([]);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [activePage, setActivePage] = useState<"library" | "sources">("library");
  const [worker, setWorker] = useState<WorkerReadiness>();
  const [checkingWorker, setCheckingWorker] = useState(false);
  const [workerCheck, setWorkerCheck] = useState(0);
  const [analyses, setAnalyses] = useState<Record<string, AnalysisRun>>({});
  const analysisInFlight = useRef(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const dialogRef = useRef<HTMLElement>(null);
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const busyRef = useRef(false);
  busyRef.current = busy;

  useEffect(() => {
    if (!importOpen) return;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeButtonRef.current?.focus();
    function keepFocusInside(event: KeyboardEvent) {
      if (event.key === "Escape" && !busyRef.current) {
        setImportOpen(false);
        return;
      }
      if (event.key !== "Tab" || !dialogRef.current) return;
      const focusable = Array.from(
        dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not(:disabled), input:not(:disabled), [href], [tabindex]:not([tabindex="-1"])',
        ),
      );
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
    document.addEventListener("keydown", keepFocusInside);
    return () => {
      document.removeEventListener("keydown", keepFocusInside);
      if (previousFocus?.isConnected) previousFocus.focus();
    };
  }, [importOpen]);

  useEffect(() => {
    if (sessionStatus !== "ready" || !api) return;
    let active = true;
    setLoading(true);
    void loadArtifacts(api)
      .then((items) => {
        if (active) setArtifacts(items);
      })
      .catch((cause: unknown) => {
        if (active) setError(cause instanceof Error ? cause.message : "Could not load the library");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [api, sessionStatus]);

  useEffect(() => {
    if (sessionStatus !== "ready" || !api) return;
    let active = true;
    setCheckingWorker(true);
    void loadWorkerReadiness(api)
      .then((status) => { if (active) setWorker(status); })
      .catch((cause: unknown) => {
        if (active) setWorker({ available: false, reason: cause instanceof Error ? cause.message : "Could not check the analysis worker" });
      })
      .finally(() => { if (active) setCheckingWorker(false); });
    return () => { active = false; };
  }, [api, sessionStatus, workerCheck]);

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return artifacts;
    return artifacts.filter(
      (artifact) =>
        artifact.sha256.toLowerCase().includes(query) ||
        containers[artifact.container_kind].toLowerCase().includes(query),
    );
  }, [artifacts, search]);

  const totalBytes = artifacts.reduce((sum, item) => sum + item.size, 0);
  const analysisRunning = Object.values(analyses).some((run) => run.running);

  async function runAnalysis(artifact: ArtifactSummary) {
    if (!api || !worker?.available || analysisInFlight.current) return;
    analysisInFlight.current = true;
    setAnalyses((current) => ({ ...current, [artifact.sha256]: { running: true } }));
    try {
      const document = await analyzeArtifact(api, artifact.sha256);
      setAnalyses((current) => ({ ...current, [artifact.sha256]: { running: false, document } }));
    } catch (cause) {
      setAnalyses((current) => ({ ...current, [artifact.sha256]: {
        running: false,
        error: cause instanceof Error ? cause.message : "Analysis failed",
      } }));
    } finally {
      analysisInFlight.current = false;
    }
  }

  function addFiles(files: FileList | File[]) {
    const incoming = Array.from(files);
    setSelected((current) => appendSelectedFiles(current, incoming));
    setNotice("");
    setError(undefined);
  }

  function onFileChange(event: ChangeEvent<HTMLInputElement>) {
    if (event.currentTarget.files) addFiles(event.currentTarget.files);
    event.currentTarget.value = "";
  }

  function onDrop(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault();
    if (event.dataTransfer.files) addFiles(event.dataTransfer.files);
  }

  async function submitImport() {
    if (!api || selected.length === 0 || busy) return;
    setBusy(true);
    setError(undefined);
    setNotice(`Importing ${selected.length} ${selected.length === 1 ? "file" : "files"}…`);
    try {
      const { imported, failures } = await importFiles(api, selected);
      setArtifacts((current) => {
        const byHash = new Map(current.map((artifact) => [artifact.sha256, artifact]));
        for (const artifact of imported) byHash.set(artifact.sha256, artifact);
        return [...byHash.values()].sort((a, b) => b.imported_at.localeCompare(a.imported_at));
      });
      setSelected([]);
      if (failures.length > 0) {
        setError(`${failures.map((failure) => `${failure.filename}: ${failure.error}`).join(" · ")}`);
        setNotice(imported.length > 0 ? `Added ${imported.length} artifact${imported.length === 1 ? "" : "s"}; some files need attention` : "No files were imported");
        if (imported.length > 0) setImportOpen(false);
      } else {
        setNotice(`Added ${imported.length} ${imported.length === 1 ? "artifact" : "artifacts"} to your library`);
        setImportOpen(false);
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Import failed");
      setNotice("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Main navigation" inert={importOpen}>
        <a className="brand" href="#library" aria-label="AppPrism home">
          <span className="brand-mark" aria-hidden="true"><i /><i /><i /></span>
          <span>App<span className="brand-light">Prism</span></span>
        </a>
        <div className="nav-caption">WORKSPACE</div>
        <nav className="primary-nav">
          <button className={`nav-item ${activePage === "library" ? "active" : ""}`} onClick={() => setActivePage("library")} aria-current={activePage === "library" ? "page" : undefined}>
            <Icon name="grid" /><span>Library</span><span className="nav-count">{artifacts.length}</span>
          </button>
          <button className={`nav-item ${activePage === "sources" ? "active" : ""}`} onClick={() => setActivePage("sources")} aria-current={activePage === "sources" ? "page" : undefined}>
            <Icon name="search" /><span>Sources</span><span className="nav-count source-count">F-Droid</span>
          </button>
          <button className="nav-item" disabled title="Analysis becomes available after a verified isolated worker is configured">
            <Icon name="pulse" /><span>Analysis queue</span><span className="nav-soon">Soon</span>
          </button>
          <button className="nav-item" disabled title="Version comparison is planned after analysis runs are available">
            <Icon name="compare" /><span>Comparisons</span><span className="nav-soon">Soon</span>
          </button>
        </nav>
        <div className="sidebar-spacer" />
        <div className="privacy-card">
          <span className="privacy-icon"><Icon name="shield" /></span>
          <strong>Private by design</strong>
          <p>Artifacts stay on this Mac. Nothing is uploaded.</p>
          <span className="privacy-indicator"><i /> Local workspace</span>
        </div>
        <div className="sidebar-footer"><span className="version-dot" /> AppPrism <span>0.1.0</span></div>
      </aside>

      <main className="main-area" id="library" inert={importOpen}>
        <header className="topbar">
          <div className="breadcrumbs"><span>Workspace</span><b>/</b><strong>{activePage === "library" ? "Library" : "Sources"}</strong></div>
          <div className={`connection ${sessionStatus}`}>
            <span className="connection-dot" />
            {sessionStatus === "ready" ? "Running locally" : sessionStatus === "starting" ? "Connecting…" : "Service unavailable"}
          </div>
        </header>

        {sessionStatus === "unavailable" && <div className="alert alert-error" role="alert">
          <Icon name="alert" /><span>The local browser session is unavailable. Stop the service and run <code>appprism open</code> again. Reloading this page cannot restore the one-time session.</span>
        </div>}

        {activePage === "library" ? <section className="content">
          <div className="page-heading">
            <div>
              <div className="eyebrow"><span className="eyebrow-line" /> YOUR PRIVATE WORKSPACE</div>
              <h1>Application library</h1>
              <p className="page-subtitle">Collect APKs and keep a local, verifiable history of every build.</p>
            </div>
            <button className="button button-primary" onClick={() => setImportOpen(true)} disabled={sessionStatus !== "ready"}>
              <Icon name="plus" /> Add artifacts
            </button>
          </div>

          <div className="stat-grid" aria-label="Library summary">
            <Stat label="ARTIFACTS" value={String(artifacts.length).padStart(2, "0")} icon="box" detail="Unique files stored" tone="violet" />
            <Stat label="LOCAL ARCHIVE" value={formatBytes(totalBytes)} icon="database" detail="Content-addressed storage" tone="blue" />
            <Stat label="FILE TYPES" value={String(new Set(artifacts.map((item) => item.container_kind)).size).padStart(2, "0")} icon="layers" detail="Formats in your archive" tone="teal" />
          </div>

          <section className={`worker-readiness ${worker?.available ? "available" : "unavailable"}`} aria-label="Analysis worker" aria-live="polite">
            <Icon name={worker?.available ? "check" : "alert"} />
            <div><strong>{checkingWorker ? "Checking analysis worker…" : worker?.available ? "Analysis worker ready" : "Analysis worker unavailable"}</strong>
              <p>{checkingWorker ? "Checking the local runtime and pinned image." : worker?.reason || "A local session is required to check the worker."}</p>
              {!checkingWorker && worker && !worker.available && <p>Run <code>appprism doctor</code> in the terminal for diagnostics, then check again.</p>}
            </div>
            <button type="button" className="button button-quiet" disabled={sessionStatus !== "ready" || checkingWorker || analysisRunning} onClick={() => setWorkerCheck((value) => value + 1)}>Check again</button>
          </section>

          <section className="library-panel" aria-labelledby="artifacts-heading">
            <div className="panel-heading">
              <div><h2 id="artifacts-heading">Stored artifacts <span>{artifacts.length}</span></h2><p>Original bytes are preserved and deduplicated by SHA-256.</p></div>
              <label className="search-box"><Icon name="search" /><span className="sr-only">Search by SHA-256 or package type</span><input value={search} onChange={(event) => setSearch(event.currentTarget.value)} placeholder="Search library" type="search" /></label>
            </div>
            {error && <div className="alert alert-error" role="alert"><Icon name="alert" />{error}</div>}
            {notice && <div className="alert alert-success" role="status"><Icon name="check" />{notice}</div>}
            {loading ? (
              <div className="loading-state" role="status"><span className="spinner" /> Loading your local library…</div>
            ) : artifacts.length === 0 ? (
              <div className="empty-state">
                <div className="empty-visual" aria-hidden="true"><div className="empty-orbit orbit-one" /><div className="empty-orbit orbit-two" /><div className="empty-tile"><Icon name="android" /></div><span className="spark spark-one">✦</span><span className="spark spark-two">✧</span></div>
                <div className="empty-copy"><span className="empty-kicker">A GOOD PLACE TO START</span><h3>Your library is ready</h3><p>Import an APK or split package to create your first local record. AppPrism keeps the original files unchanged and checks their hashes before storing them.</p><button className="button button-primary" onClick={() => setImportOpen(true)} disabled={sessionStatus !== "ready"}><Icon name="plus" /> Import your first app</button><span className="empty-footnote"><Icon name="lock" /> Files never leave this device</span></div>
              </div>
            ) : filtered.length === 0 ? (
              <div className="no-results"><Icon name="search" /><strong>No matching artifacts</strong><span>Try a different hash or file type.</span></div>
            ) : (
              <div className="artifact-list">
                {filtered.map((artifact) => <ArtifactRow key={artifact.sha256} artifact={artifact} run={analyses[artifact.sha256]} canAnalyze={Boolean(worker?.available && !checkingWorker && !analysisRunning && sessionStatus === "ready")} onAnalyze={() => void runAnalysis(artifact)} />)}
              </div>
            )}
          </section>

          <div className="analysis-note"><span className="analysis-note-icon"><Icon name="spark" /></span><p><strong>{analysisRunning ? "Analysis is running." : "Analyze an APK or all APK members in a container."}</strong> Results stay available while you switch views or filter this library. This alpha does not save analysis results after closing or reloading the page.</p></div>
          <footer className="page-footer"><span>APPPRISM · LOCAL AND OPEN SOURCE</span><span><Icon name="shield" /> Your files remain yours</span></footer>
        </section> : <SourcesView api={api} onImported={(items, label) => {
          setArtifacts((current) => {
            const byHash = new Map(current.map((artifact) => [artifact.sha256, artifact]));
            for (const artifact of items) byHash.set(artifact.sha256, artifact);
            return [...byHash.values()].sort((a, b) => b.imported_at.localeCompare(a.imported_at));
          });
          setNotice(label);
          setError(undefined);
        }} />}
      </main>

      {importOpen && (
        <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget && !busy) setImportOpen(false); }}>
          <section ref={dialogRef} className="import-modal" role="dialog" aria-modal="true" aria-labelledby="import-title">
            <header className="modal-header"><div><span className="modal-kicker">LOCAL IMPORT</span><h2 id="import-title">Add artifacts</h2></div><button ref={closeButtonRef} className="icon-button" onClick={() => setImportOpen(false)} disabled={busy} aria-label="Close import dialog"><Icon name="close" /></button></header>
            <p className="modal-intro">Choose APKs or split-package archives. Files are copied exactly as received and stay on this device.</p>
            <label className="dropzone" onDragOver={(event) => event.preventDefault()} onDrop={onDrop}>
              <input ref={inputRef} type="file" multiple accept=".apk,.apks,.xapk,.apkm" onChange={onFileChange} />
              <span className="drop-icon"><Icon name="upload" /></span><strong>Drop files here or <span>browse</span></strong><small>APK · APKS · XAPK · APKM</small><small>Up to {formatBytes(MAX_ARTIFACT_BYTES)} per file</small>
            </label>
            {selected.length > 0 && <div className="selected-files" aria-label="Selected files">{selected.map((file, index) => { const result = validateArtifactFile(file); return <div className={`selected-file ${result.valid ? "" : "invalid"}`} key={`${file.name}:${file.size}:${file.lastModified}:${index}`}><span className="file-type"><Icon name="file" /></span><span className="file-name"><strong>{file.name}</strong><small>{formatBytes(file.size)}{!result.valid && ` · ${result.reason}`}</small></span><button type="button" className="remove-file" onClick={() => setSelected((current) => current.filter((entry) => entry !== file))} aria-label={`Remove ${file.name}`}><Icon name="close" /></button></div>; })}</div>}
            {error && <div className="alert alert-error" role="alert"><Icon name="alert" />{error}</div>}
            <div className="modal-assurance"><Icon name="lock" /><span>Files stay in your private local catalog. We never re-sign or modify APKs.</span></div>
            <footer className="modal-actions"><button className="button button-quiet" onClick={() => setImportOpen(false)} disabled={busy}>Cancel</button><button className="button button-primary" onClick={() => void submitImport()} disabled={busy || selected.length === 0}>{busy ? <><span className="spinner spinner-small" /> Importing…</> : <><Icon name="upload" /> Import {selected.length > 0 ? selected.length : "files"}</>}</button></footer>
          </section>
        </div>
      )}
    </div>
  );
}

function SourcesView({ api, onImported }: {
  api?: ApiClient;
  onImported(items: ArtifactSummary[], notice: string): void;
}) {
  const [query, setQuery] = useState("");
  const [matches, setMatches] = useState<FdroidApp[]>([]);
  const [selectedApp, setSelectedApp] = useState<FdroidApp>();
  const [versions, setVersions] = useState<FdroidVersion[]>([]);
  const [selectedCodes, setSelectedCodes] = useState<number[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function submitSearch(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!api || !query.trim()) return;
    setLoading(true);
    setError("");
    setNotice("");
    setSelectedApp(undefined);
    setVersions([]);
    try {
      setMatches(await searchFdroid(api, query.trim()));
    } catch (cause) {
      setMatches([]);
      setError(cause instanceof Error ? cause.message : "F-Droid search failed");
    } finally {
      setLoading(false);
    }
  }

  async function selectApp(app: FdroidApp) {
    if (!api) return;
    setSelectedApp(app);
    setVersions([]);
    setSelectedCodes([]);
    setError("");
    setLoading(true);
    try {
      const result = await loadFdroidVersions(api, app.package_name);
      setVersions(result.versions);
      if (result.versions[0]) setSelectedCodes([result.versions[0].version_code]);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not load versions");
    } finally {
      setLoading(false);
    }
  }

  function toggleVersion(code: number) {
    setSelectedCodes((current) => current.includes(code) ? current.filter((value) => value !== code) : [...current, code]);
  }

  async function downloadSelected() {
    if (!api || !selectedApp || selectedCodes.length === 0 || busy) return;
    setBusy(true);
    setError("");
    setNotice(`Downloading ${selectedCodes.length} ${selectedCodes.length === 1 ? "version" : "versions"}…`);
    const imported: ArtifactSummary[] = [];
    const failures: string[] = [];
    for (const code of selectedCodes) {
      try {
        imported.push(await downloadFdroidVersion(api, selectedApp.package_name, code));
      } catch (cause) {
        failures.push(`${code}: ${cause instanceof Error ? cause.message : "Download failed"}`);
      }
    }
    if (imported.length > 0) {
      onImported(imported, `Added ${imported.length} F-Droid ${imported.length === 1 ? "version" : "versions"} to your library`);
    }
    if (failures.length > 0) {
      setError(failures.join(" · "));
      setNotice(imported.length > 0 ? `Added ${imported.length} version${imported.length === 1 ? "" : "s"}; some downloads failed` : "No versions were downloaded");
    } else {
      setNotice(`Added ${imported.length} version${imported.length === 1 ? "" : "s"} to your local library`);
    }
    setBusy(false);
  }

  return <section className="content sources-content">
    <div className="page-heading">
      <div><div className="eyebrow"><span className="eyebrow-line" /> SIGNED REPOSITORY INDEX</div><h1>Find an application</h1><p className="page-subtitle">Search F-Droid and browse the versions in its verified catalog.</p></div>
    </div>
    <div className="source-assurance"><span className="source-check"><Icon name="check" /></span><div><strong>Verified source</strong><span>AppPrism verifies F-Droid’s signed index and checks each downloaded APK against its signed SHA-256 and size.</span></div><span className="source-badge">F-DROID</span></div>
    <form className="source-search" onSubmit={(event) => void submitSearch(event)}>
      <label htmlFor="fdroid-query">App name or package name</label>
      <div className="source-search-row"><div className="search-box source-search-box"><Icon name="search" /><input id="fdroid-query" value={query} onChange={(event) => setQuery(event.currentTarget.value)} placeholder="e.g. AntennaPod or org.example.app" /></div><button className="button button-primary" type="submit" disabled={!api || loading || !query.trim()}>{loading ? <><span className="spinner spinner-small" /> {selectedApp ? "Loading versions…" : "Searching…"}</> : <><Icon name="search" /> Search F-Droid</>}</button></div>
      <p>Search and downloads run through the local AppPrism service. APKs are stored unchanged on this device.</p>
    </form>
    {error && <div className="alert alert-error" role="alert"><Icon name="alert" />{error}</div>}
    {notice && <div className="alert alert-success" role="status"><Icon name="check" />{notice}</div>}
    <div className="source-results-grid">
      <section className="library-panel source-panel" aria-labelledby="source-matches-title">
        <div className="panel-heading"><div><h2 id="source-matches-title">Matching apps <span>{matches.length}</span></h2><p>Names and versions come from the signed F-Droid index.</p></div></div>
        {matches.length === 0 ? <div className="source-empty"><span className="source-empty-icon"><Icon name="android" /></span><strong>{loading ? "Looking up the signed index…" : query ? "No matching apps yet" : "Search the F-Droid catalog"}</strong><span>{query ? "Check the spelling or try a package name." : "Search by app name or exact package name."}</span></div> : <div className="source-match-list">{matches.map((app) => <button key={app.package_name} disabled={loading || busy} className={`source-match ${selectedApp?.package_name === app.package_name ? "selected" : ""}`} onClick={() => void selectApp(app)}><span className="source-match-icon"><Icon name="android" /></span><span className="source-match-copy"><strong>{app.name}</strong><small>{app.package_name}</small><span>{app.summary || "No summary in the repository index"}</span></span><span className="source-version-count">{app.version_count}<small>versions</small></span></button>)}</div>}
      </section>
      <section className="library-panel source-panel version-panel" aria-labelledby="versions-title">
        <div className="panel-heading"><div><h2 id="versions-title">Versions <span>{versions.length}</span></h2><p>{selectedApp ? `${selectedApp.name} · ${selectedApp.package_name}` : "Choose an app to browse available builds."}</p></div></div>
        {!selectedApp ? <div className="source-empty"><span className="source-empty-icon"><Icon name="layers" /></span><strong>Choose an application</strong><span>Available archive versions will appear here.</span></div> : versions.length === 0 ? <div className="source-empty"><span className="spinner" /><strong>{loading ? "Loading versions…" : "No versions listed"}</strong></div> : <><div className="version-list">{versions.map((version) => <label key={version.version_code} className="version-row"><input type="checkbox" checked={selectedCodes.includes(version.version_code)} onChange={() => toggleVersion(version.version_code)} disabled={busy} /><span className="version-main"><strong>{version.version_name || `Build ${version.version_code}`}</strong><small>Build {version.version_code}</small></span><span className="version-size">{formatBytes(version.size)}</span><span className="version-hash" title={version.sha256}>SHA-256 · {version.sha256.slice(0, 12)}…</span></label>)}</div><div className="version-actions"><div className="version-selection"><span>{selectedCodes.length} selected</span><button type="button" className="selection-link" onClick={() => setSelectedCodes(selectedCodes.length === versions.length ? (versions[0] ? [versions[0].version_code] : []) : versions.map((version) => version.version_code))} disabled={busy}>{selectedCodes.length === versions.length ? "Latest only" : "Select all"}</button></div><button className="button button-primary" onClick={() => void downloadSelected()} disabled={busy || selectedCodes.length === 0}>{busy ? <><span className="spinner spinner-small" /> Downloading…</> : <><Icon name="download" /> Download selected</>}</button></div></>}
      </section>
    </div>
    <footer className="page-footer"><span>APPPRISM · F-DROID SIGNED INDEX</span><span><Icon name="shield" /> Original APK bytes are preserved</span></footer>
  </section>;
}

function Stat({ label, value, icon, detail, tone }: { label: string; value: string; icon: IconName; detail: string; tone: string }) {
  return <article className="stat-card"><span className={`stat-icon ${tone}`}><Icon name={icon} /></span><div className="stat-copy"><span>{label}</span><strong>{value}</strong><small>{detail}</small></div><span className={`stat-accent ${tone}`} /></article>;
}

function ArtifactRow({ artifact, run, canAnalyze, onAnalyze }: {
  artifact: ArtifactSummary;
  run?: AnalysisRun;
  canAnalyze: boolean;
  onAnalyze(): void;
}) {
  const analysis = run?.document;
  const shortHash = `${artifact.sha256.slice(0, 12)}…${artifact.sha256.slice(-8)}`;
  return <>
    <article className="artifact-row" aria-busy={run?.running || false}>
      <span className="artifact-icon"><Icon name={artifact.container_kind === "apk" ? "android" : "layers"} /></span>
      <div className="artifact-main"><div className="artifact-title"><strong>{artifact.container_kind === "apk" ? "Android package" : "Android package set"}</strong><span className="file-badge">{containers[artifact.container_kind]}</span></div><code title={artifact.sha256}>{shortHash}</code></div>
      <div className="artifact-size"><strong>{formatBytes(artifact.size)}</strong><small>Stored bytes</small></div>
      <div className="artifact-imported"><strong>{formatDate(artifact.imported_at)}</strong><small>{artifact.provenance_count} import {artifact.provenance_count === 1 ? "record" : "records"}</small></div>
      <button className="button button-primary" disabled={!canAnalyze || run?.running} onClick={onAnalyze}>{run?.running ? "Analyzing…" : "Analyze"}</button>
    </article>
    {run?.error && <p className="analysis-error" role="alert">{run.error}</p>}
    {analysis && <section className="analysis-results" aria-label="Analysis results">
      <h3>Analysis · {analysis.status}</h3>
      {artifact.container_kind !== "apk" && <p className="analysis-warning">Each unique APK member was analyzed separately. Package signatures, split compatibility and installability have not been verified.</p>}
      {analysis.coverage.findings_truncated && <p className="analysis-warning">The result reached the limit of {analysis.coverage.finding_limit} findings. Coverage is partial.</p>}
      {analysis.members.map((member) => <div key={member.sha256}>
        <p>{member.package_name || "Package identity unavailable"} · {member.status} · {member.coverage.callsites} call sites · {member.coverage.parsed_dex_files}/{member.coverage.dex_files} DEX parsed</p>
        <code className="member-digest">{member.sha256}</code>
        {member.coverage.warnings.map((warning, index) => <p key={index} className="analysis-warning">{warning}</p>)}
        {member.findings.length === 0 && <p>No matching static findings in the scanned scope. This does not establish that the application is safe or free of tracking.</p>}
        {member.findings.map((finding, i) => <article className="finding" key={`${finding.rule_id}:${i}`}><strong>{finding.category_id} · {finding.rule_id}</strong><p>{finding.claim}</p><code>{finding.observed_value}</code><small>{finding.evidence_tier} · {finding.confidence}</small><pre>{finding.location}</pre><small>{finding.limitations}</small></article>)}
      </div>)}
    </section>}
  </>;
}

function formatBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
  return `${value.toFixed(value >= 10 ? 0 : 1)} ${units[unit]}`;
}

function formatDate(value: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Date unavailable";
  return new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", year: "numeric" }).format(date);
}

type IconName = "grid" | "pulse" | "compare" | "shield" | "plus" | "box" | "database" | "layers" | "search" | "android" | "spark" | "lock" | "upload" | "download" | "file" | "close" | "alert" | "check";

function Icon({ name }: { name: IconName }) {
  const paths: Record<IconName, ReactNode> = {
    grid: <><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></>,
    pulse: <><path d="M3 12h4l3-8 4 16 3-8h4"/></>,
    compare: <><path d="M8 3 4 7l4 4M4 7h11a5 5 0 0 1 5 5M16 21l4-4-4-4m4 4H9a5 5 0 0 1-5-5"/></>,
    shield: <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m9 12 2 2 4-4"/></>,
    plus: <><path d="M12 5v14M5 12h14"/></>,
    box: <><path d="m12 3 9 5-9 5-9-5 9-5Z"/><path d="M3 8v9l9 5 9-5V8M12 13v9"/></>,
    database: <><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></>,
    layers: <><path d="m12 3 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5M3 16l9 5 9-5"/></>,
    search: <><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></>,
    android: <><path d="M5 9a7 7 0 0 1 14 0v7H5V9ZM8 3 6 1M16 3l2-2M9 12h.01M15 12h.01M8 16v4m8-4v4M3 10v5m18-5v5"/></>,
    spark: <><path d="m12 3 1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3ZM19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8L19 16Z"/></>,
    lock: <><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3m-4 5v2"/></>,
    upload: <><path d="M12 16V4m-5 5 5-5 5 5"/><path d="M20 16v4H4v-4"/></>,
    download: <><path d="M12 4v12m-5-5 5 5 5-5"/><path d="M4 20h16"/></>,
    file: <><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8m-8 4h8"/></>,
    close: <><path d="m18 6-12 12M6 6l12 12"/></>,
    alert: <><path d="M10.3 3.9 1.8 18.2A2 2 0 0 0 3.5 21h17a2 2 0 0 0 1.7-2.8L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4m0 4h.01"/></>,
    check: <><path d="m5 12 4 4L19 6"/></>,
  };
  return <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">{paths[name]}</svg>;
}
