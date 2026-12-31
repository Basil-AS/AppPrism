import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createApiClient } from "./session";
import type {
  ArtifactItem,
  DiffReport,
  ExportFormat,
  JobItem,
  KnowledgeInfo,
  RunDetail,
  RunSummary,
  WorkerStatus,
} from "./api/types";
import {
  cancelJob,
  deleteArtifact,
  downloadExport,
  enqueueJob,
  getDiff,
  getKnowledgeInfo,
  getRun,
  getWorkerStatus,
  listApps,
  listJobs,
  listRuns,
  reevaluateRun,
} from "./api/workspace";
import { ImportModal } from "./components/ImportModal";
import type { NavRoute } from "./components/Sidebar";
import { Sidebar } from "./components/Sidebar";
import { Topbar } from "./components/Topbar";
import { DiffPage } from "./pages/DiffPage";
import { LibraryPage } from "./pages/LibraryPage";
import { QueuePage } from "./pages/QueuePage";
import { RunDetailPage } from "./pages/RunDetailPage";
import { SourcesPage } from "./pages/SourcesPage";

function getInitialTheme(): "light" | "dark" {
  try {
    const saved = window.localStorage.getItem("appprism-theme");
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Ignore storage access errors in restricted environments.
  }
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function App() {
  const api = useMemo(() => createApiClient(window.location.origin), []);
  const bootstrappedRef = useRef(false);

  const [theme, setTheme] = useState<"light" | "dark">(getInitialTheme);
  const [sessionState, setSessionState] = useState<"loading" | "ready" | "error">("loading");
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [version, setVersion] = useState("0.2.0");

  const [route, setRoute] = useState<NavRoute>("library");
  const [importOpen, setImportOpen] = useState(false);

  const [apps, setApps] = useState<ArtifactItem[]>([]);
  const [appsLoading, setAppsLoading] = useState(false);
  const [appsError, setAppsError] = useState<string | null>(null);
  const [analyzingSha, setAnalyzingSha] = useState<string | null>(null);

  const [jobs, setJobs] = useState<JobItem[]>([]);
  const [jobsLoading, setJobsLoading] = useState(false);
  const [jobsError, setJobsError] = useState<string | null>(null);

  const [allRuns, setAllRuns] = useState<RunSummary[]>([]);
  const [activeRun, setActiveRun] = useState<RunDetail | null>(null);
  const [activeRunHistory, setActiveRunHistory] = useState<RunSummary[]>([]);
  const [runLoading, setRunLoading] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [runBusyAction, setRunBusyAction] = useState<string | null>(null);

  const [diffBaseId, setDiffBaseId] = useState("");
  const [diffTargetId, setDiffTargetId] = useState("");
  const [diffReport, setDiffReport] = useState<DiffReport | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffError, setDiffError] = useState<string | null>(null);

  const [worker, setWorker] = useState<WorkerStatus | null>(null);
  const [knowledge, setKnowledge] = useState<KnowledgeInfo | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) {
      meta.setAttribute("content", theme);
    }
    try {
      window.localStorage.setItem("appprism-theme", theme);
    } catch {
      // Ignore storage access errors.
    }
  }, [theme]);

  const refreshLibraryAndRuns = useCallback(async () => {
    setAppsLoading(true);
    setAppsError(null);
    try {
      const [appItems, runItems] = await Promise.all([listApps(api), listRuns(api)]);
      setApps(appItems);
      setAllRuns(runItems);
    } catch (exc) {
      setAppsError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setAppsLoading(false);
    }
  }, [api]);

  const refreshJobs = useCallback(async () => {
    setJobsLoading(true);
    setJobsError(null);
    try {
      setJobs(await listJobs(api));
    } catch (exc) {
      setJobsError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setJobsLoading(false);
    }
  }, [api]);

  const openRun = useCallback(
    async (runId: string) => {
      setRoute("run");
      setRunLoading(true);
      setRunError(null);
      try {
        const detail = await getRun(api, runId);
        setActiveRun(detail);
        setActiveRunHistory(await listRuns(api, detail.artifact_sha256));
      } catch (exc) {
        setRunError(exc instanceof Error ? exc.message : String(exc));
      } finally {
        setRunLoading(false);
      }
    },
    [api],
  );

  useEffect(() => {
    if (bootstrappedRef.current) return;
    bootstrappedRef.current = true;

    async function initSession() {
      try {
        await api.init(window.location.href, (cleanPath) => {
          window.history.replaceState(null, "", cleanPath);
        });
        const serverVersion = api.getVersion();
        if (serverVersion) setVersion(serverVersion);
        setSessionState("ready");
        const [workerStatus, kbInfo] = await Promise.allSettled([
          getWorkerStatus(api),
          getKnowledgeInfo(api),
        ]);
        if (workerStatus.status === "fulfilled") setWorker(workerStatus.value);
        if (kbInfo.status === "fulfilled") setKnowledge(kbInfo.value);
        await Promise.all([refreshLibraryAndRuns(), refreshJobs()]);
      } catch (exc) {
        setSessionError(exc instanceof Error ? exc.message : String(exc));
        setSessionState("error");
      }
    }
    void initSession();
  }, [api, refreshJobs, refreshLibraryAndRuns]);

  const activeJobCount = jobs.filter(
    (job) => job.status === "queued" || job.status === "running",
  ).length;

  useEffect(() => {
    if (sessionState !== "ready" || activeJobCount === 0) return;
    const timer = window.setInterval(async () => {
      try {
        const nextJobs = await listJobs(api);
        setJobs(nextJobs);
        const stillActive = nextJobs.some(
          (j) => j.status === "queued" || j.status === "running",
        );
        if (!stillActive) {
          await refreshLibraryAndRuns();
        }
      } catch {
        // Keep silent during transient polling errors.
      }
    }, 1200);
    return () => window.clearInterval(timer);
  }, [api, activeJobCount, refreshLibraryAndRuns, sessionState]);

  const handleAnalyze = useCallback(
    async (sha256: string) => {
      setAnalyzingSha(sha256);
      setAppsError(null);
      try {
        await enqueueJob(api, sha256);
        await refreshJobs();
        setRoute("queue");
      } catch (exc) {
        setAppsError(exc instanceof Error ? exc.message : String(exc));
      } finally {
        setAnalyzingSha(null);
      }
    },
    [api, refreshJobs],
  );

  const handleDelete = useCallback(
    async (sha256: string) => {
      setAppsError(null);
      try {
        await deleteArtifact(api, sha256);
        await refreshLibraryAndRuns();
      } catch (exc) {
        setAppsError(exc instanceof Error ? exc.message : String(exc));
      }
    },
    [api, refreshLibraryAndRuns],
  );

  const handleCancelJob = useCallback(
    async (jobId: string) => {
      setJobsError(null);
      try {
        await cancelJob(api, jobId);
        await refreshJobs();
      } catch (exc) {
        setJobsError(exc instanceof Error ? exc.message : String(exc));
      }
    },
    [api, refreshJobs],
  );

  const handleReevaluate = useCallback(
    async (runId: string) => {
      setRunBusyAction("reevaluate");
      setRunError(null);
      try {
        const nextRun = await reevaluateRun(api, runId);
        setActiveRun(nextRun);
        await refreshLibraryAndRuns();
        setActiveRunHistory(await listRuns(api, nextRun.artifact_sha256));
      } catch (exc) {
        setRunError(exc instanceof Error ? exc.message : String(exc));
      } finally {
        setRunBusyAction(null);
      }
    },
    [api, refreshLibraryAndRuns],
  );

  const handleExport = useCallback(
    async (runId: string, format: ExportFormat) => {
      setRunBusyAction(`export-${format}`);
      setRunError(null);
      try {
        await downloadExport(api, runId, format);
      } catch (exc) {
        setRunError(exc instanceof Error ? exc.message : String(exc));
      } finally {
        setRunBusyAction(null);
      }
    },
    [api],
  );

  const handleCompare = useCallback(
    async (baseId: string, targetId: string) => {
      setRoute("diff");
      setDiffBaseId(baseId);
      setDiffTargetId(targetId);
      setDiffLoading(true);
      setDiffError(null);
      try {
        setDiffReport(await getDiff(api, baseId, targetId));
      } catch (exc) {
        setDiffError(exc instanceof Error ? exc.message : String(exc));
      } finally {
        setDiffLoading(false);
      }
    },
    [api],
  );

  if (sessionState === "loading") {
    return (
      <main className="auth-gate">
        <div className="auth-card">
          <h1>AppPrism</h1>
          <p className="cell-secondary">Establishing local loopback session…</p>
        </div>
      </main>
    );
  }

  if (sessionState === "error") {
    return (
      <main className="auth-gate">
        <div className="auth-card">
          <h1>Session unavailable</h1>
          <p>{sessionError ?? "Could not connect to the local AppPrism service."}</p>
          <p className="cell-secondary">
            Restart the workspace with <code>appprism open</code> to issue a fresh bootstrap link.
          </p>
        </div>
      </main>
    );
  }

  const pageMeta: Record<NavRoute, { title: string; subtitle: string }> = {
    library: {
      title: "Library",
      subtitle: "Imported APK & split bundle catalog with latest static evidence",
    },
    run: {
      title: activeRun?.package_name ?? "Analysis Report",
      subtitle: activeRun
        ? `Run ${activeRun.id.slice(0, 8)} · KB v${activeRun.knowledge_version}`
        : "Static evidence report",
    },
    queue: {
      title: "Queue",
      subtitle: "Background isolated worker execution log",
    },
    diff: {
      title: "Compare",
      subtitle: "Semantic version and rule-change diff between two runs",
    },
    sources: {
      title: "Sources",
      subtitle: "Verified F-Droid repository import",
    },
  };

  return (
    <div className="shell">
      <Sidebar
        route={route}
        onNavigate={(next) => {
          setRoute(next);
          if (next === "library") void refreshLibraryAndRuns();
          if (next === "queue") void refreshJobs();
          if (next === "diff") void refreshLibraryAndRuns();
        }}
        libraryCount={apps.length}
        activeJobCount={activeJobCount}
        worker={worker}
        knowledge={knowledge}
        version={version}
      />
      <div className="main">
        <Topbar
          title={pageMeta[route].title}
          subtitle={pageMeta[route].subtitle}
          theme={theme}
          onToggleTheme={() => setTheme((prev) => (prev === "light" ? "dark" : "light"))}
          onOpenImport={() => setImportOpen(true)}
        />
        <main className="content">
          {route === "library" ? (
            <LibraryPage
              items={apps}
              loading={appsLoading}
              error={appsError}
              analyzingSha={analyzingSha}
              onAnalyze={(sha) => void handleAnalyze(sha)}
              onOpenRun={(runId) => void openRun(runId)}
              onDelete={(sha) => void handleDelete(sha)}
              onOpenImport={() => setImportOpen(true)}
            />
          ) : null}

          {route === "run" ? (
            <RunDetailPage
              run={activeRun}
              history={activeRunHistory}
              loading={runLoading}
              error={runError}
              busyAction={runBusyAction}
              onBack={() => setRoute("library")}
              onSelectRun={(runId) => void openRun(runId)}
              onReevaluate={(runId) => void handleReevaluate(runId)}
              onExport={(runId, fmt) => void handleExport(runId, fmt)}
              onCompare={(baseId, targetId) => void handleCompare(baseId, targetId)}
            />
          ) : null}

          {route === "queue" ? (
            <QueuePage
              jobs={jobs}
              loading={jobsLoading}
              error={jobsError}
              onCancel={(jobId) => void handleCancelJob(jobId)}
              onOpenRun={(runId) => void openRun(runId)}
              onRefresh={() => void refreshJobs()}
            />
          ) : null}

          {route === "diff" ? (
            <DiffPage
              runs={allRuns}
              baseId={diffBaseId}
              targetId={diffTargetId}
              report={diffReport}
              loading={diffLoading}
              error={diffError}
              onCompare={(baseId, targetId) => void handleCompare(baseId, targetId)}
            />
          ) : null}

          {route === "sources" ? (
            <SourcesPage
              api={api}
              onImported={async (sha, autoAnalyze) => {
                await refreshLibraryAndRuns();
                if (autoAnalyze) {
                  await handleAnalyze(sha);
                } else {
                  setRoute("library");
                }
              }}
            />
          ) : null}
        </main>
      </div>

      <ImportModal
        api={api}
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImported={() => void refreshLibraryAndRuns()}
      />
    </div>
  );
}

export default App;
