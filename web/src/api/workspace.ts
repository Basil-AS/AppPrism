import type { ApiClient } from "../session";
import { readErrorDetail } from "../session";
import type {
  ArtifactItem,
  DiffReport,
  ExportFormat,
  FdroidAppItem,
  FdroidVersionItem,
  JobItem,
  KnowledgeInfo,
  RunDetail,
  RunSummary,
  WorkerStatus,
} from "./types";

export async function listApps(api: ApiClient): Promise<ArtifactItem[]> {
  const response = await api.request("/api/v1/apps");
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "Failed to load library"));
  }
  const body = (await response.json()) as { items?: ArtifactItem[] };
  if (!Array.isArray(body.items)) {
    throw new Error("Library response is invalid");
  }
  return body.items;
}

export async function uploadArtifact(
  api: ApiClient,
  file: File,
): Promise<ArtifactItem> {
  const form = new FormData();
  form.append("file", file, file.name);
  const response = await api.request("/api/v1/import", {
    method: "POST",
    body: form,
  });
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, `Import failed for ${file.name}`));
  }
  return (await response.json()) as ArtifactItem;
}

export async function deleteArtifact(api: ApiClient, sha256: string): Promise<void> {
  const response = await api.request(`/api/v1/artifacts/${sha256}`, {
    method: "DELETE",
  });
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "Failed to delete artifact"));
  }
}

export async function enqueueJob(
  api: ApiClient,
  sha256: string,
  options: { idempotencyKey?: string; requireContainer?: boolean } = {},
): Promise<JobItem> {
  const payload: Record<string, unknown> = {};
  if (options.idempotencyKey) {
    payload.idempotency_key = options.idempotencyKey;
  }
  if (options.requireContainer) {
    payload.require_container = true;
  }
  const response = await api.request(`/api/v1/artifacts/${sha256}/jobs`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "Failed to queue analysis"));
  }
  return (await response.json()) as JobItem;
}

export async function listJobs(api: ApiClient): Promise<JobItem[]> {
  const response = await api.request("/api/v1/jobs?limit=100");
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "Failed to load analysis queue"));
  }
  const body = (await response.json()) as { items?: JobItem[] };
  return Array.isArray(body.items) ? body.items : [];
}

export async function cancelJob(api: ApiClient, jobId: string): Promise<JobItem> {
  const response = await api.request(`/api/v1/jobs/${jobId}/cancel`, {
    method: "POST",
  });
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "Failed to cancel job"));
  }
  return (await response.json()) as JobItem;
}

export async function listRuns(
  api: ApiClient,
  artifactSha256?: string,
): Promise<RunSummary[]> {
  const path = artifactSha256
    ? `/api/v1/artifacts/${artifactSha256}/runs`
    : "/api/v1/runs?limit=200";
  const response = await api.request(path);
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "Failed to load analysis runs"));
  }
  const body = (await response.json()) as { items?: RunSummary[] };
  return Array.isArray(body.items) ? body.items : [];
}

export async function getRun(api: ApiClient, runId: string): Promise<RunDetail> {
  const response = await api.request(`/api/v1/runs/${runId}`);
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "Failed to load analysis report"));
  }
  return (await response.json()) as RunDetail;
}

export async function reevaluateRun(
  api: ApiClient,
  runId: string,
): Promise<RunDetail> {
  const response = await api.request(`/api/v1/runs/${runId}/reevaluate`, {
    method: "POST",
  });
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "KB re-evaluation failed"));
  }
  return (await response.json()) as RunDetail;
}

export async function downloadExport(
  api: ApiClient,
  runId: string,
  format: ExportFormat,
): Promise<void> {
  const response = await api.request(
    `/api/v1/runs/${runId}/export?format=${encodeURIComponent(format)}`,
  );
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "Export failed"));
  }
  const blob = await response.blob();
  const ext = format === "sarif" ? "sarif.json" : format === "markdown" ? "md" : format;
  const filename = `appprism-${runId.slice(0, 8)}.${ext}`;
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function getDiff(
  api: ApiClient,
  baseRunId: string,
  targetRunId: string,
): Promise<DiffReport> {
  const response = await api.request(
    `/api/v1/diff?base=${encodeURIComponent(baseRunId)}&target=${encodeURIComponent(targetRunId)}`,
  );
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "Comparison failed"));
  }
  return (await response.json()) as DiffReport;
}

export async function getWorkerStatus(api: ApiClient): Promise<WorkerStatus> {
  const response = await api.request("/api/v1/analysis/worker");
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "Worker probe failed"));
  }
  return (await response.json()) as WorkerStatus;
}

export async function getKnowledgeInfo(api: ApiClient): Promise<KnowledgeInfo> {
  const response = await api.request("/api/v1/knowledge");
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "KB info unavailable"));
  }
  return (await response.json()) as KnowledgeInfo;
}

export async function searchFdroid(
  api: ApiClient,
  query: string,
  includeArchive: boolean,
  signal?: AbortSignal,
): Promise<FdroidAppItem[]> {
  const response = await api.request("/api/v1/sources/fdroid/search", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query, include_archive: includeArchive }),
    signal,
  });
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "F-Droid search failed"));
  }
  const body = (await response.json()) as { items?: FdroidAppItem[] };
  return Array.isArray(body.items) ? body.items : [];
}

export async function loadFdroidVersions(
  api: ApiClient,
  packageName: string,
  includeArchive: boolean,
  signal?: AbortSignal,
): Promise<FdroidVersionItem[]> {
  const qs = includeArchive ? "?include_archive=true" : "";
  const response = await api.request(
    `/api/v1/sources/fdroid/apps/${encodeURIComponent(packageName)}/versions${qs}`,
    { signal },
  );
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "Failed to load versions"));
  }
  const body = (await response.json()) as { versions?: FdroidVersionItem[] };
  return Array.isArray(body.versions) ? body.versions : [];
}

export async function downloadFdroidVersion(
  api: ApiClient,
  packageName: string,
  versionCode: number,
  includeArchive: boolean,
): Promise<ArtifactItem> {
  const response = await api.request("/api/v1/sources/fdroid/download", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      package_name: packageName,
      version_code: versionCode,
      include_archive: includeArchive,
    }),
  });
  if (!response.ok) {
    throw new Error(await readErrorDetail(response, "F-Droid download failed"));
  }
  return (await response.json()) as ArtifactItem;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  return `${mb.toFixed(2)} MB`;
}

export function formatShortDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function isValidArtifactFile(file: Pick<File, "name" | "size">): string | null {
  const lower = file.name.toLowerCase();
  const dot = lower.lastIndexOf(".");
  if (dot <= 0) return "Unsupported file type";
  const ext = lower.slice(dot);
  if (![".apk", ".apks", ".xapk", ".apkm"].includes(ext)) {
    return "Unsupported file type";
  }
  if (file.size <= 0) {
    return "File is empty";
  }
  return null;
}
