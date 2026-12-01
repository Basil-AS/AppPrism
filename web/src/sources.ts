import type { ArtifactSummary } from "./catalog";

export type FdroidApp = {
  package_name: string;
  name: string;
  summary: string;
  version_count: number;
};

export type FdroidVersion = {
  version_code: number;
  version_name: string;
  size: number;
  sha256: string;
};

export type FdroidVersionList = {
  package_name: string;
  versions: FdroidVersion[];
};

export type FdroidDownloadResult = ArtifactSummary & {
  package_name: string;
  version_code: number;
  app_name: string;
};

type LocalApi = {
  request(path: string, init?: RequestInit): Promise<Response>;
};

export async function searchFdroid(api: LocalApi, query: string): Promise<FdroidApp[]> {
  const response = await api.request("/api/v1/sources/fdroid/search", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query }),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(readError(data, "F-Droid search failed"));
  if (!data || !Array.isArray(data.items) || !data.items.every(isFdroidApp)) {
    throw new Error("F-Droid search response is invalid");
  }
  return data.items as FdroidApp[];
}

export async function loadFdroidVersions(
  api: LocalApi,
  packageName: string,
): Promise<FdroidVersionList> {
  const response = await api.request(
    `/api/v1/sources/fdroid/apps/${encodeURIComponent(packageName)}/versions`,
  );
  const data = await response.json();
  if (!response.ok) throw new Error(readError(data, "Could not load versions"));
  if (
    !data ||
    data.package_name !== packageName ||
    !Array.isArray(data.versions) ||
    !data.versions.every(isFdroidVersion)
  ) {
    throw new Error("F-Droid versions response is invalid");
  }
  return data as FdroidVersionList;
}

export async function downloadFdroidVersion(
  api: LocalApi,
  packageName: string,
  versionCode: number,
): Promise<FdroidDownloadResult> {
  const response = await api.request("/api/v1/sources/fdroid/download", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ package_name: packageName, version_code: versionCode }),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(readError(data, "Could not download F-Droid version"));
  if (!isFdroidDownloadResult(data)) throw new Error("F-Droid download response is invalid");
  if (data.package_name !== packageName || data.version_code !== versionCode) {
    throw new Error("F-Droid download response does not match the requested version");
  }
  return data as FdroidDownloadResult;
}

function isFdroidApp(value: unknown): value is FdroidApp {
  if (!value || typeof value !== "object") return false;
  const app = value as Record<string, unknown>;
  return (
    typeof app.package_name === "string" &&
    typeof app.name === "string" &&
    typeof app.summary === "string" &&
    Number.isInteger(app.version_count) &&
    Number(app.version_count) >= 0
  );
}

function isFdroidVersion(value: unknown): value is FdroidVersion {
  if (!value || typeof value !== "object") return false;
  const version = value as Record<string, unknown>;
  return (
    Number.isInteger(version.version_code) &&
    typeof version.version_name === "string" &&
    Number.isSafeInteger(version.size) &&
    Number(version.size) > 0 &&
    typeof version.sha256 === "string" &&
    /^[a-f0-9]{64}$/i.test(version.sha256)
  );
}

function isFdroidDownloadResult(value: unknown): value is FdroidDownloadResult {
  if (!value || typeof value !== "object") return false;
  const result = value as Record<string, unknown>;
  return (
    typeof result.sha256 === "string" &&
    /^[a-f0-9]{64}$/i.test(result.sha256) &&
    Number.isSafeInteger(result.size) &&
    Number(result.size) > 0 &&
    ["apk", "bundletool_apks", "sai_apks", "xapk", "apkm"].includes(String(result.container_kind)) &&
    typeof result.imported_at === "string" &&
    Number.isInteger(result.provenance_count) &&
    typeof result.package_name === "string" &&
    Number.isInteger(result.version_code) &&
    typeof result.app_name === "string"
  );
}

function readError(data: unknown, fallback: string): string {
  if (data && typeof data === "object" && "detail" in data) {
    const detail = (data as { detail?: unknown }).detail;
    if (typeof detail === "string") return detail;
  }
  return fallback;
}
