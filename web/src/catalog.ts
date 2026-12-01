export type ArtifactSummary = {
  sha256: string;
  size: number;
  container_kind: "apk" | "bundletool_apks" | "sai_apks" | "xapk" | "apkm";
  imported_at: string;
  provenance_count: number;
};

type LocalApi = {
  request(path: string, init?: RequestInit): Promise<Response>;
};

const SUPPORTED_EXTENSIONS = new Set(["apk", "apks", "xapk", "apkm"]);
export const MAX_ARTIFACT_BYTES = 2 * 1024 * 1024 * 1024;
export const MAX_BATCH_BYTES = 8 * 1024 * 1024 * 1024;

export function validateArtifactFile(file: Pick<File, "name" | "size">) {
  const extension = file.name.split(".").pop()?.toLowerCase() ?? "";
  if (!SUPPORTED_EXTENSIONS.has(extension)) {
    return { valid: false, reason: "unsupported" as const };
  }
  if (!Number.isSafeInteger(file.size) || file.size <= 0) {
    return { valid: false, reason: "empty" as const };
  }
  if (file.size > MAX_ARTIFACT_BYTES) {
    return { valid: false, reason: "limit" as const };
  }
  return { valid: true as const };
}

export function appendSelectedFiles(current: File[], incoming: File[]): File[] {
  const seen = new Set(current);
  return [...current, ...incoming.filter((file) => !seen.has(file))];
}

export async function loadArtifacts(api: LocalApi): Promise<ArtifactSummary[]> {
  const response = await api.request("/api/v1/apps");
  const data = await response.json();
  if (!response.ok) throw new Error(readError(data, "Could not load the library"));
  if (!data || !Array.isArray(data.items)) {
    throw new Error("The local library response is invalid");
  }
  return data.items as ArtifactSummary[];
}

export async function importFiles(
  api: LocalApi,
  files: File[],
  limits: { maxBytes?: number } = {},
): Promise<{ imported: ArtifactSummary[]; failures: { filename: string; error: string }[] }> {
  const maxBytes = limits.maxBytes ?? MAX_BATCH_BYTES;
  let total = 0;
  const validFiles: File[] = [];
  const failures: { filename: string; error: string }[] = [];
  for (const file of files) {
    const validation = validateArtifactFile(file);
    if (!validation.valid) {
      failures.push({
        filename: file.name,
        error:
          validation.reason === "unsupported"
            ? "Unsupported file type"
            : validation.reason === "limit"
              ? "File exceeds the size limit"
              : "File is empty",
      });
      continue;
    }
    total += file.size;
    validFiles.push(file);
  }
  if (total > maxBytes) throw new Error("Selected files exceed the batch size limit");

  const imported: ArtifactSummary[] = [];
  for (const file of validFiles) {
    const body = new FormData();
    body.append("file", file, file.name);
    try {
      const response = await api.request("/api/v1/import", {
        method: "POST",
        body,
      });
      const data = await response.json();
      if (!response.ok) throw new Error(readError(data, `Could not import ${file.name}`));
      if (!data || typeof data.sha256 !== "string") {
        throw new Error("The local service returned an invalid response");
      }
      imported.push(data as ArtifactSummary);
    } catch (cause) {
      failures.push({
        filename: file.name,
        error: cause instanceof Error ? cause.message : "Import failed",
      });
    }
  }
  return { imported, failures };
}

function readError(data: unknown, fallback: string): string {
  if (data && typeof data === "object" && "detail" in data) {
    const detail = (data as { detail?: unknown }).detail;
    if (typeof detail === "string") return detail;
  }
  return fallback;
}
