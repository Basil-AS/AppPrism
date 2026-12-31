import type { ApiClient } from "./session";

type LocalApi = Pick<ApiClient, "request">;

export type WorkerReadiness = { available: boolean; reason: string };

export type AnalysisFinding = {
  rule_id: string;
  category_id: string;
  claim: string;
  observed_value: string;
  evidence_tier: string;
  confidence: string;
  location: string;
  limitations: string;
};

export type AnalysisMember = {
  sha256: string;
  package_name: string | null;
  version_name: string | null;
  status: "complete" | "partial";
  coverage: {
    callsites: number;
    parsed_dex_files: number;
    dex_files: number;
    warnings: string[];
  };
  findings: AnalysisFinding[];
};

export type AnalysisDocument = {
  schema_version: 1;
  status: "completed" | "partial";
  coverage: { finding_limit: number; findings_truncated: boolean };
  members: AnalysisMember[];
};

export type AnalysisRun = {
  running: boolean;
  document?: AnalysisDocument;
  error?: string;
};

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isAnalysisMember(value: unknown): value is AnalysisMember {
  if (!isObject(value) || typeof value.sha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(value.sha256) ||
      (value.package_name !== null && typeof value.package_name !== "string") ||
      (value.version_name !== null && typeof value.version_name !== "string") ||
      !["complete", "partial"].includes(String(value.status)) ||
      !isObject(value.coverage) || !Array.isArray(value.findings)) return false;
  const coverage = value.coverage;
  return isCount(coverage.callsites) && isCount(coverage.parsed_dex_files) &&
    isCount(coverage.dex_files) && Array.isArray(coverage.warnings) &&
    coverage.warnings.every((warning) => typeof warning === "string") &&
    value.findings.every((finding) => isObject(finding) && [
      "rule_id", "category_id", "claim", "observed_value", "evidence_tier",
      "confidence", "location", "limitations",
    ].every((key) => typeof finding[key] === "string"));
}

async function readResponse(response: Response, fallback: string): Promise<unknown> {
  let data: unknown;
  try {
    data = await response.json();
  } catch {
    throw new Error(`${fallback} (HTTP ${response.status}): the local service returned a non-JSON response`);
  }
  if (!response.ok) {
    throw new Error(isObject(data) && typeof data.detail === "string"
      ? data.detail : `${fallback} (HTTP ${response.status})`);
  }
  return data;
}

export async function loadWorkerReadiness(api: LocalApi): Promise<WorkerReadiness> {
  const data = await readResponse(await api.request("/api/v1/analysis/worker"), "Could not check the analysis worker");
  if (!isObject(data) || typeof data.available !== "boolean" || typeof data.reason !== "string") {
    throw new Error("The local service returned invalid worker status");
  }
  return { available: data.available, reason: data.reason };
}

export async function analyzeArtifact(api: LocalApi, sha256: string): Promise<AnalysisDocument> {
  if (!/^[a-f0-9]{64}$/.test(sha256)) throw new Error("Invalid artifact SHA-256");
  const data = await readResponse(await api.request(`/api/v1/artifacts/${sha256}/analysis`, {
    method: "POST",
  }), "Analysis failed");
  if (!isObject(data) || data.schema_version !== 1 ||
      (data.status !== "completed" && data.status !== "partial") ||
      !isObject(data.coverage) || !isCount(data.coverage.finding_limit) ||
      typeof data.coverage.findings_truncated !== "boolean" ||
      !Array.isArray(data.members) || !data.members.length ||
      !data.members.every(isAnalysisMember)) {
    throw new Error("The local service returned invalid analysis evidence");
  }
  return data as AnalysisDocument;
}
