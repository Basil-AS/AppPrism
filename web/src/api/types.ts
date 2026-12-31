export type ContainerKind = "apk" | "bundletool_apks" | "sai_apks" | "xapk" | "apkm";

export type ArtifactItem = {
  sha256: string;
  size: number;
  container_kind: ContainerKind;
  imported_at: string;
  provenance_count: number;
  source?: string | null;
  reference?: string | null;
  member_count?: number;
  latest_run_id?: string | null;
  latest_status?: "completed" | "partial" | "failed" | null;
  package_name?: string | null;
  version_name?: string | null;
  version_code?: string | null;
  finding_count?: number | null;
  category_counts?: Record<string, number> | null;
  signature_state?: string | null;
  isolation_level?: string | null;
  latest_analyzed_at?: string | null;
};

export type FindingV2 = {
  rule_id: string;
  category_id: string;
  claim: string;
  observed_value: string;
  evidence_tier: "E0" | "E1";
  confidence: "low" | "medium" | "high";
  status: "candidate";
  version_status: string;
  source_ids: string[];
  data_categories: string[];
  location: string;
  android_api_min: number | null;
  limitations: string;
  resolved_args?: Record<string, string | number>;
};

export type PermissionDecl = {
  name: string;
  max_sdk_version?: number | null;
};

export type ComponentInfo = {
  kind: string;
  name: string;
  exported: boolean | null;
  permission?: string | null;
  intent_actions?: string[];
};

export type ManifestDict = {
  package_name?: string | null;
  version_name?: string | null;
  version_code?: number | null;
  long_version_code?: number | null;
  min_sdk?: number | null;
  target_sdk?: number | null;
  compile_sdk?: number | null;
  split_name?: string | null;
  is_feature_split?: boolean;
  config_for_split?: string | null;
  uses_splits?: string[];
  debuggable?: boolean | null;
  allow_backup?: boolean | null;
  uses_cleartext_traffic?: boolean | null;
  request_legacy_external_storage?: boolean | null;
  permissions?: PermissionDecl[];
  components?: ComponentInfo[];
  queries_packages?: string[];
};

export type NetworkSecurityConfigDict = {
  source_path?: string;
  cleartext_permitted?: boolean | null;
  trusts_user_certs?: boolean;
  trusts_system_certs?: boolean;
  pinned_domains?: string[];
  cleartext_domains?: string[];
} | null;

export type SignatureDict = {
  state?: string;
  current_signer_sha256s?: string[];
  certificate_sha256s?: string[];
  schemes?: string[];
  verifier_name?: string | null;
  verifier_version?: string | null;
  diagnostics?: string[];
};

export type NativeLibraryDict = {
  path: string;
  abi?: string;
  sha256?: string;
  elf_class?: number;
  pie?: boolean;
  nx?: boolean;
  relro?: string;
  jni_exports?: string[];
  notable_imports?: string[];
  markers?: string[];
  urls?: string[];
};

export type NativeDict = {
  frameworks?: string[];
  abis?: string[];
  libraries?: NativeLibraryDict[];
  asset_urls?: string[];
};

export type PermissionUsageRow = {
  permission: string;
  max_sdk_version?: number | null;
  evidence_status: "api_reference_found" | "declared_only" | "not_mapped";
  matched_rules: string[];
};

export type MemberReportV2 = {
  sha256: string;
  member_name: string;
  package_name: string | null;
  version_name: string | null;
  version_code: number | null;
  status: "complete" | "partial";
  manifest: ManifestDict;
  network_security_config: NetworkSecurityConfigDict;
  signature: SignatureDict;
  native: NativeDict;
  domains: string[];
  sdks: string[];
  permission_usage: PermissionUsageRow[];
  coverage: {
    dex_files?: number;
    parsed_dex_files?: number;
    dex_versions?: string[];
    methods?: number;
    callsites?: number;
    field_references?: number;
    strings?: number;
    findings_truncated?: boolean;
    warnings?: string[];
    limits?: Record<string, number>;
  };
  findings: FindingV2[];
};

export type AnalysisDocumentV2 = {
  schema_version: 2;
  config_sha256: string;
  artifact_sha256: string | null;
  extractor: { name: string; version: string };
  knowledge: { version: string; sha256: string };
  status: "completed" | "partial";
  coverage: {
    finding_limit: number;
    findings_truncated: boolean;
    observations_dropped?: boolean;
  };
  members: MemberReportV2[];
};

export type RunSummary = {
  id: string;
  artifact_sha256: string;
  parent_run_id: string | null;
  config_sha256: string;
  extractor_name: string;
  extractor_version: string;
  knowledge_version: string;
  knowledge_sha256: string;
  isolation_backend: string;
  isolation_level: string;
  status: "completed" | "partial" | "failed";
  package_name: string | null;
  version_name: string | null;
  version_code: string | null;
  signature_state: string | null;
  finding_count: number;
  category_counts: Record<string, number>;
  created_at: string;
  has_observations: boolean;
};

export type RunDetail = RunSummary & {
  document: AnalysisDocumentV2;
};

export type JobItem = {
  id: string;
  artifact_sha256: string;
  idempotency_key: string | null;
  status:
    | "queued"
    | "running"
    | "completed"
    | "partial"
    | "failed"
    | "cancelled"
    | "unavailable";
  run_id: string | null;
  reason: string | null;
  require_container: boolean;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
};

export type WorkerStatus = {
  available: boolean;
  reason: string;
  backend: string;
  isolation_level: string;
  image_id: string | null;
  capabilities?: Record<string, unknown>;
  warnings?: string[];
};

export type KnowledgeInfo = {
  id: string;
  version: string;
  sha256: string;
  rule_count: number;
  categories: { id: string; label?: string; name?: string }[];
  data_categories: string[];
  source_count: number;
};

export type DiffManifestChange = {
  field: string;
  base: unknown;
  target: unknown;
};

export type DiffFinding = {
  rule_id: string;
  category_id: string;
  observed_value: string;
  claim: string;
  evidence_tier: "E0" | "E1";
  confidence: "low" | "medium" | "high";
  data_categories: string[];
};

export type DiffReport = {
  base: {
    run_id: string;
    artifact_sha256: string;
    package_name: string | null;
    version_name: string | null;
    version_code: string | null;
    signature_state: string | null;
    member_count: number;
    finding_count: number;
    extractor_version: string;
    knowledge_version: string;
    knowledge_sha256: string;
    created_at: string;
  };
  target: DiffReport["base"];
  scope_changed: boolean;
  toolchain_changed: boolean;
  manifest_changes: DiffManifestChange[];
  permissions: { added: string[]; removed: string[]; unchanged_count: number };
  sdks: { added: string[]; removed: string[]; unchanged: string[] };
  domains: { added: string[]; removed: string[]; unchanged_count: number };
  native_libs: {
    added: string[];
    removed: string[];
    frameworks_added: string[];
    frameworks_removed: string[];
  };
  findings: { added: DiffFinding[]; removed: DiffFinding[]; unchanged_count: number };
};

export type FdroidAppItem = {
  package_name: string;
  name: string;
  summary: string;
  version_count: number;
};

export type FdroidVersionItem = {
  version_code: number;
  version_name: string | null;
  size: number;
  sha256: string;
};

export type ExportFormat = "json" | "sarif" | "markdown" | "html";
