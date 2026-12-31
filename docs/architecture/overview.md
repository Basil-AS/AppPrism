# AppPrism: product and architecture

## Product direction

AppPrism is a local-first, open-source research workspace for Android applications and their evolution. Its core value is reproducible static inspection of manifests, permissions, code references, SDKs, identifiers/fingerprinting, VPN/proxy checks, network security configurations, anti-analysis indicators, and native ELF libraries. APK acquisition and archive handling are supporting capabilities.

The product answers what was observed, in which exact build/member and coordinate (`DexLocation`, `ManifestLocation`, `NativeLocation`, `ResourceLocation`, `ArchiveLocation`), by which extractor and knowledge pack version, with what coverage and limitations, and how results change across versions. It never infers malicious intent, runtime execution, or confirmed data transmission from static `E0`/`E1` matches.

## Current state (v0.2.0)

- **Backend & Storage:** FastAPI loopback service (`127.0.0.1`), SQLite in `WAL` mode with `foreign_keys = ON` (schema v3), content-addressed SHA-256 blob store, `RunsStore` (immutable `analysis_runs` + gzip-compressed `analysis_observations` for instant KB-only re-evaluation), `BuildStore` (synced on every analyzed run), and single-worker `JobRunner` with idempotency keys, cancellation, and restart recovery.
- **Static Engine & KB:** Pure-Python `appprism-static 2.0.0` (AXML, NSC, streaming per-DEX scanning for DEX 035–041 with intraprocedural constant propagation, ELF32/ELF64 inspection, framework detection, `resources.arsc` URLs, and v1/v2/v3 signatures with `apksigner` when available) paired with modular **KB v2** (`229` rules across `12` categories and `24` data categories).
- **Isolation:** Cross-platform capability-based `worker_supervisor.py` selecting Docker/Podman hardened containers (`--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--ipc=none`, memory/PID limits, UID `1000:1000`), Linux `bwrap` namespace sandbox, or explicit `process_sandbox` fallback (disabled when `--require-container` is set).
- **Presentation & CLI:** Modular React/TypeScript workspace UI v2 (light/dark themes, reload-safe `HttpOnly; SameSite=Strict` cookie + `X-AppPrism-CSRF`, strict CSP, 5-tab report inspector, live queue, diff viewer, F-Droid browser with OpenSSL CMS verification) and full CLI (`open`, `serve`, `analyze`, `import`, `list`, `diff`, `export`, `gc`, `setup-worker`, `doctor`).
- **Comparison & Exports:** Semantic `diff_runs()` flagging `scope_changed` / `toolchain_changed` and sanitized offline exports in JSON, SARIF 2.1.0, Markdown, and HTML.

```mermaid
flowchart TD
  UI["Web UI v2 / CLI (127.0.0.1)"] --> API["FastAPI (Cookie/CSRF + CSP)"]
  API --> CAT["Catalog (SHA-256 blobs)"]
  API --> QUEUE["JobRunner (SQLite Queue)"]
  API --> FD["F-Droid Adapter (OpenSSL CMS)"]
  FD --> CAT
  QUEUE --> SUP["Worker Supervisor (Docker / Podman / bwrap / Process)"]
  SUP --> ENG["appprism-static 2.0.0 (AXML / DEX / ELF / Sig)"]
  ENG --> KB["KB v2 Evaluator (229 rules)"]
  KB --> STORE["RunsStore (WAL) + BuildStore"]
  STORE --> OUT["Diff / Export (JSON, SARIF, MD, HTML)"]
  OUT --> UI
```

## Security and privacy principles

- Loopback-only binding (`127.0.0.1`), `Origin` / `Referer` / `Sec-Fetch-Site` enforcement, `HttpOnly; SameSite=Strict` session cookies, `X-AppPrism-CSRF` token on mutations, strict `default-src 'self'` CSP, and zero external CDNs or telemetry.
- Streaming multipart upload limits, JSON body cap (1 MiB), ZIP compression-ratio validation across all members, and `O_NOFOLLOW` blob reads.
- Untrusted APK parsing executes behind the worker isolation boundary whenever Docker/Podman is available (`--require-container` enforces hard container requirement).
- All exports escape untrusted APK strings and omit host paths.

## Further reading

- [Acquisition, builds and split resolution](acquisition-and-analysis.md)
- [Analysis pipeline and worker contract](analysis-pipeline.md)
- [Evidence model and knowledge base](evidence-and-knowledge-base.md)
- [Roadmap](../roadmap.md) and [implementation plan](../implementation-plan.md)
