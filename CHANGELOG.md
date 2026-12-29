# Changelog

All notable changes to AppPrism are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-29

### Added
- **Binary static engine v2 (`appprism-static 2.0.0`)**: pure-Python AXML manifest parser, Network Security Config parser, streaming per-DEX bytecode scanner (DEX 035–041) with intraprocedural constant propagation, ELF32/ELF64 inspector (PIE/NX/RELRO, JNI exports, framework detection), `resources.arsc` URL extraction, and v1/v2/v3 APK signature verification (`apksigner` integration).
- **Modular Knowledge Base v2**: `229` rules across `12` categories and `24` data categories in `src/appprism/knowledge/packs/`, with O(1) lookup tables, strict DNS domain normalization, and typed coordinates (`DexLocation`, `ManifestLocation`, `NativeLocation`, `ResourceLocation`, `ArchiveLocation`).
- **Cross-platform capability-based worker isolation**: Docker/Podman hardened containers (`--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--ipc=none`, cgroup memory/PID limits, UID 1000:1000), Linux Bubblewrap (`bwrap`) fallback, and explicit `process_sandbox` fallback guarded by `--require-container`.
- **Persistence & background queue**: SQLite `WAL` mode, schema v3 (`analysis_runs`, gzipped `analysis_observations`, `analysis_jobs`), instant KB-only re-evaluation (`POST /api/v1/runs/{id}/reevaluate`), single-worker `JobRunner` with idempotency keys/cancellation/crash recovery, and live `BuildStore` synchronization.
- **Comparison & offline exports**: semantic `diff_runs()` with `scope_changed` and `toolchain_changed` flags; sanitized exports in JSON, SARIF 2.1.0, Markdown, and offline HTML (strict escaping, zero external resources).
- **Full CLI v2**: `analyze`, `import`, `list`, `diff`, `export`, `gc`, cross-platform `setup-worker`, enriched `doctor`, and `--no-browser` / `--print-bootstrap-url` on `open`.
- **Modular Research Workspace UI v2**: light/dark themes, reload-safe session cookie resume, Library with enriched metadata, 5-tab Report Inspector, live Queue polling, Diff viewer, F-Droid browser with `include_archive` toggle, and authenticated export downloads.

### Security & Fixes
- Verified F-Droid `index-v1.jar` CMS signatures with `openssl cms -verify -binary` before parsing index JSON; fixed header continuation parsing and added ZIP compression-ratio checks across all members.
- Hardened reload-safe sessions with `HttpOnly; SameSite=Strict` cookie + `X-AppPrism-CSRF` validation and `Sec-Fetch-Site` / `Referer` checks.
- Bounded JSON request body sizes (1 MiB) and streamed multipart uploads into private `0700` staging directories using `O_NOFOLLOW`.
- Fixed multi-level `parent_run_id` foreign-key deletion chains and SQLite `read_snapshot` consistency.

### Changed
- Removed brittle macOS-only exact-pin Colima/Lima runtime requirements in favor of capability-based cross-platform container supervision.
- Updated GitHub Actions CI matrix (`ubuntu-latest` + `macos-15`) and cross-platform release workflow with SHA256SUMS and CycloneDX SBOM generation.

## [0.1.0] - 2026-12-01

- Initial loopback catalog, F-Droid prototype, and recovery architecture baseline.
