# AppPrism Local Analysis Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans for each task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a usable macOS-first local browser app for private APK import, reproducible static analysis, evidence review, batch operation, and version/app comparisons.

**Architecture:** A single local Python service owns SQLite/content storage, bounded worker jobs, the knowledge pack, and a loopback-only API. A compiled React/TypeScript browser UI talks only to that service. Untrusted parsers run in a Linux VM/container with deny-network and bounded file/resource access; the macOS host mounts only an isolated job directory into the VM. Analyzer adapters normalize immutable evidence records. MobSF/Quark/JADX are optional pinned workers and do not determine the main UI's verdict.

**Tech Stack:** Python 3.13, FastAPI/Uvicorn, SQLite/FTS, Pydantic, React/TypeScript/Vite, pytest/Ruff, Vitest/Testing Library, GitHub Actions.

**Spec:** [`docs/superpowers/specs/2026-12-01-appprism-platform-design.md`](../specs/2026-12-01-appprism-platform-design.md), [`docs/architecture/overview.md`](../../architecture/overview.md), [`docs/architecture/evidence-and-knowledge-base.md`](../../architecture/evidence-and-knowledge-base.md), [`docs/architecture/acquisition-and-analysis.md`](../../architecture/acquisition-and-analysis.md).

## Global Constraints

- macOS 15+ arm64 is the supported first platform; Linux support remains a separate validated milestone.
- The service binds to loopback only; its browser UI has no CDN/runtime network dependency.
- Untrusted APKs are never parsed outside a reviewed deny-network sandbox; if the host cannot enforce containment, analysis is disabled and import-only still works.
- APK bytes remain unchanged and local; no uploaded binaries, user secrets, private reports, or local research attachments enter public Git/CI.
- Findings distinguish E0 presence, E1 callsite, E2 inferred static path, E3 observation; MVP emits no E3 claims because dynamic analysis is not implemented.
- Sources with unverified terms/actions are manual-only or disabled. F-Droid JSON API is not a download/verification channel.
- Every analysis is immutable and records artifact/tool/profile/KB/config hashes; updates create new runs.
- Feature work uses short-lived `feature/*` branches and PRs into `develop`; merge requires reviewer and passing applicable CI.
- GPL/AGPL reuse is allowed by the user, with license and distribution obligations recorded before bundling/linking.

## Review Focus

- Malformed ZIP/APK names, decompression bombs, duplicate members, symlinks, huge DEX/multidex and truncation: owned by Tasks 2–4 tests.
- Browser cross-origin requests/CSRF, local port probing, hostile filenames and report escaping: owned by Task 1/8 tests.
- Parser crash, sandbox escape/network attempt, timeout, cancellation and cleanup: owned by Task 3 tests.
- Stale KB vs changed APK vs changed analyzer: owned by Task 6 tests.
- Partial split sets, malformed certificate data, unsigned/invalid signatures: owned by Task 2 tests.

---

### Task 1: Product skeleton and CI gates

**Files:**
- Create: `pyproject.toml`, `uv.lock`, `.python-version`, `src/appprism/__init__.py`, `src/appprism/cli.py`, `tests/test_cli.py`, `README.md`
- Create: `web/package.json`, `web/package-lock.json`, `web/index.html`, `web/vite.config.ts`, `web/tsconfig.json`, `web/src/main.tsx`, `web/src/App.tsx`, `web/src/style.css`
- Create: `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`
- Modify: `.gitignore`, `.github/workflows/docs.yml`, `scripts/check_markdown_links.py`, `tests/test_docs_links.py`

**Interfaces:**
- Project code and documentation use `GPL-3.0-or-later`; each optional analyzer and knowledge dataset retains its own license/provenance record.
- `appprism --version` prints the installed package version and exits 0.
- `appprism serve --host 127.0.0.1 --port <port>` starts only on loopback; a non-loopback bind requires a clear refusal.
- `appprism open` selects an available loopback port, starts the service and opens the default browser; Ctrl-C shuts down the service and its worker children.
- `npm run build` emits a static UI bundle under `web/dist`.

- [ ] Write `test_cli_rejects_non_loopback_bind`, `test_cli_reports_version`, and `test_open_uses_loopback_and_stops_cleanly` with a mocked browser opener.
- [ ] Run `uv run pytest tests/test_cli.py -q` and observe the expected failures.
- [ ] Implement CLI/package metadata and safe default server binding.
- [ ] Run `uv run pytest -q`, `uv run ruff check .`, `uv run ruff format --check .`, `cd web && npm ci && npm run build`.
- [ ] CI runs these checks on PRs into `develop`/`main`; release workflow builds versioned macOS artifacts on `v*` tags. The workflow verifies a cryptographic tag signature when the release key is configured; a tag's name alone is not treated as a signature.
- [ ] Commit `feat: add local app skeleton and CI gates`.

### Task 2: Catalog, blob store, and bounded container inventory

**Files:**
- Create: `src/appprism/db.py`, `src/appprism/models.py`, `src/appprism/archive.py`, `src/appprism/importer.py`, `src/appprism/bundles.py`
- Create: `tests/test_archive.py`, `tests/test_importer.py`, `tests/test_bundles.py`, `tests/fixtures/apk/README.md`
- Modify: `README.md`

**Interfaces:**
- `import_artifact(path: Path, source: SourceRecord | None) -> ImportResult` preserves exact outer bytes and returns SHA-256, size, detected container and provenance. Accept `.apk`, bundletool `.apks`, SAI `.apks`, supported `.xapk`, and supported `.apkm`; preserve every accepted member's exact bytes.
- Container inventory records candidate APK members and format metadata only. It does **not** infer package identity, signer, required splits, or runtime behavior before the isolated parser/verifier exists. Those results are separate evidence produced after Task 3 containment is proven.
- Source-backed layout details and versioned references are recorded in [bundle-format research](../../research/bundle-formats.md).
- `Artifact` and `ArtifactMember` are persisted in SQLite; bytes are stored at `<data_dir>/blobs/sha256/<first2>/<digest>`.
- Provenance events remain distinct from content-addressed blobs, so duplicate imports add provenance without duplicating bytes.

- [ ] Write tests for stable digest/dedup with two provenance events, traversal/absolute path/duplicate ZIP name/symlink/oversized expansion rejection, APKS bundletool-vs-SAI recognition, supported XAPK/APKM layouts, and byte-for-byte outer/member preservation using synthetic ZIP fixtures.
- [ ] Run `uv run pytest tests/test_archive.py tests/test_importer.py tests/test_bundles.py -q` and observe failures.
- [ ] Implement bounded container inspection and content-addressed storage; never rewrite or re-sign source bytes.
- [ ] Treat bundletool `.apks` (exactly one `toc.pb` or `toc.json`) and SAI `.apks` (`meta.sai_v1.json` or `meta.sai_v2.json`) as distinct formats. Treat XAPK/APKM layouts as distinct adapters, reject unknown layouts, cap member count and expanded bytes, and never trust archive metadata as APK identity.
- [ ] Keep ZIP-inventory tests synthetic and deterministic; do not invoke external APK parsers before Task 3 containment is proven.
- [ ] Validate that malformed or unsupported formats remain import errors, not clean scans.
- [ ] Run the targeted tests and all current tests.
- [ ] Commit `feat: add private content-addressed artifact catalog`.

### Task 3: Independent local-service and parser-isolation gates

This task has two independently testable deliverables. Browser/API security does not prove parser isolation, and a parser sandbox does not prevent browser CSRF or DNS rebinding.

#### Task 3a: Local API trust boundary

**Files:**
- Create: `src/appprism/api_security.py`, `tests/test_api_security.py`
- Modify: `src/appprism/cli.py`, `SECURITY.md`

**Interfaces:**
- `appprism open` creates a one-time 256-bit bootstrap secret held in process memory and opens `http://127.0.0.1:<port>/#<secret>`; same-origin UI consumes/removes the fragment and exchanges it once for an in-memory bearer token. No token is stored in SQLite, URLs after bootstrap, logs, or referrers.
- API rejects unexpected Host/Origin, requires bearer token for reads and mutations, checks same-origin on state-changing requests, sends restrictive CSP, and never accepts arbitrary caller-provided URLs/ports.

- [ ] Write local-service attack tests for hostile Host headers, DNS rebinding to loopback, browser Origin mismatch, CSRF, one-time token bootstrap/reuse, content security policy and requests to arbitrary local ports; require same-origin UI and no permissive CORS. Bind only `127.0.0.1`, never wildcard/IPv6 unspecified; serve UI and API on one origin.
- [ ] Run focused local API tests and packaged-service browser bootstrap tests; do not rely on CORS alone to block a hostile Origin.
- [ ] Commit the API boundary independently of worker isolation.

#### Task 3b: Parser isolation feasibility and implementation gate

**Files:**
- Create: `src/appprism/workers/runner.py`, a selected platform backend under `src/appprism/workers/`, `tests/test_worker_runner.py`, `tests/test_sandbox_macos.py`, and owned spike helpers under `scripts/isolation-spike/` as warranted.
- Modify: `SECURITY.md`

**Contract:**
- `run_isolated(command: Sequence[str], input_path: Path, job_dir: Path, limits: ResourceLimits) -> WorkerResult` uses argument arrays only and returns exit/output/timeout/resource/cleanup status.
- A worker sees a read-only input, a fresh job output area, minimal environment, no inherited credentials/SSH/home, deny-by-default network and DNS, bounded processes/output/files/time, and explicit cleanup.
- Spike outcomes: the generic Seatbelt probes still rejected a deny-default profile and found an outside-write in a broad profile. A QEMU-specific deny-default Seatbelt profile separately booted an ARM64 guest and parsed a real APK on macOS 27, with input/output, home/unlisted-read and network probes passing; it lacks host resource quotas, full adversarial path coverage, signed-image verification and macOS 15 CI proof. Colima/VZ passed owned filesystem, network/DNS, symlink, resource-cap, one-second timeout, child-process cleanup and narrow-mount persistence probes on macOS 27, but the project's hosted macOS 15 VZ check failed because VZ was unavailable on that runner. Apple's container CLI passed locally but is not a macOS 15 candidate because its networking support is unavailable there. These are local-host facts, not macOS 15 CI proof. See [`docs/research/parser-isolation-spike.md`](../../research/parser-isolation-spike.md) and [`QEMU follow-up`](../../research/qemu-no-nic-arm64-spike.md#strict-host-sandbox-parser-follow-up).
- Evaluate Colima/VZ and QEMU/Seatbelt behind the same worker-runtime interface instead of assuming one host backend exists everywhere. Pin runtime/kernel/guest package versions and verified digests/signatures, mount only a dedicated per-job root (never the user's home), give APK input a read-only mount and output a separate bounded writable mount, deny guest and host worker network, apply explicit guest and host CPU/memory/PID/file/open-file limits, and use an outer supervisor that kills descendants and force-removes the guest on timeout or cancellation. Keep analysis disabled until the selected backend passes supported-macOS CI, adversarial path/network/resource probes and cleanup tests.

- [ ] Write owned-helper tests for input read, job-only writes, home/SSH/Git sentinel reads, outside writes, socket/DNS, symlink/path escape, uncontrolled descendants, timeout, output cap and cleanup.
- [ ] Implement a pinned Colima/VZ or QEMU/Seatbelt backend selected by verified host capability, plus a worker supervisor with unique job roots, timeout/cancellation, capped output, descendant cleanup and a postcondition that no guest remains; keep runtime installation/setup explicit.
- [ ] Run positive and negative owned-helper and real-parser controls on supported macOS CI and current macOS: input read succeeds/input write fails; job output succeeds/outside writes and home/SSH/Git sentinel reads fail; DNS/TCP fail; symlink escape fails; host/guest memory/CPU/PID/file/open-file limits hold; timeout and cancellation leave no guest or descendants.
- [ ] Preserve the generic Seatbelt and App Sandbox failures as measured alternatives; assess the QEMU-specific deny-default profile separately. Continue API, knowledge, source, UI and fixture work independently while the CI gate is pending; do not expose APK-aware analysis outside a backend that passes the gates.
- [ ] Document only the measured boundary and its limits; keep analysis unavailable for any unproven worker path.
- [ ] Commit a gate result and selected implementation (or a precise, evidence-backed platform limitation) before running analyzers on downloaded APKs.

### Task 4: Fast static extraction and evidence schema

**Files:**
- Create: `src/appprism/analyzers/base.py`, `src/appprism/analyzers/apksleuth.py`, `src/appprism/analyzers/androguard.py`, `src/appprism/evidence.py`, `src/appprism/normalization.py`, `tests/test_apksleuth_adapter.py`, `tests/test_androguard_adapter.py`, `tests/test_evidence.py`
- Create: `knowledge/schema.json`, `knowledge/packs/rks-method-v1.yaml`, `knowledge/packs/android-api-v1.yaml`, `tests/fixtures/analysis/README.md`
- Create: `scripts/benchmark_analyzers.py`, `benchmarks/README.md`
- Modify: `pyproject.toml`, `docs/architecture/evidence-and-knowledge-base.md`

**Interfaces:**
- `Analyzer.run(artifact: ArtifactInput, context: RunContext) -> Sequence[Evidence]` never writes the DB directly.
- `Evidence` includes stable finding ID, E0/E1/E2 tier, source/tool/config/KB/artifact hashes, location, confidence rationale, and `limitations`.
- `KnowledgePack.compile(revision) -> KnowledgeSnapshot` is deterministic and license-gated.

- [ ] Write tests for ApkSleuth output from an owned synthetic APK, Androguard class/string extraction with absent/partial DEX fields, missing libmagic, JSON corruption and no implicit E2 promotion; write positive/negative rules for API presence vs callsite, unused permission, tracker SDK markers, VPN/proxy detection, telemetry fields, and source-to-network-sink links.
- [ ] Run `uv run pytest tests/test_apksleuth_adapter.py tests/test_androguard_adapter.py tests/test_evidence.py -q` and observe failure.
- [ ] Implement adapters and normalize upstream findings without copying upstream risk score into AppPrism severity. Perform APK manifest, signer and split identity parsing only after Task 3 containment passes. Bundle the tested libmagic runtime for macOS arm64; if unavailable, mark the DEX inventory stage unavailable.
- [ ] Add 12 stable RKS category IDs with source/version and the published check counts (sum 68). Map an individual check only where its definition is directly accessible, cited, license-reviewed and paired with a test fixture; mark the remaining checks `unmapped`, never claim 68 checks covered from category totals. Do not copy private per-app findings or unlicensed text/data.
- [ ] Add Android API taxonomy for identifiers, location, contacts/files/media, sensors, install inventory, network/VPN/proxy, background, anti-analysis and integrity; unknown intent stays unknown.
- [ ] Extend the existing one-APK tool spike to a reproducible corpus of at least 20 real open-source APKs including at least 6 large packages (>50 MiB), with each candidate drawn from a signature-verified repository index and hash-pinned. Keep APK binaries and per-app private evidence outside Git/CI. Include owned synthetic positive and negative APKs with exact expected outcomes.
- [ ] Compare ApkSleuth, Androguard, ApkHound, MobSF, JADX and Quark on the same permitted corpus: wall time, CPU time, peak RSS, cold setup, DEX/class/callsite/string coverage, tool errors and decompilation failures. Repeat runs and record versions, config, VM/container limits, artifact hash and availability/limitations; do not compare incomparable outputs as a single accuracy score.
- [ ] Measure precision/recall only on individually source-reviewed ground truth and owned fixtures. For real apps, label the claim scope and evidence tier; unknown/dead code and missing native coverage remain `unknown`, not false negatives. Include false-positive controls for benign VPN APIs, generic analytics, permission-only presence, unused code, ordinary loopback, and shared domains.
- [ ] Record benchmark methodology and compact aggregate results only. Never commit downloaded APKs, credentials, or per-app private analysis reports.
- [ ] Run targeted and full tests plus deterministic snapshot comparison.
- [ ] Commit `feat: add normalized evidence and curated knowledge packs`.

### Task 5: Analysis profiles, bounded batch jobs, and cache

**Files:**
- Create: `src/appprism/profiles.py`, `src/appprism/jobs.py`, `src/appprism/cache.py`, `tests/test_profiles.py`, `tests/test_jobs.py`, `tests/test_cache.py`
- Modify: `src/appprism/cli.py`, `src/appprism/db.py`

**Interfaces:**
- `enqueue_analysis(artifact_ids: Sequence[str], profile: Literal["quick","standard","deep"], options: RunOptions) -> JobGroup`.
- Run cache key includes member hashes, analyzer digest, profile/config, Android models and KB hash.
- Exact tool sets and limits: Quick = archive verifier + ApkSleuth manifest/certificate/native metadata + Androguard DEX classes/strings, 60s/512 MiB RSS, one APK at a time; Standard = Quick + curated AppPrism KB matching + pinned MobSF static scan with deny-egress and preloaded databases, 180s/1 GiB RSS, one heavy job at a time; Deep = Standard + explicitly selected Quark rule pack and/or JADX decompile, Quark 60s/1 GiB RSS and JADX 120s/3 GiB RSS. No profile runs a tool implicitly beyond its listed set. The test APK smoke showed MobSF fetches Maltrail/URLhaus updates; if a no-egress scan cannot use pinned local snapshots or report those checks as unavailable, MobSF is not part of Standard and the profile must be marked partial.

- [ ] Write tests for exact tool set/resource caps per profile, 100-file admission cap, aggregate byte cap, sequential heavy memory-slot scheduling, cancellation, per-file partial failure, stable cache hit, KB-only invalidation and unavailable threat-intel DB states.
- [ ] Run `uv run pytest tests/test_profiles.py tests/test_jobs.py tests/test_cache.py -q` and observe failures.
- [ ] Implement bounded in-process scheduler with persisted states; do not add Redis/Celery for one local user.
- [ ] Configure MobSF worker with egress denied and pinned local rule DB snapshot; surface missing/stale threat-intel rules as unavailable. Include it in Standard only after an offline test proves no updater/network call and report completeness is visible. Deep Quark/JADX remain explicit opt-ins with hard memory/timeout limits and separate license notices.
- [ ] Run tests with a mocked worker plus a local manual smoke on the permitted hash-pinned APK; do not add that APK to repository/CI.
- [ ] Commit `feat: add static profiles and bounded batch scheduler`.

### Task 6: Historical runs, cross-app comparison, and KB refresh

**Files:**
- Create: `src/appprism/diff.py`, `src/appprism/reanalysis.py`, `tests/test_diff.py`, `tests/test_reanalysis.py`
- Modify: `src/appprism/db.py`, `src/appprism/models.py`

**Interfaces:**
- `compare_runs(left: RunId, right: RunId) -> Comparison` labels `new_in_artifact|new_in_knowledge|removed|unchanged|not_comparable`.
- `reanalyse(run_id: RunId, target_kb_hash: str) -> RunId` creates a new run reusing only unaffected immutable stages.
- Cross-app comparisons never merge app identities and match exact normalized claim/signature IDs only.

- [ ] Write tests for artifact-only change, KB-only change, analyzer/model change, incomparable profile/scenario, two different packages, signer changes and removals.
- [ ] Run `uv run pytest tests/test_diff.py tests/test_reanalysis.py -q` and observe failures.
- [ ] Implement immutable comparison/reanalysis records and UI/API-ready serialization.
- [ ] Run targeted and full tests.
- [ ] Commit `feat: compare app history and reanalyse with new knowledge`.

### Task 7: Source actions, F-Droid index, and manual catalog

**Files:**
- Create: `src/appprism/sources/base.py`, `src/appprism/sources/fdroid.py`, `src/appprism/sources/manual.py`, `src/appprism/source_policy.py`, `tests/test_sources.py`, `tests/fixtures/fdroid-index/README.md`
- Modify: `docs/research/source-capability-matrix.md`, `src/appprism/cli.py`

**Interfaces:**
- Adapter capability and action policy is explicit: metadata search/list, resolve, fetch, local archive, automated refresh, redistribution, terms review date.
- F-Droid index verification pins trusted repository key and signature verifier; signed current and archive indexes drive name/package search, current/history listing, selected-version fetch, and user-selected all-version fetch. JSON API is display-only. Downloads verify index hash, exact APK bytes, signer/member consistency, then archive locally.
- Other eight sources default to `manual_only|disabled|unknown` until exact action permission is reviewed.

- [ ] Write offline fixture tests for signed-index success, wrong key, expired/stale index, no match, duplicate package, selected-version fetch, all-version selection, hash mismatch, 403/429 and explicit policy block. Fixture keys are synthetic, never production keys.
- [ ] Run `uv run pytest tests/test_sources.py -q` and observe failures.
- [ ] Implement F-Droid signed current/archive index search and authorized selected/all-version downloads plus manual links; no scraping, login/CAPTCHA/anti-bot bypass or unreviewed download routes.
- [ ] Run tests with mocked transport and an optional user-triggered metadata-only live check; tests/CI make no network request.
- [ ] Commit `feat: add policy-gated source catalog`.

### Task 8: Browser UI and core user flows

**Files:**
- Create: `prototypes/appprism-ui/index.html`, `prototypes/appprism-ui/styles.css`, `prototypes/appprism-ui/prototype.js`, `prototypes/appprism-ui/README.md`
- Create: `web/src/pages/Library.tsx`, `web/src/pages/Import.tsx`, `web/src/pages/Report.tsx`, `web/src/pages/Compare.tsx`, `web/src/components/*`, `web/src/api/*`, `web/src/styles/*`, `web/src/**/*.test.tsx`
- Modify: `src/appprism/api.py`, `src/appprism/cli.py`, `README.md`

**Interfaces:**
- Typed endpoints: `GET /api/v1/apps`, `POST /api/v1/import`, `POST /api/v1/analyses`, `GET /api/v1/runs/{id}`, `GET /api/v1/compare/{left}/{right}`, `GET /api/v1/health`.
- UI shows Library, Import, App report/evidence details, Batch queue, and Comparison; profile selector Quick/Standard/Deep; source and analysis statuses.
- All displayed findings link to method/file/offset or clearly state why a location is missing; inaccessible/partial is never rendered as “clean”.

- [ ] Build a clickable no-data prototype with Library, app evidence detail, Compare, and Batch screens; verify 360/768/1280px layouts, keyboard-only navigation, visible focus, contrast and reduced-motion behavior in a local browser. Use synthetic app names only.
- [ ] Write UI tests for import validation, batch partial failure, E0 vs E1 wording, omitted data warning, compare labels and hostile HTML escaping.
- [ ] Run `cd web && npm test -- --run` and observe failures; add API tests for CORS/Origin, CSRF, local token and health status.
- [ ] Implement the production responsive UI from the approved prototype using local/system fonts and inline/local icons; no external assets, analytics, or fonts. Add keyboard/focus/contrast/reduced-motion tests.
- [ ] Run `cd web && npm test -- --run && npm run build`; run `uv run pytest -q`.
- [ ] Open the built UI in a local browser and verify primary flows with demo synthetic data and one permitted local APK. Record no screenshots that expose private data.
- [ ] Commit `feat: build local evidence-first browser interface`.

### Task 9: Export, privacy, and macOS release package

**Files:**
- Create: `src/appprism/export.py`, `tests/test_export.py`, `scripts/package_macos.py`, `docs/operations/backup-restore.md`, `docs/operations/release-checklist.md`
- Modify: `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `README.md`, `SECURITY.md`

**Interfaces:**
- `export_report(run_id: RunId, destination: Path, options: ExportOptions) -> ExportManifest` defaults to sanitized HTML/JSON; no APK/raw traces/secrets.
- Release pipeline builds reproducible macOS arm64 app/zip and SBOM from tag; signing/notarization is enabled only with repository credentials and verification.

- [ ] Write tests that exports exclude binary/raw path/credentials and include provenance/limits; backup/restore preserves catalog/blob consistency.
- [ ] Run `uv run pytest tests/test_export.py -q`, full test/lint/UI/build matrix and secret/license/SBOM checks.
- [ ] Build package on clean macOS 15 CI; install into a fresh user profile, import an owned/synthetic test APK, run Quick, export, backup and restore. Publish SHA-256 checksums plus GitHub build provenance/attestation; label unsigned archives clearly if Apple notarization credentials are unavailable.
- [ ] Open release PR from `develop` to `main`, review all changes and wait for required CI; tag stable version only after successful review/checks.
- [ ] Commit `feat: add sanitized reports and macOS release packaging`.

## Continuation after this plan

Do not treat the first stable static release as completion of the full AppPrism goal. Open follow-up plans/branches for: a permissioned larger benchmark and regression corpus; richer KB ingestion/update and privacy-policy claims; additional licensed source adapters; FlowDroid/native/data-flow coverage; optional isolated Android emulator runner with Frida/Perfetto and controlled network scenarios; Linux worker parity; hardening/fuzzing/accessibility/localization; and a subsequent versioned stable release. Each feature ships via small PR and independent review. The macOS static product remains usable when optional tools, sources, or dynamic infrastructure are absent.
