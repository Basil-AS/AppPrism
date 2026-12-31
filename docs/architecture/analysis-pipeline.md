# Analysis pipeline and worker contract

**Status:** implemented in `v0.2.0` (`appprism-static 2.0.0`, KB v2, schema v2 worker documents, cross-platform capability-based supervision).

## Worker boundary and isolation backends

The host service owns immutable `JobManifest` creation, admission, cancellation (`threading.Event`), bounded `stdout`/`stderr` collection (separate caps, zero busy-spin), strict `schema_version == 2` validation, persistence in `RunsStore`, `BuildStore` synchronization, and container/staging cleanup.

`worker_supervisor.py` discovers the strongest available backend (overridable via `APPPRISM_WORKER_BACKEND` or locked via `APPPRISM_REQUIRE_CONTAINER=1` / `--require-container`):

1. **Docker / Podman (`isolation_level="container"`):** runs `appprism/worker:v2` with `--pull=never`, `--network=none`, `--read-only`, `--user=1000:1000`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--ipc=none`, `--log-driver=none`, `--cpus`, `--memory`/`--memory-swap`, `--pids-limit`, `--ulimit nofile=256:256`, read-only `/input` bind mount, and bounded `tmpfs` `/output`. Checks `State.OOMKilled` explicitly and always removes containers with `rm --force --volumes`.
2. **Bubblewrap (`isolation_level="namespace_sandbox"`):** Linux-only `--unshare-net --unshare-pid --die-with-parent` sandbox with read-only root and `/input` mounts.
3. **Process sandbox (`isolation_level="process_sandbox"`):** minimal-env isolated subprocess with POSIX `RLIMIT_CPU` / `RLIMIT_NOFILE` / `RLIMIT_FSIZE` limits applied inside `worker.py`, `0o400`/`0o700` staging, and wall-time termination. Always clearly labeled in UI/CLI/exports and rejected when `--require-container` is enabled.

## Extraction stages (`appprism-static 2.0.0`)

| Stage | Module | Output / Guarantees |
| --- | --- | --- |
| Manifest & NSC | `analyzers/axml.py` | Binary AXML manifest (`package_name`, `long_version_code`, SDK levels, splits, security flags, permissions, components with inferred `exported`, queries, `meta-data`) and Network Security Config (`cleartextPermitted`, `trusts_user_certs`, pinned domains). |
| Signatures | `analyzers/signatures.py` | Detects v1/v2/v3 APK signing schemes, extracts X.509 certificates via OpenSSL, and runs `apksigner` when installed; never fabricates `current_signer_sha256s` when cryptographically unverified. |
| Native & Assets | `analyzers/native.py` | Pure-Python ELF32/ELF64 inspector (PIE/NX/RELRO, `.dynsym` JNI exports, notable imports, markers, URLs), framework detection (Flutter, React Native, Unity, Xamarin/MAUI, Cordova/Capacitor, Godot, NDK), and textual asset URL scanner. |
| Resources | `analyzers/axml.py` | `resources.arsc` URL string extraction with strict DNS normalization. |
| Streaming DEX | `analyzers/dex.py` | Per-DEX binary parser (DEX 035–041, full Dalvik opcode width table + switch/array payloads) with intraprocedural constant propagation (`const*`, `const-string`, `move*`, branch-join clearing, `invoke*` resolved arguments). Scans every `classes*.dex` independently without global cutoff across DEX files. |
| Evaluation | `knowledge/v2.py` | O(1) hash-indexed evaluation across 229 rules (`method_exact`, `method_call_arg`, `class_exact`, `class_prefix`, `field_exact`, `domain_subdomain`, `string_exact`, `permission`, `manifest_flag`, `native_symbol`, `native_string`). |
| Permission correlation | `analyzers/static_engine.py` | Maps declared sensitive permissions to `E1` rule matches (`api_reference_found`, `declared_only`, or `not_mapped`). |

## Persistence and instant KB re-evaluation

- `analysis_runs` stores the immutable structured report (without bulky raw observations) along with indexed summary columns (`package_name`, `version_name`, `version_code`, `signature_state`, `finding_count`, `category_counts`, `isolation_backend`, `isolation_level`, `parent_run_id`).
- `analysis_observations` stores gzip-compressed canonical JSON observations with `payload_sha256` verification.
- `RunsStore.reevaluate_run(run_id)` re-evaluates those stored observations against updated KB packs without invoking the APK parser or container, creating a linked child run (`parent_run_id = run_id`, `isolation_level = "observations_only"`).
- `sync_run_to_build_store()` records `APKMember` observations and resolved `BuildCandidate` snapshots into `BuildStore` after each run.

## Evidence ceiling and future runtime work

All static stages remain strictly bounded at `E0` (manifest/strings/domains) and `E1` (code/symbol references). Runtime verification (`E3`) in isolated Android environments remains future work; see [roadmap](../roadmap.md).
