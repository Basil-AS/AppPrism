# AppPrism

[![CI](https://github.com/Basil-AS/AppPrism/actions/workflows/ci.yml/badge.svg)](https://github.com/Basil-AS/AppPrism/actions/workflows/ci.yml)
[![Docs](https://github.com/Basil-AS/AppPrism/actions/workflows/docs.yml/badge.svg)](https://github.com/Basil-AS/AppPrism/actions/workflows/docs.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](../LICENSE)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB.svg)](../pyproject.toml)

**Русская версия:** [`README.md`](../README.md)

**AppPrism** is a local-first workspace for static inspection of Android applications (`.apk`, `.apks`, `.xapk`, `.apkm`) featuring content-addressed storage, capability-based isolated worker execution, a modular versioned knowledge base, and coordinate-backed evidence (`E0` / `E1`).

> **Evidence boundary:** Static matches represent **candidate evidence** at tiers `E0` (manifest flags, literals, domains) and `E1` (code/symbol references inside DEX/ELF). Findings do not prove runtime execution or actual data transmission.

## Highlights (v0.2.0)

| Area | Details |
| --- | --- |
| Static Engine `appprism-static 2.0.0` | Pure-Python binary parser: AXML manifest, Network Security Config, streaming per-DEX scanning (DEX 035–041) with intraprocedural constant propagation, ELF32/ELF64 inspection (PIE/NX/RELRO, JNI exports, framework detection), `resources.arsc` URLs, and v1/v2/v3 signature inspection (`apksigner` when available). |
| Modular KB v2 | `229` typed rules across `12` categories and `24` data categories with O(1) indexed matching and strict DNS hostname normalization. |
| Cross-Platform Isolation | Auto-selects **Docker / Podman** (`--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--ipc=none`, `--memory`, `--pids-limit`, non-root `1000:1000`) → Linux **`bwrap`** → explicit **`process_sandbox`** fallback (disabled when `--require-container` is set). |
| Persistence & Lineage | SQLite in `WAL` mode with `foreign_keys = ON`: immutable `analysis_runs`, gzip-compressed `analysis_observations` for instant KB-only re-evaluation, live `BuildStore` integration, and background `JobRunner` with idempotency keys and cancellation. |
| Diff & Offline Exports | Semantic run comparison flagging `scope_changed` / `toolchain_changed`, plus sanitized offline exports in **JSON**, **SARIF 2.1.0**, **Markdown**, and **HTML**. |
| Local Web UI & CLI | Reload-safe loopback session (`HttpOnly; SameSite=Strict` cookie + `X-AppPrism-CSRF`), strict CSP (`default-src 'self'`), light/dark themes, 5-tab report inspector, and OpenSSL CMS-verified F-Droid source browser. |

## Quickstart

### Linux / macOS

```bash
git clone https://github.com/Basil-AS/AppPrism.git
cd AppPrism

uv sync --locked --python 3.13
npm --prefix web ci
npm --prefix web run build

# Build the hardened Docker/Podman worker image (recommended)
uv run --locked appprism setup-worker

# Verify environment readiness
uv run --locked appprism doctor

# Launch the loopback workspace
uv run --locked appprism open
```

## CLI Summary

- `appprism open [--port N] [--data-dir PATH] [--no-browser]` — start workspace and open browser.
- `appprism serve [--host 127.0.0.1] [--port 8765]` — headless loopback API server.
- `appprism analyze <file> [--format summary|json|sarif|markdown|html] [--output PATH] [--require-container]` — import and analyze.
- `appprism import <files...>`, `appprism list [--json]`, `appprism gc` — catalog management.
- `appprism diff <base_run_id> <target_run_id> [--format summary|json]` — compare two runs.
- `appprism export <run_id> --format json|sarif|markdown|html [--output PATH]` — export report.
- `appprism setup-worker [--backend docker|podman]` — build and probe `appprism/worker:v2`.
- `appprism doctor [--json]` — inspect UI, Python, OpenSSL, `apksigner`, worker, and KB v2 status.

## Troubleshooting

- **Worker not running in container mode:** Start Docker or Podman and run `appprism setup-worker`.
- **Session unavailable:** Re-run `appprism open` to issue a new loopback bootstrap URL.
- **Signature state `unavailable`:** Install Android SDK Build Tools (`apksigner`) to enable cryptographic APK signature verification.
- **F-Droid index unavailable:** Verify network access and that `openssl` is installed on `PATH`.

## License

**GPL-3.0-or-later** — see [`LICENSE`](../LICENSE).
