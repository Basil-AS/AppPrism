# AppPrism

AppPrism is a local-first Android research workspace for evidence-backed privacy, VPN/proxy and network-state, fingerprinting/antifraud, SDK, tracking, telemetry and historical analysis. The current development build provides a loopback-only browser library for importing APK and split-package containers into a private, content-addressed catalog, plus a verified F-Droid source browser for searching apps and importing selected historical versions. Static analysis and version reports are still in development.

## Run from a checkout

Install Python 3.13, [uv](https://docs.astral.sh/uv/), and Node.js 22.12 or later.

```sh
npm --prefix web ci
npm --prefix web run build
uv sync --locked --python 3.13
uv run appprism open
```

`appprism open` starts the service on an available IPv4 loopback port and opens your default browser with a one-time local session. The browser removes the bootstrap secret from the address bar before exchanging it. Use Ctrl-C in the terminal to stop the service. `serve` is intended for service/health checks and does not issue a browser session:

```sh
uv run appprism serve --host 127.0.0.1 --port 8765
```

The compiled browser UI is served locally. The UI uses no external fonts, scripts, or telemetry.

## Artifact import foundation

The browser and local API can import `.apk`, bundletool/SAI `.apks`, supported `.xapk`, and supported `.apkm` containers into a SHA-256-addressed store. Batch uploads are sent one file at a time; each file is capped at 2 GiB and streamed to a private temporary file before import. The catalog preserves original bytes and inventories APK/opaque sidecar members without decoding their contents. Package identity, signatures, split completeness, and behavior remain unverified; analysis is not enabled until its isolated parser worker is validated. Related standalone APKs are currently imported as separate artifacts. Build-aware grouping of standalone base/config/feature APKs (including incomplete or conflicting sets) is a first-release requirement, not a shipped capability.

The authenticated API and browser source page search the official F-Droid repository, list indexed versions, and download one or multiple selected versions into the local library. AppPrism verifies the signed repository index before use, keeps that index in memory for up to 12 hours, downloads only from the fixed `f-droid.org` repository/archive endpoints, and verifies each APK's signed SHA-256 and size before catalog import. Imported entries record `fdroid` provenance with the package and version code. These source actions do not use the F-Droid display API or accept caller-supplied URLs:

- `POST /api/v1/sources/fdroid/search` with `{"query":"…"}`
- `GET /api/v1/sources/fdroid/apps/{package_name}/versions`
- `POST /api/v1/sources/fdroid/download` with `{"package_name":"…","version_code":123}`

Downloads use the same configured 2 GiB cap as local imports. APK contents are preserved as supplied; this API does not parse or execute them. The source page is limited to F-Droid; other catalog sources are not yet connected.

The default catalog location is `~/Library/Application Support/AppPrism` on macOS and `$XDG_DATA_HOME/appprism` (or `~/.local/share/appprism`) on Linux. `APPPRISM_DATA_DIR` can select another private local path. AppPrism enforces mode `0700` on the data, blob, and staging directories and mode `0600` on SQLite, temporary uploads, and blob files, including existing paths it opens. Do not point it at a shared directory.

## Design and research

- [Product architecture](docs/architecture/overview.md)
- [Multi-APK build and split resolution](docs/architecture/acquisition-and-analysis.md)
- [Analysis pipeline](docs/architecture/analysis-pipeline.md)
- [Evidence and knowledge base](docs/architecture/evidence-and-knowledge-base.md)
- [Static privacy research summary and capability gaps](docs/research/privacy-corpus-static.md)
- [Active implementation plan](docs/implementation-plan.md)

## Contributing

- [Contribution guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Roadmap](docs/roadmap.md)
- [GPL-3.0-or-later license](LICENSE)
