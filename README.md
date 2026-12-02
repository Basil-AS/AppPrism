# AppPrism

AppPrism is a local-first Android research workspace for evidence-backed privacy, VPN/proxy and network-state, identifiers, SDK, tracking, telemetry and historical analysis. The MVP runs static analysis for APKs and APK members in supported split-package containers inside a dedicated Colima/VZ worker, then shows findings, exact evidence locations and parser coverage in the loopback-only browser. Findings describe static references and do not claim that a method ran or data was transmitted. The verified F-Droid source browser can search apps and import selected historical versions.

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

## Install the alpha worker

The macOS alpha package contains the AppPrism wheel, a pinned ARM64 worker image and its runtime pin. Install the wheel with Python 3.13, then provision the separate analysis VM once:

```sh
uv tool install ./appprism-0.1.0-py3-none-any.whl
appprism setup-worker
appprism open
```

This alpha is validated on Apple Silicon macOS 27.2.1 with Colima 0.10.3, Lima 2.3.0, Docker CLI 29.10.1 and the pinned Docker/runc runtime. `setup-worker` creates the dedicated `appprism-worker` VZ profile and imports the packaged image. AppPrism refuses analysis if the host or worker runtime does not match the pin.

The compiled browser UI is served locally. The UI uses no external fonts, scripts, or telemetry.

## Artifact import foundation

The browser and local API can import `.apk`, bundletool/SAI `.apks`, supported `.xapk`, and supported `.apkm` containers into a SHA-256-addressed store. Batch uploads are sent one file at a time; each file is capped at 2 GiB and streamed to a private temporary file before import. Analysis runs over exact catalog blobs in a read-only, network-disabled container with bounded CPU, memory, process count, output and wall time. Split-container APK candidates are analyzed individually; AppPrism does not claim that a set is complete or installable. Coverage warnings are surfaced when parser limits or DEX inventory mismatch prevent a full scan. Package identity and signatures are not verified by this MVP. Related standalone APKs are currently imported as separate artifacts.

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
