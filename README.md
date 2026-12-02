# AppPrism

AppPrism is a local-first Android research workspace for evidence-backed privacy, VPN/proxy and network-state, identifiers, SDK, tracking, telemetry and historical analysis. The MVP runs static analysis for APKs and APK members in supported split-package containers inside a dedicated Colima/VZ worker, then shows findings, exact evidence locations and parser coverage in the loopback-only browser. Findings describe static references and do not claim that a method ran or data was transmitted. The verified F-Droid source browser can search apps and import selected historical versions.

## Project status and next work

The published `v0.1.0` is an experimental alpha, not the complete static workspace.
The `develop` recovery changes add startup/runtime diagnostics, bundle-library
and analysis-error fixes, and corrected DEX offsets and method matching. These
changes are not included in the existing `v0.1.0` download.

- [Roadmap and implemented/missing capability matrix](docs/roadmap.md)
- [Step-by-step implementation cards for agents](docs/implementation-plan.md)
- [Repository instructions for agents](AGENTS.md)

Analysis results currently survive filtering and Library/Sources navigation in
the same browser session. They are **not saved to disk**. Reloading the page
loses the result and the in-memory session; stop the service and run
`appprism open` again. Durable results/session recovery are R2 in the plan.
The split resolver exists internally but is not connected to imported APK
identity/signature observations; container-member analysis does not verify a build.

## Run from a checkout

Install Python 3.13, [uv](https://docs.astral.sh/uv/), and Node.js 22.12 or later.

```sh
npm --prefix web ci
npm --prefix web run build
uv sync --locked --python 3.13
uv run appprism open
```

This opens the local catalog and import UI. A normal source checkout contains
neither the packaged worker image nor its runtime pin, so APK analysis remains
unavailable until the worker is built and packaged separately. On the recovery
branch, inspect that state without changing the machine:

```sh
uv run --locked appprism doctor
uv run --locked appprism doctor --json
```

Exit `0` means both browser assets and the pinned runtime passed readiness
checks; exit `1` reports a specific missing/incompatible component. Readiness
does not execute a test APK and is not an end-to-end certification. The browser
shows the same worker status before enabling Analyze. Local imports remain
available when analysis is unavailable.

`appprism open` starts the service on an available IPv4 loopback port and opens your default browser with a one-time local session. The browser removes the bootstrap secret from the address bar before exchanging it. Use Ctrl-C in the terminal to stop the service. `serve` is intended for service/health checks and does not issue a browser session:

```sh
uv run appprism serve --host 127.0.0.1 --port 8765
```

## Install the alpha worker

The [macOS alpha release](https://github.com/Basil-AS/AppPrism/releases/tag/v0.1.0)
archive contains the AppPrism wheel, a pinned ARM64 worker image and its runtime
pin. Download the archive and its `.sha256` file, verify the checksum and extract
the archive. Install the wheel with Python 3.13, then provision the analysis VM:

```sh
shasum -a 256 -c appprism-v0.1.0-macos.tar.gz.sha256
tar -xzf appprism-v0.1.0-macos.tar.gz
uv tool install --python 3.13 ./appprism-0.1.0-py3-none-any.whl
appprism setup-worker
appprism open
```

This alpha is validated on Apple Silicon macOS 27.2.1 with Colima 0.10.3, Lima 2.3.0, Docker CLI 29.10.1 and the pinned Docker/runc runtime. `setup-worker` creates the dedicated `appprism-worker` VZ profile and imports the packaged image. AppPrism refuses analysis if the host or worker runtime does not match the pin.

Those exact CLI prerequisites must already be installed in `/opt/homebrew/bin`.
The package does not install Homebrew or those tools. A newer OS/tool version
is not automatically accepted; changing the validation JSON is not a supported
way to enable another runtime. The published `v0.1.0` does not have `doctor`.

### Build the recovery worker from source

Use the recovery checkout on the supported host with an available Docker build
daemon and the pinned Colima/Lima/Docker tools:

```sh
docker build --platform linux/arm64 --tag appprism/worker:local -f workers/Dockerfile .
uv run --locked python scripts/package_worker.py --image-tag appprism/worker:local
uv run --locked appprism setup-worker
uv run --locked appprism doctor
uv run --locked appprism open
```

Rebuild/package after changing the extractor or KB. A stale packaged
configuration is rejected. Generated worker files are excluded from Git and
the Docker build context, so an earlier image is not copied into the next one.
The current worker is macOS/Apple Silicon only; Linux can run catalog/API and
ordinary tests, but it does not have a supported analysis backend.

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
