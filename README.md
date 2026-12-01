# AppPrism

AppPrism is a local workspace for examining Android application evidence. This development snapshot launches the browser workspace and provides a health endpoint. APK import and analysis are upcoming milestones.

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

The Python catalog API can import local `.apk`, bundletool/SAI `.apks`, supported `.xapk`, and supported `.apkm` containers into a SHA-256-addressed store. It preserves the original container and inventories APK/opaque sidecar members without decoding their contents. At this stage package identity, signatures, split completeness, and behavior remain unverified; CLI and browser import flows are still in development.

The catalog requires a dedicated private data directory. It enforces mode `0700` on the data, blob, and staging directories and mode `0600` on SQLite and blob files, including existing paths it opens. Do not point it at a shared directory.

## Contributing

- [Contribution guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Roadmap](docs/roadmap.md)
- [GPL-3.0-or-later license](LICENSE)
