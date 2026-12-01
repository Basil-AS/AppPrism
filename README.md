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

`appprism open` starts the service on an available IPv4 loopback port and opens your default browser. Use Ctrl-C in the terminal to stop the service. To choose a port and open the URL yourself:

```sh
uv run appprism serve --host 127.0.0.1 --port 8765
```

The compiled browser UI is served locally. The UI uses no external fonts, scripts, or telemetry.

## Contributing

- [Contribution guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Roadmap](docs/roadmap.md)
- [GPL-3.0-or-later license](LICENSE)
