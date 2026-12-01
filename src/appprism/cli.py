"""Launch the AppPrism browser UI on IPv4 loopback."""

import argparse
import socket
import sys
import webbrowser
from collections.abc import Sequence
from importlib.metadata import version
from pathlib import Path
from threading import Thread

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles

LOOPBACK = "127.0.0.1"


def _web_root() -> Path:
    module_dir = Path(__file__).resolve().parent
    packaged = module_dir / "web"
    if packaged.is_dir():
        return packaged

    checkout = module_dir.parent.parent
    if module_dir.parent.name == "src" and (checkout / "pyproject.toml").is_file():
        return checkout / "web" / "dist"
    return packaged


def create_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[LOOPBACK])

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    web_root = _web_root()
    if (web_root / "index.html").is_file():
        app.mount("/", StaticFiles(directory=web_root, html=True), name="browser-ui")
    else:

        @app.get("/")
        def ui_unavailable() -> None:
            raise HTTPException(
                status_code=503,
                detail="Browser UI is unavailable. Build web/ with npm run build.",
            )

    return app


def _open_browser(url: str) -> None:
    try:
        opened = webbrowser.open(url)
    except (OSError, webbrowser.Error):
        opened = False
    if not opened:
        print(f"Open {url} in your browser.", file=sys.stderr)


class _BrowserServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, browser_url: str) -> None:
        super().__init__(config)
        self._browser_url = browser_url

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets=sockets)
        if self.started:
            Thread(
                target=_open_browser,
                args=(self._browser_url,),
                name="appprism-browser",
                daemon=True,
            ).start()


def _port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be a number") from exc
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 0 and 65535")
    return port


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="appprism")
    parser.add_argument(
        "--version", action="version", version=f"AppPrism {version('appprism')}"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="start the local service")
    serve.add_argument("--host", choices=[LOOPBACK], default=LOOPBACK)
    serve.add_argument("--port", type=_port, default=8765, help="0 selects a free port")
    commands.add_parser("open", help="start the service and open the default browser")
    args = parser.parse_args(argv)

    open_browser = args.command == "open"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind((LOOPBACK, 0 if open_browser else args.port))
            listener.listen()
        except OSError as exc:
            parser.exit(1, f"appprism: unable to bind {LOOPBACK}: {exc}\n")
        host, port = listener.getsockname()
        url = f"http://{host}:{port}/"
        print(f"AppPrism is available at {url}", file=sys.stderr, flush=True)
        config = uvicorn.Config(create_app(), proxy_headers=False, server_header=False)
        server = _BrowserServer(config, url) if open_browser else uvicorn.Server(config)
        try:
            server.run(sockets=[listener])
        except KeyboardInterrupt:
            return 0
        return 0 if server.started else 1


if __name__ == "__main__":
    raise SystemExit(main())
