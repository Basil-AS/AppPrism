"""Launch the AppPrism browser UI on IPv4 loopback."""

import argparse
import os
import secrets
import socket
import sys
import webbrowser
from collections.abc import Sequence
from importlib.metadata import version
from pathlib import Path
from threading import Thread

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles

from appprism.api import (
    MAX_UPLOAD_BYTES,
    MULTIPART_OVERHEAD_BYTES,
    UploadBodyLimitMiddleware,
    create_catalog_router,
)
from appprism.api_security import ApiSecurityState, LocalApiSecurityMiddleware
from appprism.fdroid import FdroidSource
from appprism.importer import Catalog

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


def create_app(
    *,
    expected_origin: str,
    bootstrap_secret: str | None = None,
    catalog: Catalog | None = None,
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
    fdroid_source: FdroidSource | None = None,
) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    security = ApiSecurityState(expected_origin, bootstrap_secret)
    app.state.api_security = security
    app.add_middleware(
        UploadBodyLimitMiddleware,
        max_body_bytes=max_upload_bytes + MULTIPART_OVERHEAD_BYTES,
    )
    app.add_middleware(LocalApiSecurityMiddleware, security=security)
    app.include_router(
        create_catalog_router(
            catalog, max_upload_bytes=max_upload_bytes, fdroid_source=fdroid_source
        )
    )

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/session")
    def exchange_session(request: Request) -> dict[str, str]:
        token = security.exchange(request.headers.get("x-appprism-bootstrap"))
        if token is None:
            raise HTTPException(status_code=401, detail="Invalid or expired bootstrap")
        return {"access_token": token, "token_type": "bearer"}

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


def _data_directory() -> Path:
    configured = os.environ.get("APPPRISM_DATA_DIR")
    if configured:
        return Path(configured).expanduser()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "AppPrism"
    data_home = os.environ.get("XDG_DATA_HOME")
    return (
        Path(data_home).expanduser() / "appprism"
        if data_home
        else Path.home() / ".local" / "share" / "appprism"
    )


def _open_browser(url: str) -> bool:
    try:
        return webbrowser.open(url)
    except (OSError, webbrowser.Error):
        return False


class _BrowserServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, browser_url: str) -> None:
        super().__init__(config)
        self._browser_url = browser_url

    def _launch_browser(self) -> None:
        if not _open_browser(self._browser_url):
            print(
                "Could not open the browser; rerun `appprism open` to try again.",
                file=sys.stderr,
            )
            self.should_exit = True

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets=sockets)
        if self.started:
            Thread(
                target=self._launch_browser,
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
        origin = f"http://{host}:{port}"
        url = f"{origin}/"
        bootstrap_secret = secrets.token_urlsafe(32) if open_browser else None
        browser_url = f"{url}#{bootstrap_secret}" if bootstrap_secret else url
        print(f"AppPrism is available at {url}", file=sys.stderr, flush=True)
        config = uvicorn.Config(
            create_app(
                expected_origin=origin,
                bootstrap_secret=bootstrap_secret,
                catalog=Catalog(_data_directory()),
            ),
            proxy_headers=False,
            server_header=False,
        )
        server = (
            _BrowserServer(config, browser_url)
            if open_browser
            else uvicorn.Server(config)
        )
        try:
            server.run(sockets=[listener])
        except KeyboardInterrupt:
            return 0
        return 0 if server.started else 1


if __name__ == "__main__":
    raise SystemExit(main())
