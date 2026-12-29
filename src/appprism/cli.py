"""AppPrism v2 CLI and local loopback browser workspace launcher."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import webbrowser
from collections.abc import Sequence
from contextlib import asynccontextmanager
from dataclasses import asdict
from importlib.metadata import version
from pathlib import Path
from threading import Thread

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from appprism.analyzers.signatures import _find_apksigner
from appprism.api import (
    MAX_UPLOAD_BYTES,
    MULTIPART_OVERHEAD_BYTES,
    UploadBodyLimitMiddleware,
    create_catalog_router,
)
from appprism.api_security import (
    SESSION_COOKIE_NAME,
    ApiSecurityState,
    LocalApiSecurityMiddleware,
)
from appprism.build_store import BuildStore
from appprism.diff import diff_runs
from appprism.errors import ArtifactImportError
from appprism.exporter import export_run
from appprism.fdroid import FdroidSource
from appprism.importer import Catalog
from appprism.job_runner import AnalysisExecutionError, JobRunner
from appprism.knowledge.v2 import load_pack_v2
from appprism.models import SourceRecord
from appprism.runs_store import RunsStore
from appprism.worker_supervisor import WORKER_IMAGE_TAG, worker_readiness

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


def _repo_root_if_checkout() -> Path | None:
    module_dir = Path(__file__).resolve().parent
    checkout = module_dir.parent.parent
    if (
        module_dir.parent.name == "src"
        and (checkout / "workers" / "Dockerfile").is_file()
    ):
        return checkout
    return None


def create_app(
    *,
    expected_origin: str,
    bootstrap_secret: str | None = None,
    catalog: Catalog | None = None,
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
    fdroid_source: FdroidSource | None = None,
) -> FastAPI:
    runs_store = RunsStore(catalog.database_path) if catalog is not None else None
    build_store = BuildStore(catalog.database_path) if catalog is not None else None
    job_runner = (
        JobRunner(catalog, runs_store, build_store)
        if catalog is not None and runs_store is not None
        else None
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            if job_runner is not None:
                job_runner.shutdown()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    security = ApiSecurityState(expected_origin, bootstrap_secret)
    app.state.api_security = security
    app.state.job_runner = job_runner
    app.add_middleware(
        UploadBodyLimitMiddleware,
        max_body_bytes=max_upload_bytes + MULTIPART_OVERHEAD_BYTES,
    )
    app.add_middleware(LocalApiSecurityMiddleware, security=security)
    app.include_router(
        create_catalog_router(
            catalog,
            max_upload_bytes=max_upload_bytes,
            fdroid_source=fdroid_source,
            runs_store=runs_store,
            build_store=build_store,
            job_runner=job_runner,
        )
    )

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": version("appprism")}

    @app.post("/api/session")
    def exchange_session(request: Request):
        pair = security.exchange_session(request.headers.get("x-appprism-bootstrap"))
        if pair is None:
            raise HTTPException(status_code=401, detail="Invalid or expired bootstrap")
        access_token, cookie_token, csrf_token = pair
        response = JSONResponse(
            {
                "access_token": access_token,
                "csrf_token": csrf_token,
                "token_type": "bearer",
                "version": version("appprism"),
            }
        )
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=cookie_token,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return response

    @app.get("/api/session")
    def resume_session(request: Request) -> dict[str, str]:
        resumed = security.resume_from_cookie(request.cookies.get(SESSION_COOKIE_NAME))
        if resumed is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        access_token, csrf_token = resumed
        return {
            "access_token": access_token,
            "csrf_token": csrf_token,
            "token_type": "bearer",
            "version": version("appprism"),
        }

    @app.post("/api/session/logout")
    def logout_session():
        security.revoke()
        response = JSONResponse({"status": "signed_out"})
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return response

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


def _data_directory(override: str | None = None) -> Path:
    if override:
        return Path(override).expanduser()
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


def _doctor(*, json_output: bool = False) -> int:
    ui_available = (_web_root() / "index.html").is_file()
    worker = worker_readiness()
    openssl_path = shutil.which("openssl")
    apksigner_path = _find_apksigner()
    pack = load_pack_v2()
    checks = {
        "browser_ui": {
            "available": ui_available,
            "reason": "Compiled browser UI is ready."
            if ui_available
            else "Browser UI is missing. In a checkout, run npm --prefix web ci "
            "and npm --prefix web run build; otherwise reinstall the release wheel.",
        },
        "python": {
            "available": sys.version_info >= (3, 13),
            "version": sys.version.split()[0],
            "reason": f"Python {sys.version.split()[0]}",
        },
        "openssl": {
            "available": openssl_path is not None,
            "reason": "OpenSSL CLI available for F-Droid CMS and X.509 inspection."
            if openssl_path
            else "OpenSSL CLI not found on PATH.",
        },
        "apksigner": {
            "available": apksigner_path is not None,
            "reason": "apksigner available for cryptographic APK v1/v2/v3 verification."
            if apksigner_path
            else "Optional: install Android build-tools (apksigner) for full signature verification.",
        },
        "analysis_worker": asdict(worker),
        "knowledge_base": {
            "available": True,
            "id": pack.id,
            "version": pack.version,
            "sha256": pack.canonical_sha256,
            "rule_count": len(pack.rules),
            "category_count": len(pack.categories),
            "reason": f"KB v{pack.version} ({len(pack.rules)} rules across {len(pack.categories)} categories).",
        },
    }
    required_ok = all(
        checks[key]["available"]
        for key in (
            "browser_ui",
            "python",
            "openssl",
            "analysis_worker",
            "knowledge_base",
        )
    )
    if json_output:
        print(
            json.dumps(
                {
                    "status": "ready" if required_ok else "degraded",
                    "version": version("appprism"),
                    "checks": checks,
                },
                ensure_ascii=False,
            )
        )
    else:
        for name, check in checks.items():
            state = "OK" if check["available"] else "MISSING"
            print(f"{name}: {state} — {check['reason']}")
    return 0 if required_ok else 1


def _setup_worker(*, backend: str | None = None, image_tag: str | None = None) -> int:
    """Build and verify the cross-platform isolated analysis worker image."""
    tag = image_tag or WORKER_IMAGE_TAG
    candidates = [backend] if backend else ["docker", "podman"]
    cli_name = next((name for name in candidates if shutil.which(name)), None)
    if cli_name is None:
        print(
            "appprism: neither Docker nor Podman was found on PATH. "
            "Install Docker/Podman to enable container isolation (or use process_sandbox fallback).",
            file=sys.stderr,
        )
        return 1
    checkout = _repo_root_if_checkout()
    if checkout is None:
        print(
            "appprism: workers/Dockerfile was not found in a source checkout. "
            f"Run `{cli_name} build -t {tag} -f workers/Dockerfile .` from the AppPrism repository.",
            file=sys.stderr,
        )
        return 1
    cmd = [cli_name, "build", "-t", tag, "-f", "workers/Dockerfile", "."]
    print(f"Building worker image with: {' '.join(cmd)}", file=sys.stderr)
    proc = subprocess.run(cmd, cwd=checkout, check=False)
    if proc.returncode != 0:
        print(
            f"appprism: worker image build failed (exit {proc.returncode})",
            file=sys.stderr,
        )
        return proc.returncode
    readiness = worker_readiness(preferred_backend=cli_name, image_tag=tag)
    if not readiness.available:
        print(
            f"appprism: worker build succeeded but probe failed: {readiness.reason}",
            file=sys.stderr,
        )
        return 1
    print(
        f"Worker ready: {readiness.backend} ({readiness.isolation_level}) — {readiness.image_id}"
    )
    return 0


def _write_output(data: bytes, output_path: str | None) -> None:
    if output_path:
        target = Path(output_path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    else:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()


def _format_run_summary(run: dict) -> str:
    lines = [
        f"Run ID:      {run['id']}",
        f"SHA-256:     {run['artifact_sha256']}",
        f"Package:     {run.get('package_name') or '—'}",
        f"Version:     {run.get('version_name') or '—'} ({run.get('version_code') or '—'})",
        f"Signature:   {run.get('signature_state') or 'unavailable'}",
        f"Status:      {run['status']}",
        f"Isolation:   {run['isolation_backend']} / {run['isolation_level']}",
        f"KB Version:  v{run['knowledge_version']} ({run['knowledge_sha256'][:12]})",
        f"Findings:    {run['finding_count']}",
    ]
    cats = run.get("category_counts") or {}
    if cats:
        lines.append("Categories:  " + ", ".join(f"{k}={v}" for k, v in cats.items()))
    return "\n".join(lines) + "\n"


def _cmd_import(args: argparse.Namespace) -> int:
    catalog = Catalog(_data_directory(args.data_dir))
    source = SourceRecord(source=args.source, reference=args.reference)
    results = []
    for raw_path in args.paths:
        path = Path(raw_path).expanduser()
        try:
            res = catalog.import_artifact(path, source)
        except (ArtifactImportError, OSError) as exc:
            print(f"appprism: import failed for {path.name}: {exc}", file=sys.stderr)
            return 1
        results.append(
            {
                "sha256": res.sha256,
                "size": res.size,
                "container_kind": res.container_kind,
                "members": len(res.members),
            }
        )
    print(json.dumps({"imported": results}, indent=2))
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    catalog = Catalog(_data_directory(args.data_dir))
    runs = RunsStore(catalog.database_path)
    latest = runs.latest_run_summary_by_artifact()
    items = []
    for item in catalog.list_artifact_summaries():
        run = latest.get(item.sha256)
        items.append(
            {
                **asdict(item),
                "package_name": run["package_name"] if run else None,
                "version_name": run["version_name"] if run else None,
                "finding_count": run["finding_count"] if run else None,
                "signature_state": run["signature_state"] if run else None,
                "latest_run_id": run["id"] if run else None,
            }
        )
    if args.json:
        print(json.dumps({"items": items}, indent=2))
        return 0
    if not items:
        print("Catalog is empty.")
        return 0
    for row in items:
        label = row["package_name"] or row["sha256"][:16]
        ver = row["version_name"] or "—"
        findings = row["finding_count"] if row["finding_count"] is not None else "—"
        print(
            f"{row['sha256'][:12]}  {row['container_kind']:<15}  {label} ({ver})  findings={findings}"
        )
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    catalog = Catalog(_data_directory(args.data_dir))
    runs = RunsStore(catalog.database_path)
    builds = BuildStore(catalog.database_path)
    runner = JobRunner(catalog, runs, builds)
    try:
        path = Path(args.path).expanduser()
        imported = catalog.import_artifact(
            path, SourceRecord(source="cli", reference=path.name[:120])
        )
        saved_run, _ = runner.run_sync(
            imported.sha256,
            require_container=args.require_container,
            preferred_backend=None if args.backend == "auto" else args.backend,
        )
    except (ArtifactImportError, OSError) as exc:
        print(f"appprism: import failed: {exc}", file=sys.stderr)
        return 1
    except AnalysisExecutionError as exc:
        print(f"appprism: analysis failed: {exc.detail}", file=sys.stderr)
        return 1
    finally:
        runner.shutdown()

    if args.format == "summary":
        _write_output(_format_run_summary(saved_run).encode("utf-8"), args.output)
    else:
        data, _media, _ext = export_run(saved_run, args.format)
        _write_output(data, args.output)
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    runs = RunsStore(Catalog(_data_directory(args.data_dir)).database_path)
    record = runs.get_run(args.run_id)
    if record is None:
        print(f"appprism: run not found: {args.run_id}", file=sys.stderr)
        return 1
    data, _media, _ext = export_run(record, args.format)
    _write_output(data, args.output)
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    runs = RunsStore(Catalog(_data_directory(args.data_dir)).database_path)
    base_run = runs.get_run(args.base)
    target_run = runs.get_run(args.target)
    if base_run is None or target_run is None:
        missing = args.base if base_run is None else args.target
        print(f"appprism: run not found: {missing}", file=sys.stderr)
        return 1
    result = diff_runs(base_run, target_run)
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    lines = [
        f"Base:   {result['base']['package_name'] or result['base']['artifact_sha256'][:12]} ({result['base']['version_name'] or '—'})",
        f"Target: {result['target']['package_name'] or result['target']['artifact_sha256'][:12]} ({result['target']['version_name'] or '—'})",
        f"Scope changed: {result['scope_changed']} | Toolchain changed: {result['toolchain_changed']}",
        f"Permissions: +{len(result['permissions']['added'])} / -{len(result['permissions']['removed'])}",
        f"SDKs:        +{len(result['sdks']['added'])} / -{len(result['sdks']['removed'])}",
        f"Domains:     +{len(result['domains']['added'])} / -{len(result['domains']['removed'])}",
        f"Findings:    +{len(result['findings']['added'])} / -{len(result['findings']['removed'])}",
    ]
    print("\n".join(lines))
    return 0


def _cmd_gc(args: argparse.Namespace) -> int:
    catalog = Catalog(_data_directory(args.data_dir))
    removed = catalog.gc_orphan_blobs()
    print(json.dumps({"removed_blobs": removed}))
    return 0


class _BrowserServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, browser_url: str) -> None:
        super().__init__(config)
        self._browser_url = browser_url
        self.browser_failed = False

    def _launch_browser(self) -> None:
        if not _open_browser(self._browser_url):
            self.browser_failed = True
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
    serve.add_argument("--data-dir", default=None, help="override catalog directory")

    open_cmd = commands.add_parser(
        "open", help="start the service and open the default browser"
    )
    open_cmd.add_argument("--port", type=_port, default=0, help="0 selects a free port")
    open_cmd.add_argument("--data-dir", default=None, help="override catalog directory")
    open_cmd.add_argument(
        "--no-browser", action="store_true", help="do not launch a desktop browser"
    )
    open_cmd.add_argument(
        "--print-bootstrap-url",
        action="store_true",
        help="print the one-time bootstrap URL to stdout (for headless/automated sessions)",
    )

    setup = commands.add_parser(
        "setup-worker", help="build and verify the isolated analysis worker image"
    )
    setup.add_argument("--backend", choices=["docker", "podman"], default=None)
    setup.add_argument("--image", default=None, help="worker image tag")

    doctor = commands.add_parser(
        "doctor",
        help="check browser assets, tools, KB v2, and isolated worker readiness",
    )
    doctor.add_argument("--json", action="store_true", help="print a JSON diagnostic")

    imp = commands.add_parser("import", help="import APK/bundle files into the catalog")
    imp.add_argument("paths", nargs="+", help="APK/APKS/XAPK/APKM file paths")
    imp.add_argument("--source", default="local")
    imp.add_argument("--reference", default=None)
    imp.add_argument("--data-dir", default=None)

    lst = commands.add_parser("list", help="list imported artifacts and latest runs")
    lst.add_argument("--json", action="store_true")
    lst.add_argument("--data-dir", default=None)

    anl = commands.add_parser(
        "analyze", help="import and analyze an APK or split bundle"
    )
    anl.add_argument("path", help="APK/APKS/XAPK/APKM path")
    anl.add_argument(
        "--format",
        choices=["summary", "json", "sarif", "markdown", "html"],
        default="summary",
    )
    anl.add_argument("--output", default=None, help="write report to file")
    anl.add_argument("--require-container", action="store_true")
    anl.add_argument(
        "--backend",
        choices=["auto", "docker", "podman", "bwrap", "process"],
        default="auto",
    )
    anl.add_argument("--data-dir", default=None)

    exp = commands.add_parser("export", help="export a persisted analysis run")
    exp.add_argument("run_id")
    exp.add_argument(
        "--format",
        choices=["json", "sarif", "markdown", "html"],
        required=True,
    )
    exp.add_argument("--output", default=None)
    exp.add_argument("--data-dir", default=None)

    dff = commands.add_parser("diff", help="compare two persisted analysis runs")
    dff.add_argument("base")
    dff.add_argument("target")
    dff.add_argument("--format", choices=["summary", "json"], default="summary")
    dff.add_argument("--data-dir", default=None)

    gc_cmd = commands.add_parser("gc", help="remove unreferenced catalog blobs")
    gc_cmd.add_argument("--data-dir", default=None)

    args = parser.parse_args(argv)

    if args.command == "setup-worker":
        return _setup_worker(backend=args.backend, image_tag=args.image)
    if args.command == "doctor":
        return _doctor(json_output=args.json)
    if args.command == "import":
        return _cmd_import(args)
    if args.command == "list":
        return _cmd_list(args)
    if args.command == "analyze":
        return _cmd_analyze(args)
    if args.command == "export":
        return _cmd_export(args)
    if args.command == "diff":
        return _cmd_diff(args)
    if args.command == "gc":
        return _cmd_gc(args)

    open_mode = args.command == "open"
    launch_browser = open_mode and not args.no_browser
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((LOOPBACK, args.port))
            listener.listen()
        except OSError as exc:
            parser.exit(1, f"appprism: unable to bind {LOOPBACK}: {exc}\n")
        host, port = listener.getsockname()
        origin = f"http://{host}:{port}"
        url = f"{origin}/"
        bootstrap_secret = secrets.token_urlsafe(32) if open_mode else None
        browser_url = f"{url}#{bootstrap_secret}" if bootstrap_secret else url
        print(f"AppPrism is available at {url}", file=sys.stderr, flush=True)
        if open_mode and args.print_bootstrap_url:
            print(browser_url, flush=True)
        config = uvicorn.Config(
            create_app(
                expected_origin=origin,
                bootstrap_secret=bootstrap_secret,
                catalog=Catalog(_data_directory(args.data_dir)),
            ),
            proxy_headers=False,
            server_header=False,
        )
        server = (
            _BrowserServer(config, browser_url)
            if launch_browser
            else uvicorn.Server(config)
        )
        try:
            server.run(sockets=[listener])
        except KeyboardInterrupt:
            return 0
        return (
            0 if server.started and not getattr(server, "browser_failed", False) else 1
        )


if __name__ == "__main__":
    raise SystemExit(main())
