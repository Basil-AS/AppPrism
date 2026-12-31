"""Authenticated local catalog routes for private artifact import and v2 analysis."""

from __future__ import annotations

import asyncio
import os
import time
from dataclasses import asdict
from pathlib import Path
from threading import Lock
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Query, Request
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from appprism.archive import MAX_CONTAINER_BYTES
from appprism.build_store import BuildStore
from appprism.diff import diff_runs
from appprism.errors import ArtifactImportError
from appprism.exporter import export_run
from appprism.fdroid import FdroidIndex, FdroidSource
from appprism.importer import Catalog
from appprism.job_runner import (
    ANALYSIS_LIMITS,
    AnalysisExecutionError,
    JobRunner,
    validate_v2_analysis_document,
)
from appprism.knowledge.v2 import load_pack_v2
from appprism.models import SourceRecord
from appprism.runs_store import RunsStore
from appprism.worker_supervisor import worker_readiness

MAX_UPLOAD_BYTES = MAX_CONTAINER_BYTES
MULTIPART_OVERHEAD_BYTES = 1024 * 1024
UPLOAD_CHUNK_BYTES = 1024 * 1024
ALLOWED_SUFFIXES = {".apk", ".apks", ".xapk", ".apkm"}
FDROID_INDEX_TTL_SECONDS = 12 * 60 * 60
MAX_JSON_BODY_BYTES = 1024 * 1024

# Re-exported for tests that import this symbol directly.
__all__ = [
    "ALLOWED_SUFFIXES",
    "ANALYSIS_LIMITS",
    "FDROID_INDEX_TTL_SECONDS",
    "MAX_JSON_BODY_BYTES",
    "MAX_UPLOAD_BYTES",
    "FdroidIndexCache",
    "UploadBodyLimitMiddleware",
    "create_catalog_router",
    "validate_v2_analysis_document",
]


class FdroidIndexCache:
    """Keep only a successfully verified signed index in process memory."""

    def __init__(
        self, source: FdroidSource, ttl_seconds: int = FDROID_INDEX_TTL_SECONDS
    ):
        self.source = source
        self.ttl_seconds = ttl_seconds
        self._lock = Lock()
        self._index: FdroidIndex | None = None
        self._loaded_at = 0.0
        self._include_archive = False

    def get(self, *, include_archive: bool = False) -> FdroidIndex:
        now = time.monotonic()
        with self._lock:
            needs_refresh = (
                self._index is None
                or now - self._loaded_at >= self.ttl_seconds
                or (include_archive and not self._include_archive)
            )
            if needs_refresh:
                index = (
                    self.source.refresh(include_archive=True)
                    if include_archive
                    else self.source.refresh()
                )
                if not index.verified:
                    raise ArtifactImportError("F-Droid index signature is not verified")
                self._index = index
                self._include_archive = include_archive
                self._loaded_at = time.monotonic()
            return self._index


class _UploadBodyTooLarge(MultiPartException):
    pass


class UploadBodyLimitMiddleware:
    """Bound both multipart uploads and JSON API bodies without buffering them."""

    def __init__(self, app: ASGIApp, *, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = scope.get("method", "GET").upper()
        path = scope.get("path", "")
        if method in {"GET", "HEAD", "OPTIONS", "DELETE"}:
            await self.app(scope, receive, send)
            return
        limit = (
            self.max_body_bytes
            if method == "POST" and path == "/api/v1/import"
            else MAX_JSON_BODY_BYTES
        )
        received = 0
        exceeded = False

        async def limited_receive() -> Message:
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    exceeded = True
                    raise _UploadBodyTooLarge("request exceeds byte limit")
            return message

        async def suppress_after_limit(message: Message) -> None:
            if not exceeded:
                await send(message)

        try:
            await self.app(scope, limited_receive, suppress_after_limit)
        except _UploadBodyTooLarge:
            pass
        if exceeded:
            response = JSONResponse(
                {"detail": "Upload exceeds the configured byte limit"}, status_code=413
            )
            await response(scope, receive, send)


def _enrich_artifact(
    store: Catalog,
    summary: Any,
    latest_run: dict[str, Any] | None,
) -> dict[str, Any]:
    data = asdict(summary)
    prov = store.latest_provenance(summary.sha256)
    member_count = 1
    if summary.container_kind != "apk":
        members = store.members_for(summary.sha256, summary.container_kind)
        member_count = sum(1 for item in members if item.role == "apk_candidate")
    data.update(
        {
            "source": prov.source if prov else None,
            "reference": prov.reference if prov else None,
            "member_count": member_count,
            "latest_run_id": latest_run["id"] if latest_run else None,
            "latest_status": latest_run["status"] if latest_run else None,
            "package_name": latest_run["package_name"] if latest_run else None,
            "version_name": latest_run["version_name"] if latest_run else None,
            "version_code": latest_run["version_code"] if latest_run else None,
            "finding_count": latest_run["finding_count"] if latest_run else None,
            "category_counts": latest_run["category_counts"] if latest_run else None,
            "signature_state": latest_run["signature_state"] if latest_run else None,
            "isolation_level": latest_run["isolation_level"] if latest_run else None,
            "latest_analyzed_at": latest_run["created_at"] if latest_run else None,
        }
    )
    return data


def create_catalog_router(
    catalog: Catalog | None,
    *,
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
    fdroid_source: FdroidSource | None = None,
    runs_store: RunsStore | None = None,
    build_store: BuildStore | None = None,
    job_runner: JobRunner | None = None,
) -> APIRouter:
    if not isinstance(max_upload_bytes, int) or max_upload_bytes <= 0:
        raise ValueError("max_upload_bytes must be a positive integer")
    router = APIRouter(prefix="/api/v1")
    fdroid_cache = FdroidIndexCache(fdroid_source or FdroidSource())

    active_runs = runs_store
    active_builds = build_store
    active_runner = job_runner
    if catalog is not None:
        if active_runs is None:
            active_runs = RunsStore(catalog.database_path)
        if active_builds is None:
            active_builds = BuildStore(catalog.database_path)
        if active_runner is None:
            active_runner = JobRunner(catalog, active_runs, active_builds)

    router.job_runner = active_runner  # type: ignore[attr-defined]

    def require_catalog() -> Catalog:
        if catalog is None:
            raise HTTPException(
                status_code=503, detail="Local catalog is not configured"
            )
        return catalog

    def require_runs() -> RunsStore:
        require_catalog()
        assert active_runs is not None
        return active_runs

    def require_builds() -> BuildStore:
        require_catalog()
        assert active_builds is not None
        return active_builds

    def require_runner() -> JobRunner:
        require_catalog()
        assert active_runner is not None
        return active_runner

    @router.get("/knowledge")
    def knowledge_info() -> dict[str, Any]:
        pack = load_pack_v2()
        return {
            "id": pack.id,
            "version": pack.version,
            "sha256": pack.canonical_sha256,
            "rule_count": len(pack.rules),
            "categories": list(pack.categories),
            "data_categories": list(pack.data_categories),
            "source_count": len(pack.sources),
        }

    @router.get("/apps")
    def list_apps() -> dict[str, list[dict]]:
        store = require_catalog()
        runs = require_runs()
        latest_map = runs.latest_run_summary_by_artifact()
        return {
            "items": [
                _enrich_artifact(store, item, latest_map.get(item.sha256))
                for item in store.list_artifact_summaries()
            ]
        }

    @router.get("/artifacts/{sha256}")
    def artifact_detail(sha256: str) -> dict:
        store = require_catalog()
        runs = require_runs()
        summary = store.artifact_summary(sha256)
        if summary is None:
            raise HTTPException(status_code=404, detail="Artifact not found")
        latest_list = runs.list_runs(artifact_sha256=sha256, limit=1)
        return _enrich_artifact(store, summary, latest_list[0] if latest_list else None)

    @router.delete("/artifacts/{sha256}")
    def delete_artifact(sha256: str) -> dict[str, Any]:
        store = require_catalog()
        if not store.delete_artifact(sha256):
            raise HTTPException(status_code=404, detail="Artifact not found")
        return {"deleted": True, "sha256": sha256}

    @router.get("/analysis/worker")
    def analysis_worker_status() -> dict:
        return asdict(worker_readiness())

    @router.post("/artifacts/{sha256}/analysis")
    async def analyze_artifact(sha256: str) -> dict:
        runner = require_runner()
        try:
            saved_run, sup_result = await asyncio.to_thread(runner.run_sync, sha256)
        except AnalysisExecutionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        payload = dict(saved_run["document"])
        payload["run_id"] = saved_run["id"]
        payload["isolation"] = {
            "backend": sup_result.backend,
            "level": sup_result.isolation_level,
        }
        return payload

    @router.post("/artifacts/{sha256}/jobs", status_code=202)
    async def enqueue_analysis_job(sha256: str, request: Request) -> dict[str, Any]:
        runner = require_runner()
        body: dict[str, Any] = {}
        raw = await request.body()
        if raw.strip():
            try:
                parsed = await request.json()
            except ValueError as exc:
                raise HTTPException(
                    status_code=400, detail="Invalid JSON body"
                ) from exc
            if type(parsed) is not dict or not set(parsed) <= {
                "idempotency_key",
                "require_container",
            }:
                raise HTTPException(status_code=422, detail="Unexpected job fields")
            body = parsed
        idem_key = body.get("idempotency_key")
        if idem_key is not None and (
            type(idem_key) is not str or not idem_key.strip() or len(idem_key) > 128
        ):
            raise HTTPException(
                status_code=422, detail="idempotency_key must be a short string"
            )
        req_container = body.get("require_container", False)
        if type(req_container) is not bool:
            raise HTTPException(
                status_code=422, detail="require_container must be a boolean"
            )
        try:
            job, created = runner.enqueue(
                sha256,
                idempotency_key=idem_key.strip() if idem_key else None,
                require_container=req_container,
            )
        except AnalysisExecutionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        return {**job, "created": created}

    @router.get("/jobs")
    def list_jobs(
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, list[dict]]:
        runs = require_runs()
        return {"items": runs.list_jobs(limit=limit)}

    @router.get("/jobs/{job_id}")
    def get_job(job_id: str) -> dict[str, Any]:
        runs = require_runs()
        job = runs.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return job

    @router.post("/jobs/{job_id}/cancel")
    def cancel_job(job_id: str) -> dict[str, Any]:
        runner = require_runner()
        job = runner.cancel(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return job

    @router.get("/runs")
    def list_runs(
        artifact_sha256: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, list[dict]]:
        runs = require_runs()
        return {"items": runs.list_runs(artifact_sha256=artifact_sha256, limit=limit)}

    @router.get("/artifacts/{sha256}/runs")
    def list_artifact_runs(
        sha256: str, limit: int = Query(default=50, ge=1, le=500)
    ) -> dict[str, list[dict]]:
        store = require_catalog()
        runs = require_runs()
        if store.artifact_summary(sha256) is None:
            raise HTTPException(status_code=404, detail="Artifact not found")
        return {"items": runs.list_runs(artifact_sha256=sha256, limit=limit)}

    @router.get("/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        runs = require_runs()
        record = runs.get_run(run_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Analysis run not found")
        return record

    @router.post("/runs/{run_id}/reevaluate", status_code=201)
    def reevaluate_run(run_id: str) -> dict[str, Any]:
        runs = require_runs()
        try:
            return runs.reevaluate_run(run_id)
        except KeyError as exc:
            raise HTTPException(
                status_code=404, detail="Analysis run not found"
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @router.get("/runs/{run_id}/export")
    def export_analysis_run(
        run_id: str,
        fmt: str = Query(default="json", alias="format"),
    ) -> Response:
        runs = require_runs()
        record = runs.get_run(run_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Analysis run not found")
        try:
            content, media_type, ext = export_run(record, fmt)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        short_id = run_id[:8]
        return Response(
            content=content,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="appprism-{short_id}.{ext}"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.get("/builds")
    def list_builds(
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, list[dict]]:
        builds = require_builds()
        return {"items": builds.list_builds(limit=limit)}

    @router.get("/diff")
    def diff_analysis_runs(
        base: str = Query(min_length=1),
        target: str = Query(min_length=1),
    ) -> dict[str, Any]:
        runs = require_runs()
        base_run = runs.get_run(base)
        if base_run is None:
            raise HTTPException(status_code=404, detail="Base run not found")
        target_run = runs.get_run(target)
        if target_run is None:
            raise HTTPException(status_code=404, detail="Target run not found")
        return diff_runs(base_run, target_run)

    @router.post("/import", status_code=201)
    async def import_artifact(request: Request) -> dict:
        store = require_catalog()
        runs = require_runs()
        content_length = request.headers.get("content-length")
        if content_length is not None:
            if not content_length.isdecimal():
                raise HTTPException(status_code=400, detail="Invalid content length")
            if int(content_length) > max_upload_bytes + MULTIPART_OVERHEAD_BYTES:
                raise HTTPException(
                    status_code=413, detail="Upload exceeds the configured byte limit"
                )

        try:
            form = await request.form(max_files=1, max_fields=0)
        except MultiPartException as exc:
            raise HTTPException(
                status_code=400, detail="Malformed multipart upload"
            ) from exc

        try:
            entries = list(form.multi_items())
            if len(entries) != 1 or entries[0][0] != "file":
                raise HTTPException(
                    status_code=400, detail="Upload must contain one file field"
                )
            upload = entries[0][1]
            if not isinstance(upload, UploadFile):
                raise HTTPException(
                    status_code=400, detail="Upload field must be a file"
                )
            filename = upload.filename
            if (
                not filename
                or len(filename) > 255
                or "/" in filename
                or "\\" in filename
                or filename in {".", ".."}
            ):
                raise HTTPException(status_code=400, detail="Unsafe upload filename")
            suffix = Path(filename).suffix.casefold()
            if suffix not in ALLOWED_SUFFIXES:
                raise HTTPException(
                    status_code=415, detail="Unsupported artifact extension"
                )

            fd, temp_path = store.create_staging_file(suffix)
            size = 0
            try:
                with os.fdopen(fd, "wb") as destination:
                    while chunk := await upload.read(UPLOAD_CHUNK_BYTES):
                        size += len(chunk)
                        if size > max_upload_bytes:
                            raise HTTPException(
                                status_code=413,
                                detail="Upload exceeds the configured byte limit",
                            )
                        destination.write(chunk)
                    destination.flush()
                    os.fsync(destination.fileno())
                imported = await asyncio.to_thread(
                    store.import_artifact,
                    temp_path,
                    SourceRecord(source="browser-upload", reference=filename[:120]),
                )
            except ArtifactImportError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            finally:
                temp_path.unlink(missing_ok=True)

            summary = store.artifact_summary(imported.sha256)
            if summary is None:
                raise HTTPException(
                    status_code=500, detail="Imported artifact is missing"
                )
            latest_list = runs.list_runs(artifact_sha256=imported.sha256, limit=1)
            return _enrich_artifact(
                store, summary, latest_list[0] if latest_list else None
            )
        finally:
            await form.close()

    def fdroid_index(*, include_archive: bool = False) -> FdroidIndex:
        try:
            return fdroid_cache.get(include_archive=include_archive)
        except (ArtifactImportError, OSError, RuntimeError, httpx.HTTPError) as exc:
            raise HTTPException(
                status_code=502, detail="F-Droid index unavailable"
            ) from exc

    @router.post("/sources/fdroid/search")
    def search_fdroid(payload: dict) -> dict:
        query = payload.get("query")
        if (
            not set(payload) <= {"query", "include_archive"}
            or not isinstance(query, str)
            or not query.strip()
            or len(query) > 200
        ):
            raise HTTPException(
                status_code=422, detail="query must be a non-empty string"
            )
        include_archive = payload.get("include_archive", False)
        if not isinstance(include_archive, bool):
            raise HTTPException(
                status_code=422, detail="include_archive must be a boolean"
            )
        index = fdroid_index(include_archive=include_archive)
        items = []
        for app in index.search(query):
            package = app.get("packageName")
            if not isinstance(package, str):
                continue
            items.append(
                {
                    "package_name": package,
                    "name": index.app_display_name(app),
                    "summary": index.app_summary(app),
                    "version_count": len(index.versions(package)),
                }
            )
        return {"items": items}

    @router.get("/sources/fdroid/apps/{package_name}/versions")
    def fdroid_versions(
        package_name: str,
        include_archive: bool = Query(default=False),
    ) -> dict:
        index = fdroid_index(include_archive=include_archive)
        versions = index.versions(package_name)
        return {
            "package_name": package_name,
            "versions": [
                {
                    "version_code": item.version_code,
                    "version_name": item.version_name,
                    "size": item.size,
                    "sha256": item.sha256,
                }
                for item in versions
            ],
        }

    @router.post("/sources/fdroid/download")
    def download_fdroid(payload: dict) -> dict:
        store = require_catalog()
        runs = require_runs()
        package = payload.get("package_name")
        code = payload.get("version_code")
        include_archive = payload.get("include_archive", False)
        if (
            not set(payload) <= {"package_name", "version_code", "include_archive"}
            or not isinstance(package, str)
            or not isinstance(code, int)
            or isinstance(code, bool)
            or not isinstance(include_archive, bool)
        ):
            raise HTTPException(
                status_code=422,
                detail="package_name and integer version_code are required",
            )
        index = fdroid_index(include_archive=include_archive)
        version = next(
            (item for item in index.versions(package) if item.version_code == code),
            None,
        )
        if version is None:
            raise HTTPException(status_code=404, detail="F-Droid version not found")
        if version.size > max_upload_bytes:
            raise HTTPException(
                status_code=413, detail="F-Droid APK exceeds the configured byte limit"
            )
        try:
            with store.create_staging_dir(prefix="fdroid-") as temp_dir:
                path = fdroid_cache.source.download(index, version, Path(temp_dir))
                imported = store.import_artifact(
                    path,
                    SourceRecord(
                        source="fdroid",
                        reference=f"{version.package_name}@{version.version_code}",
                    ),
                )
        except (ArtifactImportError, OSError, RuntimeError, httpx.HTTPError) as exc:
            raise HTTPException(
                status_code=502, detail="F-Droid APK download or import failed"
            ) from exc
        summary = store.artifact_summary(imported.sha256)
        if summary is None:
            raise HTTPException(
                status_code=500, detail="Imported F-Droid artifact is missing"
            )
        app = next(
            (item for item in index.apps if item.get("packageName") == package), {}
        )
        latest_list = runs.list_runs(artifact_sha256=imported.sha256, limit=1)
        return {
            **_enrich_artifact(store, summary, latest_list[0] if latest_list else None),
            "package_name": package,
            "version_code": code,
            "app_name": index.app_display_name(app) if app else package,
        }

    return router
