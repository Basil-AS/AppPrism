"""Authenticated local catalog routes for private artifact import."""

import asyncio
import json
import os
import time
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path
from threading import Lock
from uuid import uuid4

import httpx
from fastapi import APIRouter, HTTPException, Request
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from appprism.archive import MAX_CONTAINER_BYTES
from appprism.errors import ArtifactImportError
from appprism.fdroid import FdroidIndex, FdroidSource
from appprism.importer import Catalog
from appprism.models import SourceRecord
from appprism.worker import analysis_config_sha256
from appprism.worker_manifest import MAX_MEMBERS, JobManifest, ResourceLimits
from appprism.worker_result import MAX_OUTPUT_BYTES
from appprism.worker_supervisor import supervise, validated_worker, worker_readiness

MAX_UPLOAD_BYTES = MAX_CONTAINER_BYTES
MULTIPART_OVERHEAD_BYTES = 1024 * 1024
UPLOAD_CHUNK_BYTES = 1024 * 1024
ALLOWED_SUFFIXES = {".apk", ".apks", ".xapk", ".apkm"}
FDROID_INDEX_TTL_SECONDS = 12 * 60 * 60
ANALYSIS_LIMITS = ResourceLimits(
    cpu_capacity_millicores=2000,
    memory_bytes=2 << 30,
    max_processes=128,
    wall_time_seconds=240,
    guest_storage_bytes=128 << 20,
    output_bytes=MAX_OUTPUT_BYTES,
)


def _validate_analysis_document(
    data: bytes, member_digests: tuple[str, ...], config_sha256: str
) -> dict:
    if len(data) > MAX_OUTPUT_BYTES // 2:
        raise ValueError("analysis document exceeds its result budget")
    try:
        payload = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("worker analysis document is invalid") from exc
    expected_fields = {
        "schema_version",
        "config_sha256",
        "artifact_sha256",
        "parser",
        "knowledge",
        "status",
        "coverage",
        "members",
    }
    if (
        type(payload) is not dict
        or set(payload) != expected_fields
        or type(payload["schema_version"]) is not int
        or payload["schema_version"] != 1
        or payload["config_sha256"] != config_sha256
        or payload["status"] not in {"completed", "partial"}
        or payload["artifact_sha256"]
        != (member_digests[0] if len(member_digests) == 1 else None)
        or type(payload["parser"]) is not dict
        or payload["parser"] != {"name": "Androguard", "version": "4.1.4"}
        or type(payload["knowledge"]) is not dict
        or set(payload["knowledge"]) != {"version", "sha256"}
        or type(payload["knowledge"]["version"]) is not str
        or type(payload["knowledge"]["sha256"]) is not str
        or payload["knowledge"]["sha256"] != _expected_knowledge_sha256()
        or type(payload["coverage"]) is not dict
        or set(payload["coverage"]) != {"finding_limit", "findings_truncated"}
        or type(payload["coverage"]["finding_limit"]) is not int
        or type(payload["coverage"]["findings_truncated"]) is not bool
        or type(payload["members"]) is not list
        or len(payload["members"]) != len(member_digests)
    ):
        raise ValueError("worker analysis document does not match the job")

    expected_members = set(member_digests)
    seen_members = set()
    finding_fields = {
        "rule_id",
        "category_id",
        "claim",
        "observed_value",
        "evidence_tier",
        "confidence",
        "status",
        "version_status",
        "source_ids",
        "data_categories",
        "location",
        "android_api_min",
        "limitations",
    }
    for member in payload["members"]:
        if (
            type(member) is not dict
            or set(member)
            != {
                "sha256",
                "package_name",
                "version_name",
                "status",
                "coverage",
                "findings",
            }
            or member["sha256"] not in expected_members
            or member["sha256"] in seen_members
            or any(
                member[key] is not None and type(member[key]) is not str
                for key in ("package_name", "version_name")
            )
            or member["status"] not in {"complete", "partial"}
            or type(member["coverage"]) is not dict
            or set(member["coverage"])
            != {
                "dex_files",
                "parsed_dex_files",
                "methods",
                "callsites",
                "field_references",
                "strings",
                "warnings",
                "limits",
            }
            or type(member["findings"]) is not list
        ):
            raise ValueError("worker member result is invalid")
        seen_members.add(member["sha256"])
        coverage = member["coverage"]
        if (
            any(
                type(coverage[key]) is not int or coverage[key] < 0
                for key in (
                    "dex_files",
                    "parsed_dex_files",
                    "methods",
                    "callsites",
                    "field_references",
                    "strings",
                )
            )
            or type(coverage["warnings"]) is not list
            or any(type(warning) is not str for warning in coverage["warnings"])
            or type(coverage["limits"]) is not dict
        ):
            raise ValueError("worker coverage result is invalid")
        for finding in member["findings"]:
            if (
                type(finding) is not dict
                or set(finding) != finding_fields
                or not all(
                    type(finding[key]) is str and finding[key]
                    for key in (
                        "rule_id",
                        "category_id",
                        "claim",
                        "observed_value",
                        "evidence_tier",
                        "confidence",
                        "status",
                        "version_status",
                        "location",
                        "limitations",
                    )
                )
                or finding["evidence_tier"] not in {"E0", "E1"}
                or finding["confidence"] not in {"low", "medium", "high"}
                or finding["status"] != "candidate"
                or finding["version_status"]
                not in {
                    "not_versioned",
                    "unknown",
                    "within_tested_range",
                    "outside_tested_range",
                }
                or (
                    finding["android_api_min"] is not None
                    and (
                        type(finding["android_api_min"]) is not int
                        or finding["android_api_min"] < 1
                    )
                )
                or not finding["location"].startswith(member["sha256"] + "!")
                or type(finding["source_ids"]) is not list
                or any(type(item) is not str for item in finding["source_ids"])
                or type(finding["data_categories"]) is not list
                or any(type(item) is not str for item in finding["data_categories"])
            ):
                raise ValueError("worker finding is invalid")
    if seen_members != expected_members:
        raise ValueError("worker member set is incomplete")
    return payload


def _expected_knowledge_sha256() -> str:
    from appprism.knowledge import load_core_pack

    return load_core_pack().canonical_sha256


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

    def get(self, *, include_archive: bool = False) -> FdroidIndex:
        now = time.monotonic()
        with self._lock:
            if self._index is None or now - self._loaded_at >= self.ttl_seconds:
                index = (
                    self.source.refresh(include_archive=True)
                    if include_archive
                    else self.source.refresh()
                )
                if not index.verified:
                    raise ArtifactImportError("F-Droid index signature is not verified")
                self._index = index
                self._loaded_at = time.monotonic()
            return self._index


class _UploadBodyTooLarge(MultiPartException):
    pass


MAX_JSON_BODY_BYTES = 1024 * 1024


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
        if method in {"GET", "HEAD", "OPTIONS"}:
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


def create_catalog_router(
    catalog: Catalog | None,
    *,
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
    fdroid_source: FdroidSource | None = None,
) -> APIRouter:
    if not isinstance(max_upload_bytes, int) or max_upload_bytes <= 0:
        raise ValueError("max_upload_bytes must be a positive integer")
    router = APIRouter(prefix="/api/v1")
    fdroid_cache = FdroidIndexCache(fdroid_source or FdroidSource())

    def require_catalog() -> Catalog:
        if catalog is None:
            raise HTTPException(
                status_code=503, detail="Local catalog is not configured"
            )
        return catalog

    @router.get("/apps")
    def list_apps() -> dict[str, list[dict]]:
        store = require_catalog()
        return {"items": [asdict(item) for item in store.list_artifact_summaries()]}

    @router.get("/artifacts/{sha256}")
    def artifact_detail(sha256: str) -> dict:
        store = require_catalog()
        summary = store.artifact_summary(sha256)
        if summary is None:
            raise HTTPException(status_code=404, detail="Artifact not found")
        return asdict(summary)

    @router.get("/analysis/worker")
    def analysis_worker_status() -> dict:
        # A sync route keeps the bounded runtime probe off the event loop.
        # This checks readiness only; supervise revalidates before every job.
        return asdict(worker_readiness())

    @router.post("/artifacts/{sha256}/analysis")
    async def analyze_artifact(sha256: str) -> dict:
        store = require_catalog()
        summary = store.artifact_summary(sha256)
        if summary is None:
            raise HTTPException(status_code=404, detail="Artifact not found")
        if summary.container_kind == "apk":
            members = (sha256,)
        else:
            members = tuple(
                sorted(
                    {
                        member.sha256
                        for member in store.members_for(sha256, summary.container_kind)
                        if member.role == "apk_candidate"
                    }
                )
            )
            if not members:
                raise HTTPException(status_code=415, detail="No APK members found")
            if len(members) > MAX_MEMBERS:
                raise HTTPException(
                    status_code=422,
                    detail=f"Analysis supports at most {MAX_MEMBERS} unique APK members",
                )
        runtime = validated_worker()
        if runtime is None:
            raise HTTPException(
                status_code=503,
                detail=(
                    "Analysis worker is not packaged in this installation. "
                    "Install the release wheel and run appprism setup-worker."
                ),
            )
        config_digest = analysis_config_sha256()
        job = JobManifest(
            job_id=uuid4(),
            member_sha256=members,
            config_sha256=config_digest,
            image_sha256=runtime.image_sha256,
            tool_name="androguard",
            tool_version="4.1.4",
            limits=ANALYSIS_LIMITS,
        )
        try:
            with ExitStack() as stack:
                sources = {
                    member: stack.enter_context(store.blob_path(member).open("rb"))
                    for member in members
                }
                result = await asyncio.to_thread(supervise, job, sources)
        except OSError as exc:
            raise HTTPException(
                status_code=500, detail="Catalog APK could not be read"
            ) from exc
        if result.status == "unavailable":
            raise HTTPException(
                status_code=503,
                detail=f"Analysis worker unavailable: {result.reason or 'runtime validation failed'}",
            )
        if result.status not in {"completed", "partial"}:
            raise HTTPException(
                status_code=502,
                detail=f"Analysis did not complete: {result.reason or result.status}",
            )
        document = next(
            (item.data for item in result.files if item.name == "analysis.json"),
            None,
        )
        if document is None:
            raise HTTPException(
                status_code=504 if result.reason == "wall time limit reached" else 502,
                detail=(
                    "Analysis stopped without usable evidence: "
                    f"{result.reason or 'worker returned no analysis document'}"
                ),
            )
        try:
            payload = _validate_analysis_document(document, members, config_digest)
        except (ValueError, TypeError, KeyError) as exc:
            raise HTTPException(
                status_code=502, detail="Analysis worker returned invalid evidence"
            ) from exc
        return payload

    @router.post("/import", status_code=201)
    async def import_artifact(request: Request) -> dict:
        store = require_catalog()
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
                    SourceRecord(source="browser-upload"),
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
            return asdict(summary)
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
    def fdroid_versions(package_name: str) -> dict:
        index = fdroid_index()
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
        package = payload.get("package_name")
        code = payload.get("version_code")
        if (
            set(payload) != {"package_name", "version_code"}
            or not isinstance(package, str)
            or not isinstance(code, int)
            or isinstance(code, bool)
        ):
            raise HTTPException(
                status_code=422,
                detail="package_name and integer version_code are required",
            )
        index = fdroid_index()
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
        return {
            **asdict(summary),
            "package_name": package,
            "version_code": code,
            "app_name": index.app_display_name(app) if app else package,
        }

    return router
