"""Authenticated local catalog routes for private artifact import."""

import os
import tempfile
from dataclasses import asdict
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from appprism.archive import MAX_CONTAINER_BYTES
from appprism.errors import ArtifactImportError
from appprism.importer import Catalog
from appprism.models import SourceRecord

MAX_UPLOAD_BYTES = MAX_CONTAINER_BYTES
MULTIPART_OVERHEAD_BYTES = 1024 * 1024
UPLOAD_CHUNK_BYTES = 1024 * 1024
ALLOWED_SUFFIXES = {".apk", ".apks", ".xapk", ".apkm"}


class _UploadBodyTooLarge(MultiPartException):
    pass


class UploadBodyLimitMiddleware:
    """Stop multipart parsing after a fixed total body budget without buffering it."""

    def __init__(self, app: ASGIApp, *, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not (
            scope.get("method") == "POST" and scope.get("path") == "/api/v1/import"
        ):
            await self.app(scope, receive, send)
            return
        received = 0
        exceeded = False

        async def limited_receive() -> Message:
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    exceeded = True
                    raise _UploadBodyTooLarge("multipart request exceeds upload limit")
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
) -> APIRouter:
    if not isinstance(max_upload_bytes, int) or max_upload_bytes <= 0:
        raise ValueError("max_upload_bytes must be a positive integer")
    router = APIRouter(prefix="/api/v1")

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

            fd, temp_name = tempfile.mkstemp(prefix="appprism-upload-", suffix=suffix)
            temp_path = Path(temp_name)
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
                imported = store.import_artifact(
                    temp_path, SourceRecord(source="browser-upload")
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

    return router
