import asyncio
import hashlib
import io
import json
import zipfile
from types import SimpleNamespace

import httpx
import pytest

from appprism import api as api_module
from appprism.api import UploadBodyLimitMiddleware
from appprism.cli import create_app
from appprism.importer import Catalog
from appprism.worker import analysis_config_sha256
from appprism.worker_result import OutputFile, StageResult
from appprism.worker_supervisor import WorkerReadiness

ORIGIN = "http://127.0.0.1:8765"
HOST = "127.0.0.1:8765"
BOOTSTRAP = "C" * 43


def apk_bytes(*, has_manifest=True):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        if has_manifest:
            archive.writestr("AndroidManifest.xml", b"synthetic fixture only")
        archive.writestr("classes.dex", b"not executed or parsed")
    return output.getvalue()


class Api:
    def __init__(self, app):
        self.app = app

    async def request(self, method, path, *, headers=None, files=None):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url=ORIGIN
        ) as client:
            return await client.request(method, path, headers=headers, files=files)

    async def stream_request(self, path, body, *, headers):
        class Chunks(httpx.AsyncByteStream):
            async def __aiter__(self):
                for start in range(0, len(body), 64 * 1024):
                    yield body[start : start + 64 * 1024]

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url=ORIGIN
        ) as client:
            return await client.post(path, headers=headers, content=Chunks())

    def exchange(self):
        async def run():
            return await self.request(
                "POST",
                "/api/session",
                headers={
                    "Host": HOST,
                    "Origin": ORIGIN,
                    "X-AppPrism-Bootstrap": BOOTSTRAP,
                },
            )

        return asyncio.run(run())

    def get(self, path, *, token=None):
        headers = {"Host": HOST, "Origin": ORIGIN}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return asyncio.run(self.request("GET", path, headers=headers))

    def post_upload(self, path, filename, content, *, token=None, origin=ORIGIN):
        headers = {"Host": HOST, "Origin": origin}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return asyncio.run(
            self.request(
                "POST",
                path,
                headers=headers,
                files={"file": (filename, content, "application/octet-stream")},
            )
        )


@pytest.fixture
def api(tmp_path):
    catalog = Catalog(tmp_path / "private catalog")
    client = Api(
        create_app(
            expected_origin=ORIGIN,
            bootstrap_secret=BOOTSTRAP,
            catalog=catalog,
        )
    )
    token = client.exchange().json()["access_token"]
    return client, token, catalog


def test_catalog_routes_require_authenticated_same_origin(api):
    client, token, _ = api
    assert client.get("/api/v1/apps").status_code == 401
    rejected = client.post_upload(
        "/api/v1/import",
        "test.apk",
        apk_bytes(),
        token=token,
        origin="http://evil.test",
    )
    assert rejected.status_code == 403


def test_upload_imports_exact_bytes_lists_metadata_and_deduplicates(api):
    client, token, catalog = api
    payload = apk_bytes()
    first = client.post_upload("/api/v1/import", "demo.apk", payload, token=token)
    assert first.status_code == 201
    item = first.json()
    assert set(item) == {
        "sha256",
        "size",
        "container_kind",
        "imported_at",
        "provenance_count",
    }
    assert item["size"] == len(payload)
    assert item["container_kind"] == "apk"
    assert item["provenance_count"] == 1
    assert item["sha256"] == hashlib.sha256(payload).hexdigest()

    second = client.post_upload(
        "/api/v1/import", "same-bytes.apk", payload, token=token
    )
    assert second.status_code == 201
    assert second.json()["sha256"] == item["sha256"]
    assert second.json()["provenance_count"] == 2
    assert client.get("/api/v1/apps", token=token).json() == {"items": [second.json()]}
    assert catalog.read_blob(item["sha256"]) == payload
    assert (
        client.get(f"/api/v1/artifacts/{item['sha256']}", token=token).json()
        == second.json()
    )


@pytest.mark.parametrize(
    ("container", "duplicate_member"),
    [("apk", False), ("apkm", False), ("apkm", True)],
)
def test_analysis_api_runs_exact_catalog_members_and_validates_evidence(
    api, monkeypatch, container, duplicate_member
):
    client, token, catalog = api
    payload = apk_bytes()
    if container == "apkm":
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr("base.apk", payload)
            archive.writestr(
                "split_config.en.apk",
                payload if duplicate_member else payload + b"split",
            )
        payload = output.getvalue()
    imported = client.post_upload(
        "/api/v1/import", f"sample.{container}", payload, token=token
    )
    assert imported.status_code == 201
    digest = imported.json()["sha256"]
    summary = catalog.artifact_summary(digest)
    expected_members = (
        (digest,)
        if container == "apk"
        else tuple(
            {
                item.sha256
                for item in catalog.members_for(digest, summary.container_kind)
                if item.role == "apk_candidate"
            }
        )
    )
    monkeypatch.setattr(
        api_module,
        "validated_worker",
        lambda: SimpleNamespace(image_sha256="1" * 64),
    )

    def fake_supervise(job, inputs):
        assert set(inputs) == set(job.member_sha256) == set(expected_members)
        members = [
            {
                "sha256": member,
                "package_name": None,
                "version_name": None,
                "status": "complete",
                "coverage": {
                    "dex_files": 0,
                    "parsed_dex_files": 0,
                    "methods": 0,
                    "callsites": 0,
                    "field_references": 0,
                    "strings": 0,
                    "warnings": [],
                    "limits": {},
                },
                "findings": [],
            }
            for member in job.member_sha256
        ]
        from appprism.knowledge import load_core_pack

        pack = load_core_pack()
        document = {
            "schema_version": 1,
            "config_sha256": analysis_config_sha256(),
            "artifact_sha256": job.member_sha256[0]
            if len(job.member_sha256) == 1
            else None,
            "parser": {"name": "Androguard", "version": "4.1.4"},
            "knowledge": {"version": pack.version, "sha256": pack.canonical_sha256},
            "status": "completed",
            "coverage": {"finding_limit": 5000, "findings_truncated": False},
            "members": members,
        }
        return StageResult(
            "completed",
            files=(
                OutputFile(
                    "analysis.json",
                    json.dumps(document, separators=(",", ":")).encode(),
                ),
            ),
        )

    monkeypatch.setattr(api_module, "supervise", fake_supervise)
    response = asyncio.run(
        client.request(
            "POST",
            f"/api/v1/artifacts/{digest}/analysis",
            headers={
                "Host": HOST,
                "Origin": ORIGIN,
                "Authorization": f"Bearer {token}",
            },
        )
    )
    assert response.status_code == 200
    assert {item["sha256"] for item in response.json()["members"]} == set(
        expected_members
    )


def test_split_import_lists_artifacts_without_exposing_internal_blobs(api):
    client, token, catalog = api
    base = apk_bytes()
    split = apk_bytes() + b"split"
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("base.apk", base)
        archive.writestr("split_config.en.apk", split)
        archive.writestr("base.apk.idsig", b"opaque signature sidecar")
    imported = client.post_upload(
        "/api/v1/import", "package.apkm", output.getvalue(), token=token
    )
    assert imported.status_code == 201
    assert catalog.blob_count() == 4
    assert client.get("/api/v1/apps", token=token).json() == {
        "items": [imported.json()]
    }
    base_digest = hashlib.sha256(base).hexdigest()
    assert catalog.read_blob(base_digest) == base
    assert catalog.artifact_summary(base_digest) is None
    assert (
        client.get(f"/api/v1/artifacts/{base_digest}", token=token).status_code == 404
    )

    # Explicitly importing a previously embedded member makes it a library item
    # without duplicating or losing the original bundle's bytes.
    separately_imported = client.post_upload(
        "/api/v1/import", "base.apk", base, token=token
    )
    assert separately_imported.status_code == 201
    assert catalog.blob_count() == 4
    items = client.get("/api/v1/apps", token=token).json()["items"]
    assert {item["sha256"] for item in items} == {
        imported.json()["sha256"],
        base_digest,
    }
    assert all(item["container_kind"] and item["imported_at"] for item in items)


def test_worker_readiness_requires_auth_and_reports_concrete_reason(api, monkeypatch):
    client, token, _ = api
    probes = []

    def readiness():
        probes.append(True)
        return WorkerReadiness(
            False, "Install the release wheel and run appprism setup-worker"
        )

    monkeypatch.setattr(api_module, "worker_readiness", readiness)
    assert client.get("/api/v1/analysis/worker").status_code == 401
    assert probes == []
    response = client.get("/api/v1/analysis/worker", token=token)
    assert response.status_code == 200
    assert response.json() == {
        "available": False,
        "reason": "Install the release wheel and run appprism setup-worker",
    }
    assert probes == [True]


@pytest.mark.parametrize(
    ("result", "status_code", "reason"),
    [
        (
            StageResult("partial", "wall time limit reached"),
            504,
            "wall time limit reached",
        ),
        (
            StageResult("partial", "worker memory limit reached"),
            502,
            "worker memory limit reached",
        ),
        (
            StageResult("partial", "worker output limit reached"),
            502,
            "worker output limit reached",
        ),
        (StageResult("completed"), 502, "worker returned no analysis document"),
        (StageResult("failed", "invalid worker result"), 502, "invalid worker result"),
        (
            StageResult("unavailable", "Docker CLI version mismatch"),
            503,
            "Docker CLI version mismatch",
        ),
    ],
)
def test_analysis_failures_return_useful_errors_instead_of_crashing(
    api, monkeypatch, result, status_code, reason
):
    client, token, _ = api
    digest = client.post_upload(
        "/api/v1/import", "sample.apk", apk_bytes(), token=token
    ).json()["sha256"]
    monkeypatch.setattr(
        api_module, "validated_worker", lambda: SimpleNamespace(image_sha256="1" * 64)
    )
    monkeypatch.setattr(api_module, "supervise", lambda job, inputs: result)
    response = asyncio.run(
        client.request(
            "POST",
            f"/api/v1/artifacts/{digest}/analysis",
            headers={
                "Host": HOST,
                "Origin": ORIGIN,
                "Authorization": f"Bearer {token}",
            },
        )
    )
    assert response.status_code == status_code
    assert reason in response.json()["detail"]


@pytest.mark.parametrize("digest", ["not-a-digest", "f" * 64])
def test_analysis_of_unknown_artifact_returns_not_found(api, digest):
    client, token, _ = api
    response = asyncio.run(
        client.request(
            "POST",
            f"/api/v1/artifacts/{digest}/analysis",
            headers={
                "Host": HOST,
                "Origin": ORIGIN,
                "Authorization": f"Bearer {token}",
            },
        )
    )
    assert response.status_code == 404


def test_bad_archive_and_unsafe_filename_are_rejected(api):
    client, token, _ = api
    bad = client.post_upload("/api/v1/import", "broken.apk", b"not a zip", token=token)
    assert bad.status_code == 400
    missing_manifest = client.post_upload(
        "/api/v1/import", "missing.apk", apk_bytes(has_manifest=False), token=token
    )
    assert missing_manifest.status_code == 400
    traversal = client.post_upload(
        "/api/v1/import", "../../outside.apk", apk_bytes(), token=token
    )
    assert traversal.status_code == 400


def test_upload_size_limit_is_enforced(tmp_path):
    catalog = Catalog(tmp_path / "catalog")
    app = create_app(
        expected_origin=ORIGIN,
        bootstrap_secret=BOOTSTRAP,
        catalog=catalog,
        max_upload_bytes=8,
    )
    client = Api(app)
    token = client.exchange().json()["access_token"]
    response = client.post_upload(
        "/api/v1/import", "large.apk", b"123456789", token=token
    )
    assert response.status_code == 413
    assert catalog.blob_count() == 0


def test_upload_stream_limit_applies_without_content_length(tmp_path):
    catalog = Catalog(tmp_path / "catalog")
    app = create_app(
        expected_origin=ORIGIN,
        bootstrap_secret=BOOTSTRAP,
        catalog=catalog,
        max_upload_bytes=8,
    )
    client = Api(app)
    token = client.exchange().json()["access_token"]
    boundary = b"AppPrismBoundary"
    body = (
        b"--" + boundary + b"\r\n"
        b'Content-Disposition: form-data; name="file"; filename="large.apk"\r\n'
        b"Content-Type: application/octet-stream\r\n\r\n"
        + b"A" * (1024 * 1024 + 128)
        + b"\r\n--"
        + boundary
        + b"--\r\n"
    )
    response = asyncio.run(
        client.stream_request(
            "/api/v1/import",
            body,
            headers={
                "Host": HOST,
                "Origin": ORIGIN,
                "Authorization": f"Bearer {token}",
                "Content-Type": f"multipart/form-data; boundary={boundary.decode()}",
            },
        )
    )
    assert response.status_code == 413
    assert catalog.blob_count() == 0


def test_missing_catalog_returns_service_unavailable():
    client = Api(create_app(expected_origin=ORIGIN, bootstrap_secret=BOOTSTRAP))
    token = client.exchange().json()["access_token"]
    assert client.get("/api/v1/apps", token=token).status_code == 503


def test_streaming_body_guard_caps_requests_without_content_length():
    import asyncio

    messages = iter(
        [
            {"type": "http.request", "body": b"1234", "more_body": True},
            {"type": "http.request", "body": b"5", "more_body": False},
        ]
    )
    sent = []

    async def receive():
        return next(messages)

    async def send(message):
        sent.append(message)

    async def application(scope, receive, send):
        while True:
            message = await receive()
            if not message.get("more_body"):
                break

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/import",
        "headers": [],
    }
    asyncio.run(
        UploadBodyLimitMiddleware(application, max_body_bytes=4)(scope, receive, send)
    )
    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 413
