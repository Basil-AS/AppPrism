import asyncio
import hashlib
import io
import json
import zipfile

import httpx
import pytest

from appprism import api as api_module
from appprism import job_runner as runner_module
from appprism.analyzers.static_engine import EXTRACTOR_NAME, EXTRACTOR_VERSION
from appprism.api import UploadBodyLimitMiddleware
from appprism.cli import create_app
from appprism.importer import Catalog
from appprism.knowledge.v2 import load_pack_v2
from appprism.worker import analysis_config_sha256
from appprism.worker_result import OutputFile, StageResult
from appprism.worker_supervisor import SupervisorResult, WorkerReadiness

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

    async def request(self, method, path, *, headers=None, files=None, json_body=None):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url=ORIGIN
        ) as client:
            return await client.request(
                method, path, headers=headers, files=files, json=json_body
            )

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
        return asyncio.run(
            self.request(
                "POST",
                "/api/session",
                headers={
                    "Host": HOST,
                    "Origin": ORIGIN,
                    "X-AppPrism-Bootstrap": BOOTSTRAP,
                },
            )
        )

    def get(self, path, *, token=None):
        headers = {"Host": HOST, "Origin": ORIGIN}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return asyncio.run(self.request("GET", path, headers=headers))

    def delete(self, path, *, token=None):
        headers = {"Host": HOST, "Origin": ORIGIN}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return asyncio.run(self.request("DELETE", path, headers=headers))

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


def _v2_doc(member_digests, *, config_sha256=None):
    pack = load_pack_v2()
    members = [
        {
            "sha256": member,
            "member_name": "base.apk"
            if len(member_digests) == 1
            else f"{member[:12]}.apk",
            "package_name": "com.example.demo",
            "version_name": "1.0.0",
            "version_code": 1,
            "status": "complete",
            "manifest": {
                "package_name": "com.example.demo",
                "version_name": "1.0.0",
                "long_version_code": 1,
                "permissions": [],
            },
            "network_security_config": None,
            "signature": {
                "state": "unsigned",
                "current_signer_sha256s": [],
                "certificate_sha256s": [],
                "schemes": [],
                "diagnostics": [],
            },
            "native": {"frameworks": [], "abis": [], "libraries": [], "asset_urls": []},
            "domains": [],
            "sdks": [],
            "permission_usage": [],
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
        for member in member_digests
    ]
    return {
        "schema_version": 2,
        "config_sha256": config_sha256 or analysis_config_sha256(),
        "artifact_sha256": member_digests[0] if len(member_digests) == 1 else None,
        "extractor": {"name": EXTRACTOR_NAME, "version": EXTRACTOR_VERSION},
        "knowledge": {"version": pack.version, "sha256": pack.canonical_sha256},
        "status": "completed",
        "coverage": {"finding_limit": 5000, "findings_truncated": False},
        "members": members,
        "observations": {m: [] for m in member_digests},
    }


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
    assert {
        "sha256",
        "size",
        "container_kind",
        "imported_at",
        "provenance_count",
        "source",
        "reference",
        "member_count",
        "latest_run_id",
        "latest_status",
        "package_name",
        "version_name",
        "version_code",
        "finding_count",
        "category_counts",
        "signature_state",
        "isolation_level",
        "latest_analyzed_at",
    } == set(item)
    assert item["size"] == len(payload)
    assert item["container_kind"] == "apk"
    assert item["provenance_count"] == 1
    assert item["source"] == "browser-upload"
    assert item["reference"] == "demo.apk"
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
        runner_module,
        "worker_readiness",
        lambda **kwargs: WorkerReadiness(
            True,
            "ready",
            backend="docker",
            isolation_level="container",
            image_id="sha256:" + "1" * 64,
        ),
    )

    def fake_supervise(job, inputs, **kwargs):
        assert set(inputs) == set(job.member_sha256) == set(expected_members)
        document = _v2_doc(job.member_sha256, config_sha256=job.config_sha256)
        return SupervisorResult(
            StageResult(
                "completed",
                files=(
                    OutputFile(
                        "analysis.json",
                        json.dumps(document, separators=(",", ":")).encode(),
                    ),
                ),
            ),
            backend="docker",
            isolation_level="container",
            image_id="sha256:" + "1" * 64,
        )

    monkeypatch.setattr(runner_module, "supervise_v2", fake_supervise)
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
    body = response.json()
    assert body["run_id"]
    assert body["isolation"] == {"backend": "docker", "level": "container"}
    assert {item["sha256"] for item in body["members"]} == set(expected_members)
    # Run is persisted and BuildStore is populated
    assert client.get(f"/api/v1/runs/{body['run_id']}", token=token).status_code == 200
    builds = client.get("/api/v1/builds", token=token).json()["items"]
    assert len(builds) >= 1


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
    assert imported.json()["member_count"] == 2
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
            False, "Install Docker or Podman and run appprism setup-worker"
        )

    monkeypatch.setattr(api_module, "worker_readiness", readiness)
    assert client.get("/api/v1/analysis/worker").status_code == 401
    assert probes == []
    response = client.get("/api/v1/analysis/worker", token=token)
    assert response.status_code == 200
    body = response.json()
    assert body["available"] is False
    assert body["reason"] == "Install Docker or Podman and run appprism setup-worker"
    assert body["backend"] == "none"
    assert body["isolation_level"] == "none"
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
        (StageResult("completed"), 502, "no document"),
        (StageResult("failed", "invalid worker result"), 502, "invalid worker result"),
        (
            StageResult("unavailable", "Docker CLI unavailable"),
            503,
            "Docker CLI unavailable",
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
        runner_module,
        "worker_readiness",
        lambda **kwargs: WorkerReadiness(
            True,
            "ready",
            backend="docker",
            isolation_level="container",
            image_id="sha256:" + "1" * 64,
        ),
    )
    monkeypatch.setattr(
        runner_module,
        "supervise_v2",
        lambda job, inputs, **kwargs: SupervisorResult(result, "docker", "container"),
    )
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


def test_delete_artifact_and_knowledge_endpoint(api):
    client, token, _ = api
    kb = client.get("/api/v1/knowledge", token=token)
    assert kb.status_code == 200
    assert kb.json()["rule_count"] >= 200

    digest = client.post_upload(
        "/api/v1/import", "dropme.apk", apk_bytes(), token=token
    ).json()["sha256"]
    assert client.delete(f"/api/v1/artifacts/{digest}", token=token).status_code == 200
    assert client.get(f"/api/v1/artifacts/{digest}", token=token).status_code == 404
    assert client.delete(f"/api/v1/artifacts/{digest}", token=token).status_code == 404


def test_streaming_body_guard_caps_requests_without_content_length():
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
