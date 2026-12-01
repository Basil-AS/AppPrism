import asyncio
import hashlib
import io
import zipfile

import httpx
import pytest

from appprism.api import UploadBodyLimitMiddleware
from appprism.cli import create_app
from appprism.importer import Catalog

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
