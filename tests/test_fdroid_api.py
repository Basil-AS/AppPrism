import asyncio
import hashlib
import io
import subprocess
import zipfile
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest

from appprism import fdroid
from appprism.cli import create_app
from appprism.importer import Catalog

ORIGIN = "http://127.0.0.1:8765"
HOST = "127.0.0.1:8765"
BOOTSTRAP = "C" * 43
FIXTURE_DIR = Path(__file__).parent / "fixtures" / "fdroid"
FIXTURE_JAR = (FIXTURE_DIR / "synthetic-index.jar").read_bytes()
FIXTURE_CERT = FIXTURE_DIR / "synthetic-signer.pem"
FIXTURE_PIN = hashlib.sha256(
    subprocess.check_output(
        ["openssl", "x509", "-in", str(FIXTURE_CERT), "-outform", "DER"]
    )
).hexdigest()


class _Response:
    status_code = 200

    def __init__(self, content):
        self.content = content
        self.headers = {"content-length": str(len(content))}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_bytes(self, chunk_size):
        yield self.content


class _IndexClient:
    @contextmanager
    def stream(self, method, url):
        assert method == "GET"
        assert url == "https://f-droid.org/repo/index-v1.jar"
        yield _Response(FIXTURE_JAR)


def _apk_bytes():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        manifest = zipfile.ZipInfo(
            "AndroidManifest.xml", date_time=(2020, 1, 1, 0, 0, 0)
        )
        dex = zipfile.ZipInfo("classes.dex", date_time=(2020, 1, 1, 0, 0, 0))
        archive.writestr(manifest, b"synthetic")
        archive.writestr(dex, b"not executed")
    return stream.getvalue()


class _SyntheticSignedSource:
    def __init__(self, *, download_error=None, download_bytes=None):
        self.refresh_count = 0
        self.download_error = download_error
        self.download_bytes = (
            download_bytes if download_bytes is not None else _apk_bytes()
        )
        self.index = None

    def refresh(self):
        self.refresh_count += 1
        self.index = fdroid.FdroidSource(client=_IndexClient()).refresh()
        return self.index

    def download(self, index, version, destination):
        assert index.verified
        if self.download_error:
            raise self.download_error
        path = Path(destination) / "org.example.app-2.apk"
        path.write_bytes(self.download_bytes)
        return path


class _Api:
    def __init__(self, app):
        self.app = app

    async def request(self, method, path, *, token=None, json=None):
        headers = {"Host": HOST, "Origin": ORIGIN}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url=ORIGIN
        ) as client:
            return await client.request(method, path, headers=headers, json=json)

    def get(self, path, token=None):
        return asyncio.run(self.request("GET", path, token=token))

    def post(self, path, token=None, json=None):
        return asyncio.run(self.request("POST", path, token=token, json=json))


@pytest.fixture
def configured_api(tmp_path, monkeypatch):
    monkeypatch.setattr(fdroid, "_PINNED_CERT_SHA256", FIXTURE_PIN)
    source = _SyntheticSignedSource()
    catalog = Catalog(tmp_path / "catalog")
    client = _Api(
        create_app(
            expected_origin=ORIGIN,
            bootstrap_secret=BOOTSTRAP,
            catalog=catalog,
            fdroid_source=source,
        )
    )
    # This fixture obtains a token from the same one-use bootstrap state as the UI.
    token = client.app.state.api_security.exchange(BOOTSTRAP)
    return client, token, catalog, source


def test_fdroid_search_and_versions_use_authenticated_exact_schemas(configured_api):
    client, token, _, source = configured_api
    assert (
        client.post(
            "/api/v1/sources/fdroid/search", json={"query": "Example"}
        ).status_code
        == 401
    )
    assert (
        client.get("/api/v1/sources/fdroid/apps/org.example.app/versions").status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/sources/fdroid/download",
            json={"package_name": "org.example.app", "version_code": 2},
        ).status_code
        == 401
    )
    searched = client.post("/api/v1/sources/fdroid/search", token, {"query": "Example"})
    assert searched.status_code == 200
    assert searched.json() == {
        "items": [
            {
                "package_name": "org.example.app",
                "name": "Example App",
                "summary": "",
                "version_count": 1,
            }
        ]
    }
    versions = client.get("/api/v1/sources/fdroid/apps/org.example.app/versions", token)
    assert versions.status_code == 200
    assert versions.json() == {
        "package_name": "org.example.app",
        "versions": [
            {
                "version_code": 2,
                "version_name": "2",
                "size": 3,
                "sha256": hashlib.sha256(b"APK").hexdigest(),
            }
        ],
    }
    assert source.refresh_count == 1


def test_fdroid_download_imports_selected_version_with_provenance(configured_api):
    client, token, catalog, _ = configured_api
    response = client.post(
        "/api/v1/sources/fdroid/download",
        token,
        {"package_name": "org.example.app", "version_code": 2},
    )
    assert response.status_code == 200
    item = response.json()
    assert {
        "sha256": hashlib.sha256(_apk_bytes()).hexdigest(),
        "size": len(_apk_bytes()),
        "container_kind": "apk",
        "imported_at": item["imported_at"],
        "provenance_count": 1,
        "source": "fdroid",
        "reference": "org.example.app@2",
        "member_count": 1,
        "package_name": "org.example.app",
        "version_code": 2,
        "app_name": "Example App",
    }.items() <= item.items()
    assert catalog.read_blob(item["sha256"]) == _apk_bytes()
    assert catalog.provenance_for(item["sha256"])[0].source == "fdroid"


def test_fdroid_cache_refreshes_after_ttl(configured_api, monkeypatch):
    import appprism.api as api_module

    now = [100.0]
    monkeypatch.setattr(api_module.time, "monotonic", lambda: now[0])
    client, token, _, source = configured_api
    path = "/api/v1/sources/fdroid/apps/org.example.app/versions"
    assert client.get(path, token).status_code == 200
    assert client.get(path, token).status_code == 200
    assert source.refresh_count == 1
    now[0] += 12 * 60 * 60 + 1
    assert client.get(path, token).status_code == 200
    assert source.refresh_count == 2


def test_fdroid_no_match_and_unknown_version_are_not_downloaded(configured_api):
    client, token, catalog, source = configured_api
    assert client.post(
        "/api/v1/sources/fdroid/search", token, {"query": "no match"}
    ).json() == {"items": []}
    missing = client.post(
        "/api/v1/sources/fdroid/download",
        token,
        {"package_name": "org.example.app", "version_code": 999},
    )
    assert missing.status_code == 404
    assert catalog.blob_count() == 0
    assert source.refresh_count == 1


def test_fdroid_actions_reject_caller_supplied_urls(configured_api):
    client, token, _, source = configured_api
    response = client.post(
        "/api/v1/sources/fdroid/search",
        token,
        {"query": "Example", "url": "https://attacker.invalid/index.json"},
    )
    assert response.status_code == 422
    assert source.refresh_count == 0


def test_fdroid_digest_rejection_is_reported_without_import(configured_api):
    from appprism.errors import ArtifactImportError

    client, token, catalog, source = configured_api
    source.download_error = ArtifactImportError(
        "F-Droid APK size or SHA-256 does not match its signed index"
    )
    response = client.post(
        "/api/v1/sources/fdroid/download",
        token,
        {"package_name": "org.example.app", "version_code": 2},
    )
    assert response.status_code == 502
    assert catalog.blob_count() == 0


def test_fdroid_fetch_error_is_reported_without_import(configured_api):
    from appprism.errors import ArtifactImportError

    client, token, catalog, source = configured_api
    source.download_error = ArtifactImportError("fetch failed")
    response = client.post(
        "/api/v1/sources/fdroid/download",
        token,
        {"package_name": "org.example.app", "version_code": 2},
    )
    assert response.status_code == 502
    assert catalog.blob_count() == 0
