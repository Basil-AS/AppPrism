import asyncio
import hashlib
import io
import subprocess
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import ClassVar

import httpx
import pytest

from appprism.errors import ArtifactImportError
from appprism.fdroid import (
    FdroidIndex,
    FdroidSource,
    _verify_index_jar,
    verify_index_jar,
)

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "fdroid"
FIXTURE_JAR = (FIXTURE_DIR / "synthetic-index.jar").read_bytes()
FIXTURE_CERT = FIXTURE_DIR / "synthetic-signer.pem"
FIXTURE_PIN = hashlib.sha256(
    subprocess.check_output(
        ["openssl", "x509", "-in", str(FIXTURE_CERT), "-outform", "DER"]
    )
).hexdigest()


class _Response:
    def __init__(self, content: bytes, status_code: int = 200):
        self.content = content
        self.status_code = status_code
        self.headers: dict[str, str] = {"content-length": str(len(content))}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_bytes(self, chunk_size: int):
        if self.content:
            yield self.content


class _SourceClient:
    def __init__(self, payload: bytes = b"APK", *, repository_404: bool = False):
        self.payload = payload
        self.repository_404 = repository_404

    @contextmanager
    def stream(self, method: str, url: str):
        if url == "https://f-droid.org/repo/index-v1.jar":
            yield _Response(FIXTURE_JAR)
        elif url.endswith("/repo/app-2.apk") and self.repository_404:
            yield _Response(b"", 404)
        elif url.endswith(("/repo/app-2.apk", "/archive/app-2.apk")):
            yield _Response(self.payload)
        else:
            raise AssertionError(f"unexpected URL: {url}")


def _verified_source(monkeypatch, payload=b"APK", *, repository_404=False):
    from appprism import fdroid

    monkeypatch.setattr(fdroid, "_PINNED_CERT_SHA256", FIXTURE_PIN)
    source = FdroidSource(client=_SourceClient(payload, repository_404=repository_404))
    return source, source.refresh()


def test_search_matches_display_name_and_package_and_orders_versions():
    index = FdroidIndex.from_json(
        {
            "repo": {"address": "https://repo.example/repo"},
            "apps": [{"packageName": "org.example.app", "name": "Example App"}],
            "packages": {
                "org.example.app": [
                    {
                        "packageName": "org.example.app",
                        "versionCode": 2,
                        "versionName": "2",
                        "apkName": "app-2.apk",
                        "hash": "a" * 64,
                        "hashType": "sha256",
                        "size": 3,
                    },
                    {
                        "packageName": "org.example.app",
                        "versionCode": 1,
                        "versionName": "1",
                        "apkName": "app-1.apk",
                        "hash": "b" * 64,
                        "hashType": "sha256",
                        "size": 4,
                    },
                ]
            },
        }
    )

    assert index.search("example app")[0]["packageName"] == "org.example.app"
    assert [version.version_code for version in index.versions("org.example.app")] == [
        2,
        1,
    ]
    with pytest.raises(TypeError):
        index.packages["org.example.app"] = ()


def test_synthetic_signed_index_verifies_and_bad_pin_or_digest_fails():
    assert (
        _verify_index_jar(FIXTURE_JAR, FIXTURE_PIN)["apps"][0]["name"] == "Example App"
    )
    with pytest.raises(ArtifactImportError, match="pinned certificate"):
        _verify_index_jar(FIXTURE_JAR, "0" * 64)

    changed = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(FIXTURE_JAR)) as source,
        zipfile.ZipFile(changed, "w") as output,
    ):
        for entry in source.infolist():
            content = source.read(entry.filename)
            if entry.filename == "index-v1.json":
                content = content.replace(b'"versionName":"2"', b'"versionName":"3"')
            output.writestr(entry, content)
    with pytest.raises(ArtifactImportError, match="digest mismatch"):
        _verify_index_jar(changed.getvalue(), FIXTURE_PIN)


def test_invalid_index_is_rejected():
    with pytest.raises(ArtifactImportError, match="signed JAR"):
        verify_index_jar(b"not a signed jar")


def test_refresh_bounds_streamed_index_before_buffering(monkeypatch):
    from appprism import fdroid

    monkeypatch.setattr(fdroid, "_MAX_INDEX_BYTES", 4)

    class OversizedResponse(_Response):
        headers: ClassVar[dict[str, str]] = {}

        def iter_bytes(self, chunk_size: int):
            yield b"1234"
            yield b"5"

    class Client:
        @contextmanager
        def stream(self, method: str, url: str):
            yield OversizedResponse(b"")

    with pytest.raises(ArtifactImportError, match="byte limit"):
        FdroidSource(client=Client()).refresh()


def test_download_uses_verified_index_and_checks_exact_hash_and_size(
    tmp_path, monkeypatch
):
    source, index = _verified_source(monkeypatch)
    version = index.versions("org.example.app")[0]
    path = source.download(index, version, tmp_path)
    assert path.read_bytes() == b"APK"


def test_download_rejects_hash_mismatch(tmp_path, monkeypatch):
    source, index = _verified_source(monkeypatch, payload=b"bad")
    with pytest.raises(ArtifactImportError, match="SHA-256"):
        source.download(index, index.versions("org.example.app")[0], tmp_path)


def test_download_falls_back_to_archive_only_on_repository_404(tmp_path, monkeypatch):
    source, index = _verified_source(monkeypatch, repository_404=True)
    assert (
        source.download(
            index, index.versions("org.example.app")[0], tmp_path
        ).read_bytes()
        == b"APK"
    )


def test_unverified_or_modified_index_cannot_authorize_download(tmp_path, monkeypatch):
    source, index = _verified_source(monkeypatch)
    version = index.versions("org.example.app")[0]
    unverified = FdroidIndex.from_json(
        {
            "repo": {"address": "https://f-droid.org/repo"},
            "apps": [],
            "packages": {"org.example.app": []},
        }
    )
    with pytest.raises(AttributeError, match="immutable"):
        index.verified = False
    with pytest.raises(TypeError):
        index.packages["org.example.app"] = ()
    with pytest.raises(ArtifactImportError, match="verified signed index"):
        source.download(unverified, version, tmp_path)


def test_offline_app_survives_unavailable_source_transport(tmp_path, monkeypatch):
    from appprism.cli import create_app
    from appprism.importer import Catalog

    attempts = []

    def unavailable_client(**kwargs):
        attempts.append(kwargs)
        raise ImportError("SOCKS transport is missing")

    monkeypatch.setattr(httpx, "Client", unavailable_client)
    origin = "http://127.0.0.1:8765"
    app = create_app(
        expected_origin=origin,
        bootstrap_secret="C" * 43,
        catalog=Catalog(tmp_path / "catalog"),
    )
    token = app.state.api_security.exchange("C" * 43)
    assert attempts == []

    async def exercise():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=origin,
            headers={"Origin": origin, "Authorization": f"Bearer {token}"},
        ) as client:
            assert (await client.get("/healthz")).status_code == 200
            assert (await client.get("/api/v1/apps")).json() == {"items": []}
            assert attempts == []
            response = await client.post(
                "/api/v1/sources/fdroid/search", json={"query": "example"}
            )
            assert response.status_code == 502
            assert response.json() == {"detail": "F-Droid index unavailable"}
            assert (await client.get("/api/v1/apps")).status_code == 200

    asyncio.run(exercise())
    assert attempts == [{"timeout": 30, "follow_redirects": False}]


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (ImportError("missing socksio"), "proxy transport is unavailable"),
        (ValueError("invalid proxy secret-value"), "proxy configuration is invalid"),
        (
            httpx.InvalidURL("invalid proxy secret-value"),
            "proxy configuration is invalid",
        ),
        (FileNotFoundError("secret-value"), "TLS configuration is unavailable"),
    ],
)
def test_transport_configuration_errors_are_bounded_and_do_not_retry_directly(
    monkeypatch, error, message
):
    attempts = []

    def broken_client(**kwargs):
        attempts.append(kwargs)
        raise error

    monkeypatch.setattr(httpx, "Client", broken_client)
    source = FdroidSource()
    assert attempts == []
    with pytest.raises(ArtifactImportError, match=message) as caught:
        source.refresh()
    assert "secret-value" not in str(caught.value)
    assert attempts == [{"timeout": 30, "follow_redirects": False}]


def test_malformed_proxy_does_not_prevent_offline_source_construction(monkeypatch):
    for key in ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "NO_PROXY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HTTP_PROXY", "unsupported://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "unsupported://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "unsupported://127.0.0.1:9")
    source = FdroidSource()
    with pytest.raises(ArtifactImportError, match="proxy configuration is invalid"):
        source.refresh()


def test_owned_http_client_is_closed_after_stream_failure(monkeypatch):
    closed = []

    class Client:
        @contextmanager
        def stream(self, method, url):
            raise httpx.ConnectError("network unavailable")
            yield  # pragma: no cover - context manager fixture

        def close(self):
            closed.append(True)

    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: Client())
    source = FdroidSource()
    with pytest.raises(httpx.ConnectError):
        source.refresh()
    assert closed == [True]


def test_injected_client_is_preserved_and_not_closed(monkeypatch):
    from appprism import fdroid

    class Client(_SourceClient):
        def __bool__(self):
            return False

        def close(self):
            pytest.fail("the source does not own the supplied client")

    def unexpected_client(**_kwargs):
        pytest.fail("a supplied client must not be replaced")

    monkeypatch.setattr(fdroid, "_PINNED_CERT_SHA256", FIXTURE_PIN)
    monkeypatch.setattr(httpx, "Client", unexpected_client)
    assert FdroidSource(client=Client()).refresh().verified


def test_headers_handle_mixed_case_line_continuations():
    from appprism.fdroid import _headers

    parsed = _headers(b"Created-By: test\r\nSHA-256-Digest-Manifest: abcd\r\n efgh\r\n")
    assert parsed["sha-256-digest-manifest"] == "abcdefgh"


def test_localized_app_name_and_summary_are_indexed_and_bool_versions_ignored():
    index = FdroidIndex.from_json(
        {
            "repo": {"address": "https://f-droid.org/repo"},
            "apps": [
                {
                    "packageName": "org.example.localized",
                    "localized": {
                        "en-US": {
                            "name": "Prism Reader",
                            "summary": "Offline reader utility",
                        }
                    },
                }
            ],
            "packages": {
                "org.example.localized": [
                    {
                        "packageName": "org.example.localized",
                        "versionCode": True,
                        "apkName": "bad.apk",
                        "hash": "a" * 64,
                        "hashType": "sha256",
                        "size": 100,
                    },
                    {
                        "packageName": "org.example.localized",
                        "versionCode": 42,
                        "versionName": "4.2",
                        "apkName": "good.apk",
                        "hash": "b" * 64,
                        "hashType": "sha256",
                        "size": 2048,
                    },
                ]
            },
        }
    )
    matches = index.search("prism reader")
    assert len(matches) == 1
    assert index.app_display_name(matches[0]) == "Prism Reader"
    assert index.app_summary(matches[0]) == "Offline reader utility"
    versions = index.versions("org.example.localized")
    assert [v.version_code for v in versions] == [42]


def test_tampered_signature_block_is_rejected():
    buf = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(FIXTURE_JAR), "r") as src,
        zipfile.ZipFile(buf, "w") as dst,
    ):
        for info in src.infolist():
            data = src.read(info.filename)
            if info.filename.upper().endswith(".SF"):
                data = data + b"\nX-Tampered: true\r\n"
            dst.writestr(info, data)
    with pytest.raises(ArtifactImportError):
        _verify_index_jar(buf.getvalue(), FIXTURE_PIN)
