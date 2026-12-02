import hashlib
import io
import subprocess
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import ClassVar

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
