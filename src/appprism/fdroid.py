"""Verified access to F-Droid's signed repository index and APK bytes."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any

import httpx

from appprism.errors import ArtifactImportError

_MAX_INDEX_BYTES = 128 * 1024 * 1024
_MAX_APK_BYTES = 4 * 1024 * 1024 * 1024
_PINNED_CERT_SHA256 = "43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab"
_HEX = re.compile(r"^[0-9a-fA-F]{64}$")
_PACKAGE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$")
_VERIFIED_INDEX_MARKER = object()


def _run_openssl(*args: str, data: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(
            ["openssl", *args], input=data, capture_output=True, check=True, timeout=15
        )
        return result.stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ArtifactImportError(
            "OpenSSL is required to verify the F-Droid index"
        ) from exc


def _headers(data: bytes) -> dict[str, str]:
    values: dict[str, str] = {}
    current: str | None = None
    for line in data.decode("utf-8", "strict").replace("\r\n", "\n").split("\n"):
        if line.startswith(" ") and current:
            values[current] += line[1:]
        elif ": " in line:
            current, value = line.split(": ", 1)
            values[current.lower()] = value
    return values


def _verify_digest(value: str | None, data: bytes, algorithm: str, label: str) -> None:
    if not value:
        raise ArtifactImportError(f"F-Droid signature digest is missing: {label}")
    try:
        expected = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise ArtifactImportError(
            f"F-Droid signature digest is malformed: {label}"
        ) from exc
    if hashlib.new(algorithm, data).digest() != expected:
        raise ArtifactImportError(f"F-Droid signature digest mismatch: {label}")


def _verify_index_jar(payload: bytes, pinned_cert_sha256: str) -> dict[str, Any]:
    """Verify CMS signer pin and JAR digest chain before parsing repository JSON."""
    if not payload or len(payload) > _MAX_INDEX_BYTES:
        raise ArtifactImportError("F-Droid index exceeds the configured byte limit")
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            infos = archive.infolist()
            names = [entry.filename for entry in infos]
            if len(names) != len(set(names)) or len(names) > 16:
                raise ArtifactImportError(
                    "F-Droid index has duplicate or excess ZIP members"
                )
            if any(
                PurePosixPath(name).is_absolute() or ".." in PurePosixPath(name).parts
                for name in names
            ):
                raise ArtifactImportError("F-Droid index contains an unsafe ZIP member")
            if any(entry.file_size > _MAX_INDEX_BYTES for entry in infos):
                raise ArtifactImportError("F-Droid index member exceeds the byte limit")
            if sum(entry.file_size for entry in infos) > _MAX_INDEX_BYTES:
                raise ArtifactImportError(
                    "F-Droid index expansion exceeds the byte limit"
                )
            manifest = archive.read("META-INF/MANIFEST.MF")
            signature_entries = [
                name
                for name in names
                if name.upper().startswith("META-INF/") and name.upper().endswith(".SF")
            ]
            if len(signature_entries) != 1:
                raise ArtifactImportError("F-Droid index must have one signature file")
            signature_name = signature_entries[0]
            signature_block_name = signature_name[:-2] + "RSA"
            if signature_block_name not in names:
                raise ArtifactImportError("F-Droid signature block is missing")
            signature = archive.read(signature_name)
            signature_block = archive.read(signature_block_name)
            document = archive.read("index-v1.json")
    except (OSError, KeyError, zipfile.BadZipFile, RuntimeError, zlib.error) as exc:
        raise ArtifactImportError("F-Droid index is not a valid signed JAR") from exc

    embedded_cert = _run_openssl(
        "pkcs7",
        "-inform",
        "DER",
        "-print_certs",
        "-outform",
        "PEM",
        data=signature_block,
    )
    if embedded_cert.count(b"-----BEGIN CERTIFICATE-----") != 1:
        raise ArtifactImportError(
            "F-Droid index must have exactly one pinned signer certificate"
        )
    with tempfile.NamedTemporaryFile() as temp_cert:
        temp_cert.write(embedded_cert)
        temp_cert.flush()
        fingerprint = _run_openssl(
            "x509", "-in", temp_cert.name, "-noout", "-fingerprint", "-sha256"
        ).decode()
    actual_pin = fingerprint.partition("=")[2].strip().replace(":", "").lower()
    if actual_pin != pinned_cert_sha256:
        raise ArtifactImportError(
            "F-Droid index signer does not match the pinned certificate"
        )
    with (
        tempfile.NamedTemporaryFile() as sf_file,
        tempfile.NamedTemporaryFile() as cert_file,
        tempfile.NamedTemporaryFile() as signature_file,
        tempfile.NamedTemporaryFile() as verified_file,
    ):
        sf_file.write(signature)
        sf_file.flush()
        cert_file.write(embedded_cert)
        cert_file.flush()
        signature_file.write(signature_block)
        signature_file.flush()
        if sys.platform == "darwin":
            try:
                subprocess.run(
                    [
                        "/usr/bin/security",
                        "cms",
                        "-D",
                        "-i",
                        signature_file.name,
                        "-c",
                        sf_file.name,
                        "-o",
                        verified_file.name,
                    ],
                    capture_output=True,
                    check=True,
                    timeout=15,
                )
                verified_file.seek(0)
                if verified_file.read() != signature:
                    raise ArtifactImportError(
                        "F-Droid CMS signature content does not match"
                    )
            except (OSError, subprocess.SubprocessError) as exc:
                raise ArtifactImportError(
                    "F-Droid CMS signature verification failed"
                ) from exc
        else:
            _run_openssl(
                "cms",
                "-verify",
                "-inform",
                "DER",
                "-in",
                "-",
                "-content",
                sf_file.name,
                "-certfile",
                cert_file.name,
                "-noverify",
                "-out",
                "/dev/null",
                data=signature_block,
            )

    sf_headers = _headers(signature)
    _verify_digest(sf_headers.get("sha1-digest-manifest"), manifest, "sha1", "manifest")
    manifest_sections = manifest.split(b"\r\n\r\n")
    index_section = next(
        (part for part in manifest_sections if b"index-v1.json" in part), None
    )
    if index_section is None:
        raise ArtifactImportError("F-Droid JAR manifest does not cover index-v1.json")
    _verify_digest(
        _headers(index_section).get("sha1-digest"), document, "sha1", "index-v1.json"
    )
    try:
        data = json.loads(document)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactImportError("F-Droid index JSON is malformed") from exc
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("repo"), dict)
        or not isinstance(data.get("packages"), dict)
        or not isinstance(data.get("apps"), list)
    ):
        raise ArtifactImportError("F-Droid index has an unsupported schema")
    return data


def verify_index_jar(payload: bytes) -> dict[str, Any]:
    """Verify official F-Droid signer and JAR digest chain before parsing JSON."""
    return _verify_index_jar(payload, _PINNED_CERT_SHA256)


@dataclass(frozen=True, slots=True)
class FdroidVersion:
    package_name: str
    version_code: int
    version_name: str
    apk_name: str
    sha256: str
    size: int


class FdroidIndex:
    __slots__ = ("_verification_marker", "apps", "base_url", "packages")

    def __init__(
        self,
        base_url: str,
        apps: list[dict[str, Any]],
        packages: dict[str, Any],
    ):
        if not base_url.startswith("https://"):
            raise ArtifactImportError("F-Droid repository must use HTTPS")
        object.__setattr__(self, "base_url", base_url.rstrip("/"))
        object.__setattr__(self, "apps", tuple(_freeze_json(app) for app in apps))
        object.__setattr__(self, "packages", _freeze_json(packages))
        object.__setattr__(self, "_verification_marker", None)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("F-Droid indexes are immutable")

    @property
    def verified(self) -> bool:
        return self._verification_marker is _VERIFIED_INDEX_MARKER

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> FdroidIndex:
        repo = data.get("repo")
        if not isinstance(repo, dict):
            raise ArtifactImportError("F-Droid repository metadata is missing")
        address = repo.get("address")
        if not isinstance(address, str):
            raise ArtifactImportError("F-Droid repository address is missing")
        apps = data.get("apps", [])
        packages = data.get("packages", {})
        if (
            not isinstance(apps, list)
            or any(not isinstance(app, dict) for app in apps)
            or not isinstance(packages, dict)
            or any(
                not isinstance(package, list)
                or any(not isinstance(version, dict) for version in package)
                for package in packages.values()
            )
        ):
            raise ArtifactImportError("F-Droid index has an unsupported package schema")
        return cls(address, apps, packages)

    @classmethod
    def _from_signed_json(cls, data: dict[str, Any]) -> FdroidIndex:
        result = cls.from_json(data)
        object.__setattr__(result, "_verification_marker", _VERIFIED_INDEX_MARKER)
        return result

    def search(self, query: str, limit: int = 50) -> tuple[dict[str, Any], ...]:
        needle = query.strip().casefold()
        if not needle or not 1 <= limit <= 200:
            return ()
        matches = [
            app
            for app in self.apps
            if needle in str(app.get("packageName", "")).casefold()
            or needle in str(app.get("name", "")).casefold()
        ]
        return tuple(matches[:limit])

    def versions(self, package_name: str) -> tuple[FdroidVersion, ...]:
        result = []
        for item in self.packages.get(package_name, []):
            if item.get("packageName") != package_name:
                continue
            apk = item.get("apkName")
            digest = item.get("hash")
            size = item.get("size")
            code = item.get("versionCode")
            if (
                not isinstance(apk, str)
                or PurePosixPath(apk).name != apk
                or "\\" in apk
                or not _HEX.fullmatch(str(digest))
                or item.get("hashType") != "sha256"
                or not isinstance(size, int)
                or size <= 0
                or not isinstance(code, int)
            ):
                continue
            result.append(
                FdroidVersion(
                    package_name,
                    code,
                    str(item.get("versionName", "")),
                    apk,
                    str(digest).lower(),
                    size,
                )
            )
        return tuple(
            sorted(result, key=lambda version: version.version_code, reverse=True)
        )


def _freeze_json(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType(
            {key: _freeze_json(item) for key, item in value.items()}
        )
    if isinstance(value, list):
        return tuple(_freeze_json(item) for item in value)
    return value


class FdroidSource:
    """Small official-repository adapter; it never accepts arbitrary download URLs."""

    def __init__(
        self,
        client: Any | None = None,
        index_url: str = "https://f-droid.org/repo/index-v1.jar",
    ):
        if index_url != "https://f-droid.org/repo/index-v1.jar":
            raise ValueError("only the official F-Droid index endpoint is supported")
        # The offline catalog must be usable even when the optional source's
        # proxy or TLS configuration cannot initialize an HTTP transport.
        self.client = client
        self.index_url = index_url

    @contextmanager
    def _stream(self, method: str, url: str) -> Iterator[Any]:
        client = self.client
        owns_client = client is None
        if owns_client:
            try:
                # Preserve the configured proxy policy; never retry directly.
                client = httpx.Client(timeout=30, follow_redirects=False)
            except ImportError as exc:
                raise ArtifactImportError(
                    "F-Droid proxy transport is unavailable; reinstall AppPrism "
                    "with its SOCKS dependencies"
                ) from exc
            except (ValueError, httpx.InvalidURL) as exc:
                raise ArtifactImportError(
                    "F-Droid proxy configuration is invalid; check HTTP_PROXY, "
                    "HTTPS_PROXY and ALL_PROXY"
                ) from exc
            except OSError as exc:
                raise ArtifactImportError(
                    "F-Droid TLS configuration is unavailable; check SSL_CERT_FILE "
                    "and SSL_CERT_DIR"
                ) from exc
        try:
            request = getattr(client, "stream", None)
            if not callable(request):
                raise ArtifactImportError(
                    "F-Droid client must support bounded streaming"
                )
            with request(method, url) as response:
                yield response
        finally:
            if owns_client:
                client.close()

    def refresh(self) -> FdroidIndex:
        payload = bytearray()
        with self._stream("GET", self.index_url) as response:
            length = response.headers.get("content-length")
            if length is not None and (
                not length.isdecimal() or int(length) > _MAX_INDEX_BYTES
            ):
                raise ArtifactImportError(
                    "F-Droid index exceeds the configured byte limit"
                )
            response.raise_for_status()
            for chunk in response.iter_bytes(1024 * 1024):
                if len(payload) + len(chunk) > _MAX_INDEX_BYTES:
                    raise ArtifactImportError(
                        "F-Droid index exceeds the configured byte limit"
                    )
                payload.extend(chunk)
        data = verify_index_jar(bytes(payload))
        return FdroidIndex._from_signed_json(data)

    def download(
        self, index: FdroidIndex, version: FdroidVersion, destination: Path
    ) -> Path:
        if not index.verified or version not in index.versions(version.package_name):
            raise ArtifactImportError(
                "F-Droid version must come from a verified signed index"
            )
        if (
            not _HEX.fullmatch(version.sha256)
            or not 0 < version.size <= _MAX_APK_BYTES
            or not _PACKAGE.fullmatch(version.package_name)
            or version.version_code <= 0
        ):
            raise ArtifactImportError("F-Droid APK metadata is invalid")
        if (
            PurePosixPath(version.apk_name).name != version.apk_name
            or "\\" in version.apk_name
        ):
            raise ArtifactImportError("F-Droid APK filename is unsafe")
        target_dir = Path(destination).resolve()
        target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        target = target_dir / f"{version.package_name}-{version.version_code}.apk"
        temporary = target.with_name(f".{target.name}.part")
        for repository in ("repo", "archive"):
            digest = hashlib.sha256()
            size = 0
            try:
                with self._stream(
                    "GET", f"https://f-droid.org/{repository}/{version.apk_name}"
                ) as response:
                    if response.status_code == 404 and repository == "repo":
                        continue
                    response.raise_for_status()
                    with temporary.open("xb") as output:
                        for chunk in response.iter_bytes(1024 * 1024):
                            size += len(chunk)
                            if size > version.size or size > _MAX_APK_BYTES:
                                raise ArtifactImportError(
                                    "F-Droid APK exceeds its signed index size"
                                )
                            digest.update(chunk)
                            output.write(chunk)
                        output.flush()
                        os.fsync(output.fileno())
                if size != version.size or digest.hexdigest() != version.sha256:
                    raise ArtifactImportError(
                        "F-Droid APK size or SHA-256 does not match its signed index"
                    )
                temporary.replace(target)
                target.chmod(0o600)
                return target
            except Exception:
                temporary.unlink(missing_ok=True)
                raise
        raise ArtifactImportError(
            "F-Droid APK was not found in the repository or archive"
        )
