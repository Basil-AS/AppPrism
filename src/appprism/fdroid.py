"""Verified access to F-Droid's signed repository index and APK bytes."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import subprocess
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

from appprism.archive import MAX_MEMBER_COMPRESSION_RATIO
from appprism.errors import ArtifactImportError

_MAX_INDEX_BYTES = 128 * 1024 * 1024
_MAX_APK_BYTES = 4 * 1024 * 1024 * 1024
_PINNED_CERT_SHA256 = "43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab"
_HEX = re.compile(r"^[0-9a-fA-F]{64}$")
_PACKAGE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$")
_SIG_BLOCK_SUFFIXES = (".RSA", ".EC", ".DSA")
_VERIFIED_INDEX_MARKER = object()
_ALLOWED_INDEX_URLS = {
    "https://f-droid.org/repo/index-v1.jar",
    "https://f-droid.org/archive/index-v1.jar",
}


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
    """Parse JAR manifest/SF headers, preserving case-insensitive continuations."""
    values: dict[str, str] = {}
    current: str | None = None
    normalized = (
        data.decode("utf-8", "strict").replace("\r\n", "\n").replace("\r", "\n")
    )
    for line in normalized.split("\n"):
        if line.startswith(" ") and current is not None:
            values[current] += line[1:]
        elif ": " in line:
            key, value = line.split(": ", 1)
            current = key.lower()
            values[current] = value
        elif not line:
            current = None
    return values


def _manifest_sections(manifest: bytes) -> list[dict[str, str]]:
    text = manifest.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    sections: list[dict[str, str]] = []
    for chunk in re.split(rb"\n{2,}", text):
        chunk = chunk.strip(b"\n")
        if not chunk:
            continue
        parsed = _headers(chunk)
        if parsed:
            sections.append(parsed)
    return sections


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


def _verify_any_digest(
    headers: dict[str, str],
    candidates: tuple[tuple[str, str], ...],
    data: bytes,
    label: str,
) -> None:
    """Verify all supported digests present in headers (preferring SHA-256)."""
    verified = False
    for header_name, algorithm in candidates:
        value = headers.get(header_name)
        if value is not None:
            _verify_digest(value, data, algorithm, f"{label} ({algorithm})")
            verified = True
    if not verified:
        raise ArtifactImportError(f"F-Droid signature digest is missing: {label}")


def _check_entry_budget(info: zipfile.ZipInfo) -> None:
    if (
        info.file_size < 0
        or info.compress_size < 0
        or info.file_size > _MAX_INDEX_BYTES
    ):
        raise ArtifactImportError("F-Droid index member exceeds the byte limit")
    if info.compress_size == 0 and info.file_size:
        raise ArtifactImportError("F-Droid index member has invalid compression size")
    if (
        info.compress_size
        and info.file_size / info.compress_size > MAX_MEMBER_COMPRESSION_RATIO
    ):
        raise ArtifactImportError("F-Droid index member exceeds compression ratio cap")


def _read_bounded(archive: zipfile.ZipFile, name: str, limit: int) -> bytes:
    with archive.open(name, "r") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ArtifactImportError("F-Droid index member exceeds the byte limit")
    return data


def _verify_index_jar(payload: bytes, pinned_cert_sha256: str) -> dict[str, Any]:
    """Verify CMS signer pin and JAR digest chain before reading/parsing JSON."""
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
            total_declared = 0
            info_by_name: dict[str, zipfile.ZipInfo] = {}
            for entry in infos:
                _check_entry_budget(entry)
                total_declared += entry.file_size
                if total_declared > _MAX_INDEX_BYTES:
                    raise ArtifactImportError(
                        "F-Droid index expansion exceeds the byte limit"
                    )
                info_by_name[entry.filename] = entry

            manifest_name = next(
                (n for n in names if n.upper() == "META-INF/MANIFEST.MF"), None
            )
            if manifest_name is None or "index-v1.json" not in info_by_name:
                raise ArtifactImportError("F-Droid index is missing required members")
            signature_entries = [
                name
                for name in names
                if name.upper().startswith("META-INF/") and name.upper().endswith(".SF")
            ]
            if len(signature_entries) != 1:
                raise ArtifactImportError("F-Droid index must have one signature file")
            signature_name = signature_entries[0]
            sig_stem = signature_name[:-3].upper()
            block_candidates = [
                name
                for name in names
                if name.upper().startswith(sig_stem + ".")
                and name.upper().endswith(_SIG_BLOCK_SUFFIXES)
                and name.upper() == sig_stem + PurePosixPath(name).suffix.upper()
            ]
            if len(block_candidates) != 1:
                raise ArtifactImportError(
                    "F-Droid signature block is missing or ambiguous"
                )
            signature_block_name = block_candidates[0]
            manifest = _read_bounded(archive, manifest_name, 16 * 1024 * 1024)
            signature = _read_bounded(archive, signature_name, 16 * 1024 * 1024)
            signature_block = _read_bounded(
                archive, signature_block_name, 4 * 1024 * 1024
            )
            _verify_cms_and_manifest(
                manifest, signature, signature_block, pinned_cert_sha256
            )
            document = _read_bounded(archive, "index-v1.json", _MAX_INDEX_BYTES)
    except ArtifactImportError:
        raise
    except (OSError, KeyError, zipfile.BadZipFile, RuntimeError, zlib.error) as exc:
        raise ArtifactImportError("F-Droid index is not a valid signed JAR") from exc

    sections = _manifest_sections(manifest)
    index_section = next(
        (part for part in sections if part.get("name") == "index-v1.json"),
        None,
    )
    if index_section is None:
        raise ArtifactImportError("F-Droid JAR manifest does not cover index-v1.json")
    _verify_any_digest(
        index_section,
        (("sha-256-digest", "sha256"), ("sha1-digest", "sha1")),
        document,
        "index-v1.json",
    )
    try:
        data = json.loads(document)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ArtifactImportError("F-Droid index JSON is malformed") from exc
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("repo"), dict)
        or not isinstance(data.get("packages"), dict)
        or not isinstance(data.get("apps"), list)
    ):
        raise ArtifactImportError("F-Droid index has an unsupported schema")
    return data


def _verify_cms_and_manifest(
    manifest: bytes,
    signature: bytes,
    signature_block: bytes,
    pinned_cert_sha256: str,
) -> None:
    """Verify the detached CMS signature against the pinned certificate and manifest."""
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
    if actual_pin != pinned_cert_sha256.lower():
        raise ArtifactImportError(
            "F-Droid index signer does not match the pinned certificate"
        )
    with (
        tempfile.NamedTemporaryFile() as sf_file,
        tempfile.NamedTemporaryFile() as cert_file,
    ):
        sf_file.write(signature)
        sf_file.flush()
        cert_file.write(embedded_cert)
        cert_file.flush()
        # Use OpenSSL CMS verification uniformly on Linux and macOS with -binary
        # so line-ending normalization cannot alter the signed .SF bytes.
        _run_openssl(
            "cms",
            "-verify",
            "-binary",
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
    _verify_any_digest(
        sf_headers,
        (
            ("sha-256-digest-manifest", "sha256"),
            ("sha1-digest-manifest", "sha1"),
        ),
        manifest,
        "manifest",
    )


def verify_index_jar(payload: bytes) -> dict[str, Any]:
    """Verify official F-Droid signer and JAR digest chain before parsing JSON."""
    return _verify_index_jar(payload, _PINNED_CERT_SHA256)


def _localized_text(app: dict[str, Any] | MappingProxyType, field: str) -> str:
    direct = app.get(field)
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    localized = app.get("localized")
    if isinstance(localized, (dict, MappingProxyType)):
        for locale in ("en-US", "en", "ru-RU", "ru"):
            entry = localized.get(locale)
            if isinstance(entry, (dict, MappingProxyType)):
                value = entry.get(field)
                if isinstance(value, str) and value.strip():
                    return value.strip()
        for entry in localized.values():
            if isinstance(entry, (dict, MappingProxyType)):
                value = entry.get(field)
                if isinstance(value, str) and value.strip():
                    return value.strip()
    return ""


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

    @classmethod
    def merge_verified(
        cls, primary: FdroidIndex, secondary: FdroidIndex
    ) -> FdroidIndex:
        """Merge a verified repo index with a verified archive index."""
        if not primary.verified or not secondary.verified:
            raise ArtifactImportError("cannot merge unverified F-Droid indexes")
        apps_by_pkg: dict[str, Any] = {}
        for app in primary.apps:
            pkg = app.get("packageName")
            if isinstance(pkg, str):
                apps_by_pkg[pkg] = _thaw_json(app)
        for app in secondary.apps:
            pkg = app.get("packageName")
            if isinstance(pkg, str) and pkg not in apps_by_pkg:
                apps_by_pkg[pkg] = _thaw_json(app)
        merged_packages: dict[str, list[dict[str, Any]]] = {}
        seen_keys: dict[str, set[tuple[Any, Any]]] = {}
        for source in (primary, secondary):
            for pkg, entries in source.packages.items():
                bucket = merged_packages.setdefault(pkg, [])
                seen = seen_keys.setdefault(pkg, set())
                for entry in entries:
                    key = (entry.get("versionCode"), entry.get("hash"))
                    if key not in seen:
                        seen.add(key)
                        bucket.append(_thaw_json(entry))
        return cls._from_signed_json(
            {
                "repo": {"address": primary.base_url},
                "apps": list(apps_by_pkg.values()),
                "packages": merged_packages,
            }
        )

    def app_display_name(self, app: dict[str, Any] | MappingProxyType) -> str:
        return _localized_text(app, "name") or str(app.get("packageName") or "")

    def app_summary(self, app: dict[str, Any] | MappingProxyType) -> str:
        return _localized_text(app, "summary")

    def search(self, query: str, limit: int = 50) -> tuple[dict[str, Any], ...]:
        needle = query.strip().casefold()
        if not needle or not 1 <= limit <= 200:
            return ()
        matches = [
            app
            for app in self.apps
            if needle in str(app.get("packageName", "")).casefold()
            or needle in self.app_display_name(app).casefold()
            or needle in self.app_summary(app).casefold()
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
                or isinstance(size, bool)
                or not isinstance(size, int)
                or size <= 0
                or isinstance(code, bool)
                or not isinstance(code, int)
                or code <= 0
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


def _thaw_json(value: Any) -> Any:
    if isinstance(value, (dict, MappingProxyType)):
        return {key: _thaw_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw_json(item) for item in value]
    return value


class FdroidSource:
    """Small official-repository adapter; it never accepts arbitrary download URLs."""

    def __init__(
        self,
        client: Any | None = None,
        index_url: str = "https://f-droid.org/repo/index-v1.jar",
        archive_index_url: str = "https://f-droid.org/archive/index-v1.jar",
    ):
        if (
            index_url not in _ALLOWED_INDEX_URLS
            or archive_index_url not in _ALLOWED_INDEX_URLS
        ):
            raise ValueError("only the official F-Droid index endpoint is supported")
        # The offline catalog must be usable even when the optional source's
        # proxy or TLS configuration cannot initialize an HTTP transport.
        self.client = client
        self.index_url = index_url
        self.archive_index_url = archive_index_url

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

    def _fetch_verified_index(self, url: str) -> FdroidIndex:
        payload = bytearray()
        with self._stream("GET", url) as response:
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

    def refresh(self, *, include_archive: bool = False) -> FdroidIndex:
        primary = self._fetch_verified_index(self.index_url)
        if not include_archive:
            return primary
        try:
            archive = self._fetch_verified_index(self.archive_index_url)
        except (ArtifactImportError, OSError, httpx.HTTPError):
            return primary
        return FdroidIndex.merge_verified(primary, archive)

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
