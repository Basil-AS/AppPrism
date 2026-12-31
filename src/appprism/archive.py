"""Bounded ZIP inventory helpers. No archive member is executed or APK-parsed here."""

import stat
import struct
import unicodedata
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from zipfile import ZipFile, ZipInfo

from appprism.errors import ArtifactImportError

MAX_CONTAINER_BYTES = 2 * 1024**3
MAX_MEMBER_BYTES = 1024**3
MAX_EXPANDED_BYTES = 2 * 1024**3
MAX_ARCHIVE_MEMBERS = 20_000
MAX_CENTRAL_DIRECTORY_BYTES = 16 * 1024**2
MAX_MEMBER_COMPRESSION_RATIO = 200
ZIP_END = b"PK\x05\x06"
ZIP64_LOCATOR = b"PK\x06\x07"
ZIP64_END = b"PK\x06\x06"
MAX_EOCD_SEARCH = 22 + 65535
SUPPORTED_COMPRESSION = {
    zipfile.ZIP_STORED,
    zipfile.ZIP_DEFLATED,
}


def _preflight_directory(path: Path) -> None:
    size = path.stat().st_size
    if size > MAX_CONTAINER_BYTES:
        raise ArtifactImportError("container exceeds the configured byte limit")
    if size < 22:
        raise ArtifactImportError("file is not a valid ZIP container")

    with path.open("rb") as stream:
        stream.seek(max(0, size - MAX_EOCD_SEARCH))
        tail = stream.read(MAX_EOCD_SEARCH)
    end_offset = tail.rfind(ZIP_END)
    if end_offset < 0 or len(tail) - end_offset < 22:
        raise ArtifactImportError("file is missing a ZIP end record")

    (
        _,
        disk,
        directory_disk,
        entries_disk,
        entries_total,
        directory_size,
        directory_offset,
        comment_size,
    ) = struct.unpack_from("<4s4H2LH", tail, end_offset)
    if end_offset + 22 + comment_size != len(tail):
        raise ArtifactImportError("ZIP end record has trailing or truncated data")
    if disk or directory_disk or entries_disk != entries_total:
        raise ArtifactImportError("multi-disk ZIP containers are unsupported")

    if (
        entries_total == 0xFFFF
        or directory_size == 0xFFFFFFFF
        or directory_offset == 0xFFFFFFFF
    ):
        absolute_end = size - len(tail) + end_offset
        if absolute_end < 20:
            raise ArtifactImportError("ZIP64 locator is missing")
        with path.open("rb") as stream:
            stream.seek(absolute_end - 20)
            locator = stream.read(20)
            if len(locator) != 20:
                raise ArtifactImportError("ZIP64 locator is truncated")
            signature, locator_disk, zip64_offset, disk_count = struct.unpack(
                "<4sLQL", locator
            )
            if signature != ZIP64_LOCATOR or locator_disk != 0 or disk_count != 1:
                raise ArtifactImportError("invalid or multi-disk ZIP64 locator")
            stream.seek(zip64_offset)
            record = stream.read(56)
        if len(record) != 56 or record[:4] != ZIP64_END:
            raise ArtifactImportError("ZIP64 end record is missing or truncated")
        fields = struct.unpack("<4sQHHIIQQQQ", record)
        if fields[4] or fields[5] or fields[6] != fields[7]:
            raise ArtifactImportError("multi-disk ZIP64 containers are unsupported")
        entries_total, directory_size, directory_offset = (
            fields[7],
            fields[8],
            fields[9],
        )

    if entries_total > MAX_ARCHIVE_MEMBERS:
        raise ArtifactImportError("archive has too many members")
    if directory_size > MAX_CENTRAL_DIRECTORY_BYTES:
        raise ArtifactImportError("ZIP directory exceeds the configured byte limit")
    if directory_offset + directory_size > size:
        raise ArtifactImportError("ZIP directory points outside the container")


def _safe_member_path(name: str) -> str:
    if not name or "\x00" in name or "\\" in name:
        raise ArtifactImportError("archive has an unsafe member path")
    if name.startswith("/") or len(name) >= 2 and name[1] == ":":
        raise ArtifactImportError("archive has an absolute member path")
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        raise ArtifactImportError("archive member path contains control characters")

    normalized = unicodedata.normalize("NFC", name)
    parts = normalized.split("/")
    if parts[-1] == "":
        parts.pop()
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ArtifactImportError("archive has an unsafe member path")
    return "/".join(parts)


def _validate_infos(infos: list[ZipInfo]) -> None:
    if len(infos) > MAX_ARCHIVE_MEMBERS:
        raise ArtifactImportError("archive has too many members")
    seen: set[str] = set()
    declared_total = 0
    for info in infos:
        safe_name = _safe_member_path(info.filename)
        # ZIP paths are case-sensitive. Members are staged under generated names,
        # so case-distinct Android resource entries cannot collide on disk.
        key = safe_name
        if key in seen:
            raise ArtifactImportError(
                f"archive has a duplicate member path: {safe_name}"
            )
        seen.add(key)

        file_type = stat.S_IFMT(info.external_attr >> 16)
        if info.create_system in (3, 19) and file_type == stat.S_IFLNK:
            raise ArtifactImportError("symbolic link members are unsupported")
        if info.create_system in (3, 19) and file_type not in (
            0,
            stat.S_IFREG,
            stat.S_IFDIR,
        ):
            raise ArtifactImportError("special file members are unsupported")
        if info.flag_bits & 0x1:
            raise ArtifactImportError("encrypted ZIP members are unsupported")
        if info.compress_type not in SUPPORTED_COMPRESSION:
            raise ArtifactImportError("unsupported ZIP compression method")
        if (
            info.file_size < 0
            or info.compress_size < 0
            or info.file_size > MAX_MEMBER_BYTES
        ):
            raise ArtifactImportError(
                "archive member exceeds the configured byte limit"
            )
        if not info.is_dir():
            if info.compress_size == 0 and info.file_size:
                raise ArtifactImportError(
                    "archive member has an invalid compression size"
                )
            if (
                info.compress_size
                and info.file_size / info.compress_size > MAX_MEMBER_COMPRESSION_RATIO
            ):
                raise ArtifactImportError(
                    "archive member exceeds the compression ratio limit"
                )
            declared_total += info.file_size
            if declared_total > MAX_EXPANDED_BYTES:
                raise ArtifactImportError(
                    "archive expansion exceeds the configured byte limit"
                )


@contextmanager
def checked_zip(path: Path) -> Iterator[tuple[ZipFile, tuple[ZipInfo, ...]]]:
    if path.is_symlink() or not path.is_file():
        raise ArtifactImportError("input must be a regular file, not a symbolic link")
    _preflight_directory(path)
    try:
        archive = ZipFile(path)
        infos = archive.infolist()
    except ArtifactImportError:
        raise
    except (
        OSError,
        EOFError,
        zipfile.BadZipFile,
        NotImplementedError,
        struct.error,
        zlib.error,
    ) as exc:
        raise ArtifactImportError(
            f"invalid or unsupported ZIP container: {exc}"
        ) from exc
    try:
        _validate_infos(infos)
        yield archive, tuple(infos)
    finally:
        archive.close()
