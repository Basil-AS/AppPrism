"""Worker result protocol v1. The guest sends a plain USTAR stream on stdout.

A UTF-8 result.json has exactly schema_version (integer 1), job (the entire
v1 manifest object), status (completed, partial or failed), and files (an array
of {name, size, sha256} records). Each record describes one unique regular file
in the archive, with a flat lowercase ASCII name and an uncompressed byte size.
At most 64 payload files and 64 KiB of JSON are permitted. Two zero blocks end
the archive. All framing and optional zero padding count against output_bytes.

The host validates the complete bounded stream in memory and never extracts
paths. Only the supervisor publishes a result after container and stage cleanup.
"""

from __future__ import annotations

import hashlib
import json
import re
import tarfile
from dataclasses import dataclass
from typing import Literal

from .worker_manifest import (
    MAX_MANIFEST_BYTES,
    JobManifest,
    ManifestError,
    decode_strict_json,
)

MAX_OUTPUT_BYTES = 16 << 20
_MAX_FILES = 64
_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}\Z", re.ASCII)


class ResultError(ValueError):
    """The worker produced an invalid or incomplete result."""


@dataclass(frozen=True, slots=True)
class OutputFile:
    name: str
    data: bytes


@dataclass(frozen=True, slots=True)
class StageResult:
    status: Literal["completed", "partial", "failed", "cancelled", "unavailable"]
    reason: str = ""
    files: tuple[OutputFile, ...] = ()


def minimum_result_bytes(job: JobManifest) -> int:
    """Smallest valid USTAR stream, with one compact JSON file and no payloads."""
    # "failed" is the shortest permitted status. job.to_json() is canonical.
    envelope = (
        b'{"schema_version":1,"job":'
        + job.to_json()
        + b',"status":"failed","files":[]}'
    )
    block = tarfile.BLOCKSIZE
    return 3 * block + len(envelope) + (-len(envelope) % block)


def _members(stream: bytes) -> dict[str, bytes]:
    # Inspect exactly one fixed-size header at a time. Never interpret GNU/PAX
    # extensions, sparse maps, links, compression or nested paths.
    block = tarfile.BLOCKSIZE
    if len(stream) % block:
        raise ResultError("unaligned result stream")
    entries = {}
    offset = 0
    while offset + block <= len(stream):
        header = stream[offset : offset + block]
        if header == bytes(block):
            if len(stream) - offset < 2 * block or any(stream[offset:]):
                raise ResultError("invalid result terminator")
            return entries
        try:
            item = tarfile.TarInfo.frombuf(header, encoding="ascii", errors="strict")
        except (tarfile.HeaderError, ValueError) as exc:
            raise ResultError("invalid result header") from exc
        if (
            header[257:265] != tarfile.POSIX_MAGIC
            or item.type != tarfile.REGTYPE
            or item.linkname
            or item.size < 0
            or not _NAME.fullmatch(item.name)
            or item.name in entries
            or len(entries) >= _MAX_FILES + 1
        ):
            raise ResultError("invalid result member")
        offset += block
        end = offset + item.size
        padded = end + (-item.size % block)
        if padded > len(stream) or any(stream[end:padded]):
            raise ResultError("truncated or malformed result member")
        if item.name == "result.json" and item.size > MAX_MANIFEST_BYTES:
            raise ResultError("result document too large")
        entries[item.name] = stream[offset:end]
        offset = padded
    raise ResultError("missing result terminator")


def validate_result(job: JobManifest, stream: bytes) -> StageResult:
    if type(stream) is not bytes or len(stream) > min(
        job.limits.output_bytes, MAX_OUTPUT_BYTES
    ):
        raise ResultError("result stream exceeds budget")
    entries = _members(stream)
    try:
        raw = decode_strict_json(entries.pop("result.json"))
        if type(raw) is not dict or set(raw) != {
            "schema_version",
            "job",
            "status",
            "files",
        }:
            raise ResultError("unexpected result fields")
        version = raw["schema_version"]
        if type(version) is not int or version != 1:
            raise ResultError("unsupported result version")
        if JobManifest.from_json(json.dumps(raw["job"]).encode()) != job:
            raise ResultError("result belongs to a different job")
        status = raw["status"]
        if status not in ("completed", "partial", "failed"):
            raise ResultError("invalid worker status")
        descriptors = raw["files"]
        if type(descriptors) is not list or len(descriptors) != len(entries):
            raise ResultError("result file set mismatch")
        files = []
        for descriptor in descriptors:
            if type(descriptor) is not dict or set(descriptor) != {
                "name",
                "size",
                "sha256",
            }:
                raise ResultError("unexpected output descriptor fields")
            name = descriptor["name"]
            data = entries.pop(name)
            size = descriptor["size"]
            if type(size) is not int or size != len(data):
                raise ResultError("output size mismatch")
            if hashlib.sha256(data).hexdigest() != descriptor["sha256"]:
                raise ResultError("output digest mismatch")
            files.append(OutputFile(name, data))
    except (
        UnicodeError,
        json.JSONDecodeError,
        ManifestError,
        KeyError,
        TypeError,
        RecursionError,
    ) as exc:
        raise ResultError("malformed result document") from exc
    if status == "failed":
        return StageResult(status, "worker reported failure")
    return StageResult(
        status,
        "worker reported partial coverage" if status == "partial" else "",
        tuple(files),
    )
