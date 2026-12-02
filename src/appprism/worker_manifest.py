"""Versioned, data-only worker job manifest. It does not authorize execution."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from uuid import UUID

MAX_MANIFEST_BYTES = 65536
MAX_MEMBERS = 512
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_LIMITS = (
    "cpu_capacity_millicores",
    "memory_bytes",
    "max_processes",
    "wall_time_seconds",
    "guest_storage_bytes",
    "output_bytes",
)


class ManifestError(ValueError):
    """The supplied manifest is malformed or unsupported."""


def _keys(value: object, expected: set[str]) -> dict:
    if not isinstance(value, dict) or set(value) != expected:
        raise ManifestError("unexpected or missing fields")
    return value


def _digest(value: object) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ManifestError("invalid sha256")
    return value


def _identity(value: object) -> str:
    if not isinstance(value, str) or not _IDENTITY.fullmatch(value):
        raise ManifestError("invalid tool identity")
    return value


def _positive(value: object) -> int:
    if type(value) is not int or not 0 < value < 2**63:
        raise ManifestError("resource limits must be positive 64-bit integers")
    return value


def _object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError("duplicate JSON field")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ManifestError(f"nonstandard JSON number: {value}")


def decode_strict_json(data: bytes) -> object:
    """Read bounded UTF-8 input after the caller applies its protocol byte cap."""
    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_object,
            parse_constant=_reject_constant,
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
        ValueError,
    ) as exc:
        raise ManifestError("invalid JSON") from exc


@dataclass(frozen=True, slots=True)
class ResourceLimits:
    """Requested per-job ceilings, not evidence that they can be enforced.

    CPU capacity is in millicores (1000 means one core), not elapsed CPU time.
    Memory is the job's aggregate memory in bytes; max_processes is the maximum
    simultaneously live job processes. Wall time is elapsed seconds from job
    start until termination. Guest storage limits job-writable guest storage in
    bytes; output limits total job output bytes accepted by the host. A supervisor
    must check host policy and enforce every ceiling or refuse the job. A backend
    must reject a request if it cannot implement the stated scope; this data type
    makes no capability or containment claim.
    """

    cpu_capacity_millicores: int
    memory_bytes: int
    max_processes: int
    wall_time_seconds: int
    guest_storage_bytes: int
    output_bytes: int

    def __post_init__(self) -> None:
        for field in _LIMITS:
            _positive(getattr(self, field))


@dataclass(frozen=True, slots=True)
class JobManifest:
    job_id: UUID
    member_sha256: tuple[str, ...]
    config_sha256: str
    image_sha256: str
    tool_name: str
    tool_version: str
    limits: ResourceLimits

    def __post_init__(self) -> None:
        if not isinstance(self.job_id, UUID):
            raise ManifestError("invalid job id")
        if (
            not isinstance(self.member_sha256, tuple)
            or not 0 < len(self.member_sha256) <= MAX_MEMBERS
        ):
            raise ManifestError("invalid member set")
        for digest in self.member_sha256:
            _digest(digest)
        if len(set(self.member_sha256)) != len(self.member_sha256):
            raise ManifestError("duplicate member")
        object.__setattr__(self, "member_sha256", tuple(sorted(self.member_sha256)))
        _digest(self.config_sha256)
        _digest(self.image_sha256)
        _identity(self.tool_name)
        _identity(self.tool_version)
        if not isinstance(self.limits, ResourceLimits):
            raise ManifestError("invalid resource limits")

    @classmethod
    def from_json(cls, data: bytes) -> JobManifest:
        if not isinstance(data, bytes) or len(data) > MAX_MANIFEST_BYTES:
            raise ManifestError("invalid manifest input size")
        raw = decode_strict_json(data)
        raw = _keys(
            raw,
            {
                "schema_version",
                "job_id",
                "member_sha256",
                "config_sha256",
                "image_sha256",
                "tool",
                "limits",
            },
        )
        if type(raw["schema_version"]) is not int or raw["schema_version"] != 1:
            raise ManifestError("unsupported schema version")
        try:
            job_id = UUID(raw["job_id"])
            if str(job_id) != raw["job_id"]:
                raise ValueError("noncanonical UUID")
        except (ValueError, TypeError, AttributeError) as exc:
            raise ManifestError("invalid job id") from exc
        members = raw["member_sha256"]
        if not isinstance(members, list):
            raise ManifestError("invalid member set")
        tool = _keys(raw["tool"], {"name", "version"})
        limits = _keys(raw["limits"], set(_LIMITS))
        return cls(
            job_id,
            tuple(members),
            raw["config_sha256"],
            raw["image_sha256"],
            tool["name"],
            tool["version"],
            ResourceLimits(**limits),
        )

    def to_json(self) -> bytes:
        raw = {
            "schema_version": 1,
            "job_id": str(self.job_id),
            "member_sha256": list(self.member_sha256),
            "config_sha256": self.config_sha256,
            "image_sha256": self.image_sha256,
            "tool": {"name": self.tool_name, "version": self.tool_version},
            "limits": {field: getattr(self.limits, field) for field in _LIMITS},
        }
        return json.dumps(
            raw, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
