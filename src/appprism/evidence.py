"""Immutable, location-backed evidence records for static and future runtime runs."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import Enum

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_STATIC_TOOLS = {
    "androguard",
    "appprism-static",
    "apktool",
    "apksigner",
    "apksleuth",
    "apkhound",
    "flowdroid",
    "jadx",
    "mobsf",
    "quark",
}


class EvidenceTier(str, Enum):
    """Evidence strength. E3 is reserved for explicitly captured runtime events."""

    E0 = "E0"
    E1 = "E1"
    E2 = "E2"
    E3 = "E3"


def _validate_sha256(value: str, field: str) -> None:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError(f"{field} must be a lowercase sha256 digest")


@dataclass(frozen=True, slots=True)
class EvidenceLocation:
    """A stable coordinate in one exact APK member or its decoded resources."""

    member_sha256: str
    dex_name: str | None = None
    class_descriptor: str | None = None
    method_name: str | None = None
    method_descriptor: str | None = None
    instruction_offset_code_units: int | None = None
    string_id: int | None = None
    resource_path: str | None = None
    native_path: str | None = None
    native_address: int | None = None

    def __post_init__(self) -> None:
        _validate_sha256(self.member_sha256, "member_sha256")
        has_location = any(
            value is not None
            for value in (
                self.dex_name,
                self.class_descriptor,
                self.method_name,
                self.method_descriptor,
                self.instruction_offset_code_units,
                self.string_id,
                self.resource_path,
                self.native_path,
                self.native_address,
            )
        )
        if not has_location:
            raise ValueError(
                "evidence location needs a DEX, native or resource coordinate"
            )
        if self.instruction_offset_code_units is not None and (
            isinstance(self.instruction_offset_code_units, bool)
            or not isinstance(self.instruction_offset_code_units, int)
            or self.instruction_offset_code_units < 0
        ):
            raise ValueError("instruction offset must be a non-negative integer")
        if self.string_id is not None and (
            isinstance(self.string_id, bool)
            or not isinstance(self.string_id, int)
            or self.string_id < 0
        ):
            raise ValueError("string_id must be a non-negative integer")
        if self.native_address is not None and (
            isinstance(self.native_address, bool)
            or not isinstance(self.native_address, int)
            or self.native_address < 0
        ):
            raise ValueError("native address must be a non-negative integer")
        if self.native_address is not None and self.native_path is None:
            raise ValueError("native address requires a native path")
        coordinate_kinds = (
            self.dex_name is not None
            or self.class_descriptor is not None
            or self.method_name is not None
            or self.method_descriptor is not None
            or self.instruction_offset_code_units is not None
            or self.string_id is not None,
            self.resource_path is not None,
            self.native_path is not None,
        )
        if sum(coordinate_kinds) != 1:
            raise ValueError("evidence location must use exactly one coordinate kind")


@dataclass(frozen=True, slots=True)
class Evidence:
    """One evidence-backed claim tied to exact bytes, tool/config and KB snapshots."""

    rule_id: str
    claim: str
    tier: EvidenceTier | str
    artifact_sha256: str
    tool: str
    tool_version: str
    config_sha256: str
    knowledge_sha256: str
    raw_output_sha256: str
    location: EvidenceLocation
    rationale: str
    limitations: tuple[str, ...]
    observed_value: str = ""
    data_category: str = "unknown"

    def __post_init__(self) -> None:
        try:
            tier = EvidenceTier(self.tier)
        except ValueError as exc:
            raise ValueError("tier must be E0, E1, E2 or E3") from exc
        object.__setattr__(self, "tier", tier)

        for field in (
            "artifact_sha256",
            "config_sha256",
            "knowledge_sha256",
            "raw_output_sha256",
        ):
            _validate_sha256(getattr(self, field), field)
        if self.artifact_sha256 != self.location.member_sha256:
            raise ValueError("artifact sha256 must identify the evidence member")
        if (
            not self.rule_id.strip()
            or not self.claim.strip()
            or not self.rationale.strip()
        ):
            raise ValueError("rule_id, claim and rationale are required")
        if not self.tool.strip() or not self.tool_version.strip():
            raise ValueError("tool and tool_version are required")
        if not self.limitations or not all(item.strip() for item in self.limitations):
            raise ValueError(
                "limitations must contain at least one non-empty statement"
            )
        if tier is EvidenceTier.E1 and not (
            self.location.dex_name
            and self.location.class_descriptor
            and self.location.method_name
            and self.location.method_descriptor
            and self.location.instruction_offset_code_units is not None
        ):
            raise ValueError(
                "E1 evidence requires a method descriptor and instruction offset"
            )
        if tier is EvidenceTier.E3 and self.tool.casefold() in _STATIC_TOOLS:
            raise ValueError("runtime evidence cannot come from a static analysis tool")

    @property
    def finding_id(self) -> str:
        """Stable identity across report serialization and knowledge-only updates."""

        payload = {
            "artifact_sha256": self.artifact_sha256,
            "rule_id": self.rule_id,
            "location": {
                "dex_name": self.location.dex_name,
                "class_descriptor": self.location.class_descriptor,
                "method_name": self.location.method_name,
                "method_descriptor": self.location.method_descriptor,
                "instruction_offset_code_units": self.location.instruction_offset_code_units,
                "string_id": self.location.string_id,
                "resource_path": self.location.resource_path,
                "native_path": self.location.native_path,
                "native_address": self.location.native_address,
            },
            "observed_value": self.observed_value,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


__all__ = ["Evidence", "EvidenceLocation", "EvidenceTier"]
