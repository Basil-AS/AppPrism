"""Versioned AppPrism knowledge records and conservative static matching."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass
from importlib.resources import files
from types import MappingProxyType
from typing import Any, Literal

from appprism.locations import StaticLocation

EvidenceTier = Literal["E0", "E1", "E2", "E3"]
Confidence = Literal["low", "medium", "high"]
_TIER_RANK = {"E0": 0, "E1": 1, "E2": 2, "E3": 3}
_VERSION_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_ARTIFACT_HASH_METHODS = {
    "SHA-256 of exact file bytes at pinned revision",
    "SHA-256 of exact downloaded PDF bytes",
}
_MATCH_KINDS = {
    "class_exact": "class",
    "method_exact": "method",
    "field_exact": "field",
    "domain_subdomain": "domain",
    "string_exact": "string",
}
_REDISTRIBUTABLE = {"allowed", "attribution_required"}
_KNOWN_REDISTRIBUTION_LICENSES = {
    "MIT",
    "Apache-2.0",
    "CC-BY-4.0",
    "GPL-3.0-or-later OR CC-BY-SA-3.0",
}


class KnowledgePackError(ValueError):
    """The versioned knowledge snapshot violates its data contract."""


@dataclass(frozen=True, slots=True)
class Observation:
    """One analyzer observation; this record is not a runtime event by itself."""

    kind: str
    value: str
    evidence_tier: EvidenceTier
    location: StaticLocation | str | None = None
    sdk_version: str | None = None


@dataclass(frozen=True, slots=True)
class KnowledgeFinding:
    """A candidate knowledge match linked to the exact observation that matched."""

    rule_id: str
    category_id: str
    claim: str
    observed_value: str
    evidence_tier: EvidenceTier
    confidence: Confidence
    status: Literal["candidate"]
    version_status: Literal[
        "not_versioned", "unknown", "within_tested_range", "outside_tested_range"
    ]
    source_ids: tuple[str, ...]
    data_categories: tuple[str, ...]
    location: StaticLocation | str | None
    android_api_min: int | None
    limitations: str


@dataclass(frozen=True, slots=True)
class KnowledgePack:
    """Validated snapshot with defensive copy-out views for nested records."""

    _raw: Mapping[str, Any]
    version: str
    canonical_sha256: str
    categories: tuple[str, ...]
    _rules: tuple[Mapping[str, Any], ...]
    rks_check_count: int
    rks_named_check_count: int

    @property
    def raw(self) -> dict[str, Any]:
        """Return a deep copy so callers cannot mutate the validated snapshot."""

        return _thaw(self._raw)

    @property
    def rules(self) -> tuple[dict[str, Any], ...]:
        """Return deep copies so callers cannot change future evaluations."""

        return tuple(_thaw(rule) for rule in self._rules)

    @property
    def rks_unmapped_check_count(self) -> int:
        return self.rks_check_count - self.rks_named_check_count


def _load_core_pack_cached() -> KnowledgePack:
    raw = json.loads(files(__package__).joinpath("core-v1.json").read_text("utf-8"))
    return validate_pack(raw)


_CACHED_CORE_PACK: KnowledgePack | None = None


def load_core_pack() -> KnowledgePack:
    """Load and validate the bundled, deterministic core knowledge snapshot."""
    global _CACHED_CORE_PACK
    if _CACHED_CORE_PACK is None:
        _CACHED_CORE_PACK = _load_core_pack_cached()
    return _CACHED_CORE_PACK


def validate_pack(raw: Mapping[str, Any]) -> KnowledgePack:
    """Validate schema, source rights, evidence ceiling, and stable identifiers."""

    if (
        not isinstance(raw, Mapping)
        or isinstance(raw.get("schema_version"), bool)
        or raw.get("schema_version") != 1
    ):
        raise KnowledgePackError("unsupported knowledge pack schema")
    if raw.get("evidence_ceiling") != "E1":
        raise KnowledgePackError("core knowledge evidence ceiling must be E1")
    if not isinstance(raw.get("id"), str) or not raw["id"]:
        raise KnowledgePackError("pack id is required")
    _parse_semver(raw.get("version"), "pack version")

    sources = _unique_records(raw.get("sources"), "source")
    source_by_id = {source["id"]: source for source in sources}
    for source in sources:
        _validate_source(source)
    categories = _unique_records(raw.get("categories"), "category")
    category_ids = {category["id"] for category in categories}
    data_categories = _unique_records(raw.get("data_categories"), "data category")
    data_category_ids = {category["id"] for category in data_categories}

    rules = _unique_records(raw.get("rules"), "rule")
    rule_ids = {rule["id"] for rule in rules}
    for rule in rules:
        if rule.get("category_id") not in category_ids:
            raise KnowledgePackError(f"unknown category for rule {rule['id']}")
        if (
            not isinstance(rule.get("data_categories"), list)
            or not all(isinstance(item, str) for item in rule["data_categories"])
            or not set(rule["data_categories"]) <= data_category_ids
        ):
            raise KnowledgePackError(f"unknown data category for rule {rule['id']}")
        if rule.get("evidence_tier") not in {"E0", "E1"}:
            raise KnowledgePackError(
                f"static knowledge rules cannot use E3 or claim a flow: {rule['id']}"
            )
        if rule.get("confidence") not in {"low", "medium", "high"}:
            raise KnowledgePackError(f"invalid confidence for rule {rule['id']}")
        for field in ("claim", "confidence_rationale", "limitations"):
            if not isinstance(rule.get(field), str) or not rule[field].strip():
                raise KnowledgePackError(f"{field} is required for rule {rule['id']}")
        android_api_min = rule.get("android_api_min")
        if android_api_min is not None and (
            isinstance(android_api_min, bool)
            or not isinstance(android_api_min, int)
            or android_api_min < 1
        ):
            raise KnowledgePackError(f"invalid Android API floor for rule {rule['id']}")

        source_ids = rule.get("source_ids")
        if (
            not isinstance(source_ids, list)
            or not source_ids
            or not all(isinstance(item, str) for item in source_ids)
            or len(set(source_ids)) != len(source_ids)
        ):
            raise KnowledgePackError(
                f"source provenance is required for rule {rule['id']}"
            )
        for source_id in source_ids:
            source = source_by_id.get(source_id)
            if source is None:
                raise KnowledgePackError(
                    f"unknown source {source_id} for rule {rule['id']}"
                )
            if source.get("redistribution_decision") not in _REDISTRIBUTABLE:
                raise KnowledgePackError(
                    f"source {source_id} is not cleared for redistribution"
                )
            if source.get("license_spdx") in {
                None,
                "NOASSERTION",
                "LicenseRef-Unknown",
            }:
                raise KnowledgePackError(f"source {source_id} has unknown license")

        _validate_match(rule)
        _validate_version_range(rule)

    rks_method = raw.get("rks_method")
    if not isinstance(rks_method, Mapping):
        raise KnowledgePackError("RKS method coverage metadata is required")
    groups = rks_method.get("groups")
    if not isinstance(groups, list) or not groups:
        raise KnowledgePackError("RKS category groups are required")
    if len({group.get("id") for group in groups}) != len(groups):
        raise KnowledgePackError("duplicate RKS group id")
    group_total = sum(_nonnegative_int(group, "check_count") for group in groups)
    named_total = sum(len(_check_id_list(group)) for group in groups)
    if group_total != rks_method.get("check_count"):
        raise KnowledgePackError("RKS group counts do not match method total")
    if named_total != rks_method.get("named_check_count") or named_total > group_total:
        raise KnowledgePackError("RKS named check count is inconsistent")
    if (
        len({check for group in groups for check in _check_id_list(group)})
        != named_total
    ):
        raise KnowledgePackError("duplicate RKS check id")
    for group in groups:
        related_rule_ids = group.get("related_rule_ids")
        relation = group.get("coverage_relation")
        if (
            not isinstance(related_rule_ids, list)
            or not all(isinstance(item, str) for item in related_rule_ids)
            or len(set(related_rule_ids)) != len(related_rule_ids)
        ):
            raise KnowledgePackError("RKS related rule ids must be unique strings")
        if not set(related_rule_ids) <= rule_ids:
            raise KnowledgePackError("unknown AppPrism rule in RKS coverage")
        expected_relation = "thematic_only" if related_rule_ids else "unmapped"
        if relation != expected_relation:
            raise KnowledgePackError("RKS coverage relation is inconsistent")
        if (
            not isinstance(group.get("coverage_note"), str)
            or not group["coverage_note"].strip()
        ):
            raise KnowledgePackError("RKS coverage note is required")

    rks_source_id = rks_method.get("source_id")
    rks_source = source_by_id.get(rks_source_id)
    if rks_source is None:
        raise KnowledgePackError("unknown RKS method source")
    if rks_source.get("redistribution_decision") != "reference_only":
        raise KnowledgePackError("RKS method source must be reference_only")

    historical = raw.get("historical_references", [])
    if not isinstance(historical, list):
        raise KnowledgePackError("historical references must be a list")
    historical_ids: set[str] = set()
    for reference in historical:
        if not isinstance(reference, Mapping) or not isinstance(
            reference.get("id"), str
        ):
            raise KnowledgePackError("each historical reference needs a string id")
        if reference["id"] in historical_ids:
            raise KnowledgePackError("duplicate historical reference id")
        historical_ids.add(reference["id"])
        source_ids = reference.get("source_ids", [])
        if not isinstance(source_ids, list) or not all(
            isinstance(item, str) for item in source_ids
        ):
            raise KnowledgePackError("historical source ids must be a string list")
        for source_id in source_ids:
            source = source_by_id.get(source_id)
            if source is None:
                raise KnowledgePackError(f"unknown historical source {source_id}")
            if source.get("redistribution_decision") not in {
                "reference_only",
                "manual_review",
                "restricted",
            }:
                raise KnowledgePackError(
                    f"historical source {source_id} must remain reference-only"
                )

    return KnowledgePack(
        _raw=_freeze(deepcopy(dict(raw))),
        version=raw["version"],
        canonical_sha256=hashlib.sha256(
            json.dumps(
                raw, sort_keys=True, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
        ).hexdigest(),
        categories=tuple(category["id"] for category in categories),
        _rules=tuple(_freeze(deepcopy(rule)) for rule in rules),
        rks_check_count=group_total,
        rks_named_check_count=named_total,
    )


def evaluate(
    pack: KnowledgePack, observations: list[Observation] | tuple[Observation, ...]
) -> tuple[KnowledgeFinding, ...]:
    """Match exact static signatures without asserting execution or behavior."""

    findings: list[KnowledgeFinding] = []
    for observation in observations:
        if observation.evidence_tier not in {"E0", "E1", "E2"}:
            raise ValueError(
                "static knowledge evaluation does not accept E3 observations"
            )
        if observation.kind not in {*_MATCH_KINDS.values(), "permission"}:
            raise ValueError(f"unsupported observation kind: {observation.kind}")
        if not isinstance(observation.value, str) or not observation.value:
            raise ValueError("observation value must be a non-empty string")

        for rule in pack._rules:
            if not _matches(rule["match"], observation):
                continue
            version_status = _version_status(rule, observation.sdk_version)
            confidence: Confidence = rule["confidence"]
            if version_status in {"unknown", "outside_tested_range"}:
                confidence = "low"
            rule_tier = rule["evidence_tier"]
            tier = min(
                (observation.evidence_tier, rule_tier), key=_TIER_RANK.__getitem__
            )
            findings.append(
                KnowledgeFinding(
                    rule_id=rule["id"],
                    category_id=rule["category_id"],
                    claim=rule["claim"],
                    observed_value=observation.value,
                    evidence_tier=tier,
                    confidence=confidence,
                    status="candidate",
                    version_status=version_status,
                    source_ids=tuple(rule["source_ids"]),
                    data_categories=tuple(rule["data_categories"]),
                    location=observation.location,
                    android_api_min=rule.get("android_api_min"),
                    limitations=rule["limitations"],
                )
            )
    return tuple(findings)


def _unique_records(value: Any, label: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise KnowledgePackError(f"{label} records are required")
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in value:
        if not isinstance(record, dict) or not isinstance(record.get("id"), str):
            raise KnowledgePackError(f"each {label} needs a string id")
        if record["id"] in seen:
            raise KnowledgePackError(f"duplicate {label} id: {record['id']}")
        seen.add(record["id"])
        records.append(record)
    return records


def _freeze(value: Any) -> Any:
    """Recursively freeze JSON containers for internal validated state."""

    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    """Create JSON-compatible mutable copies from internal frozen containers."""

    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return deepcopy(value)


def _nonnegative_int(record: Mapping[str, Any], name: str) -> int:
    value = record.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise KnowledgePackError(f"{name} must be a nonnegative integer")
    return value


def _check_id_list(group: Mapping[str, Any]) -> list[str]:
    value = group.get("named_check_ids", [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise KnowledgePackError("RKS named check ids must be a string list")
    return value


def _validate_source(source: Mapping[str, Any]) -> None:
    if "content_sha256" in source:
        raise KnowledgePackError(
            f"ambiguous content_sha256 is unsupported for {source['id']}"
        )
    for field in ("publisher", "url", "upstream_revision", "covered_material"):
        if not isinstance(source.get(field), str) or not source[field].strip():
            raise KnowledgePackError(f"{field} is required for source {source['id']}")
    decision = source.get("redistribution_decision")
    if decision not in {
        *_REDISTRIBUTABLE,
        "reference_only",
        "manual_review",
        "restricted",
    }:
        raise KnowledgePackError(
            f"invalid redistribution decision for source {source['id']}"
        )
    if decision in _REDISTRIBUTABLE:
        for field in ("fetched_at", "license_spdx", "license_url", "attribution"):
            if not isinstance(source.get(field), str) or not source[field].strip():
                raise KnowledgePackError(
                    f"{field} is required for source {source['id']}"
                )
        if source["license_spdx"] not in _KNOWN_REDISTRIBUTION_LICENSES:
            raise KnowledgePackError(
                f"source {source['id']} has unreviewed license expression"
            )
    has_hash = "artifact_sha256" in source
    has_subject = "hash_subject" in source
    if has_hash != has_subject:
        raise KnowledgePackError(
            f"artifact hash and subject must appear together for {source['id']}"
        )
    if has_hash and (
        not isinstance(source["artifact_sha256"], str)
        or not _SHA256_RE.fullmatch(source["artifact_sha256"])
        or not isinstance(source["hash_subject"], str)
        or not source["hash_subject"].strip()
        or source.get("hash_method") not in _ARTIFACT_HASH_METHODS
    ):
        raise KnowledgePackError(f"invalid pinned artifact hash for {source['id']}")


def _validate_match(rule: Mapping[str, Any]) -> None:
    match = rule.get("match")
    if not isinstance(match, Mapping) or match.get("kind") not in _MATCH_KINDS:
        raise KnowledgePackError(f"invalid match definition for rule {rule['id']}")
    pattern = match.get("pattern")
    if not isinstance(pattern, str) or not pattern.strip():
        raise KnowledgePackError(f"empty match pattern for rule {rule['id']}")
    if match["kind"] == "domain_subdomain":
        try:
            normalized = _normalize_domain(pattern)
        except ValueError as exc:
            raise KnowledgePackError(f"invalid domain for rule {rule['id']}") from exc
        if normalized != pattern.lower().rstrip("."):
            raise KnowledgePackError(
                f"domain pattern must be canonical for rule {rule['id']}"
            )


def _validate_version_range(rule: Mapping[str, Any]) -> None:
    version_range = rule.get("tested_version_range")
    if version_range is None:
        return
    if not isinstance(version_range, Mapping):
        raise KnowledgePackError(f"invalid version range for rule {rule['id']}")
    minimum = version_range.get("min_inclusive")
    maximum = version_range.get("max_exclusive")
    if minimum is None or maximum is None:
        raise KnowledgePackError(
            "version range needs inclusive minimum and exclusive maximum"
        )
    if _compare_semver(minimum, maximum) >= 0:
        raise KnowledgePackError(f"empty version range for rule {rule['id']}")


def _matches(match: Mapping[str, Any], observation: Observation) -> bool:
    expected_kind = _MATCH_KINDS[match["kind"]]
    if observation.kind != expected_kind:
        return False
    pattern = match["pattern"]
    if match["kind"] == "domain_subdomain":
        try:
            host = _normalize_domain(observation.value)
        except ValueError:
            return False
        return host == pattern or host.endswith("." + pattern)
    return observation.value == pattern


def _normalize_domain(value: str) -> str:
    host = value.strip().rstrip(".")
    if not host or "/" in host or ":" in host or any(char.isspace() for char in host):
        raise ValueError("expected a hostname, not a URL or authority")
    return host.encode("idna").decode("ascii").lower()


def _version_status(rule: Mapping[str, Any], sdk_version: str | None) -> str:
    version_range = rule.get("tested_version_range")
    if version_range is None:
        return "not_versioned"
    if sdk_version is None:
        return "unknown"
    minimum = version_range["min_inclusive"]
    maximum = version_range["max_exclusive"]
    try:
        in_range = (
            _compare_semver(minimum, sdk_version) <= 0
            and _compare_semver(sdk_version, maximum) < 0
        )
    except KnowledgePackError:
        return "unknown"
    if in_range:
        return "within_tested_range"
    return "outside_tested_range"


def _parse_semver(
    value: Any, label: str
) -> tuple[tuple[int, int, int], tuple[str, ...] | None]:
    if not isinstance(value, str):
        raise KnowledgePackError(f"{label} must be semantic version MAJOR.MINOR.PATCH")
    match = _VERSION_RE.fullmatch(value)
    if match is None:
        raise KnowledgePackError(f"{label} must be semantic version MAJOR.MINOR.PATCH")
    prerelease = match.group(4)
    identifiers = tuple(prerelease.split(".")) if prerelease else None
    if identifiers and any(
        identifier.isdigit() and len(identifier) > 1 and identifier.startswith("0")
        for identifier in identifiers
    ):
        raise KnowledgePackError(f"{label} has invalid semantic version prerelease")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3))), identifiers


def _compare_semver(left: Any, right: Any) -> int:
    left_core, left_pre = _parse_semver(left, "version")
    right_core, right_pre = _parse_semver(right, "version")
    if left_core != right_core:
        return (left_core > right_core) - (left_core < right_core)
    if left_pre is None or right_pre is None:
        if left_pre is right_pre:
            return 0
        return 1 if left_pre is None else -1
    for left_id, right_id in zip(left_pre, right_pre):
        if left_id == right_id:
            continue
        left_numeric = left_id.isdigit()
        right_numeric = right_id.isdigit()
        if left_numeric and right_numeric:
            return (int(left_id) > int(right_id)) - (int(left_id) < int(right_id))
        if left_numeric != right_numeric:
            return -1 if left_numeric else 1
        return (left_id > right_id) - (left_id < right_id)
    return (len(left_pre) > len(right_pre)) - (len(left_pre) < len(right_pre))


__all__ = [
    "KnowledgeFinding",
    "KnowledgePack",
    "KnowledgePackError",
    "Observation",
    "evaluate",
    "load_core_pack",
    "validate_pack",
]
