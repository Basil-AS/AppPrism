"""Modular Knowledge Base v2 loader, validator, and O(1) indexed rule evaluator."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any, Literal

EvidenceTier = Literal["E0", "E1"]
Confidence = Literal["low", "medium", "high"]
_TIER_RANK = {"E0": 0, "E1": 1}
_CONF_RANK = {"low": 0, "medium": 1, "high": 2}
_MATCH_KINDS = {
    "method_exact",
    "method_call_arg",
    "class_exact",
    "class_prefix",
    "field_exact",
    "domain_subdomain",
    "string_exact",
    "permission",
    "manifest_flag",
    "native_symbol",
    "native_string",
}
_KNOWN_LICENSES = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "CC0-1.0",
    "CC-BY-4.0",
    "ODbL-1.0",
    "GPL-3.0-or-later",
}
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_METHOD_SIG_RE = re.compile(
    r"^[A-Za-z0-9_.$]+#(?:<init>|<clinit>|[A-Za-z0-9_$]+)\([^)]*\)$"
)
_FIELD_SIG_RE = re.compile(r"^[A-Za-z0-9_.$]+#[A-Za-z0-9_$]+$")


def normalize_domain(value: str) -> str | None:
    """Strictly normalize a DNS hostname, rejecting URLs, IPs, underscores, and garbage."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 253 or "." not in cleaned:
        return None
    if any(ch in cleaned for ch in "/:@?#\\ \t\r\n_"):
        return None
    if _IPV4_RE.fullmatch(cleaned):
        return None
    labels = cleaned.split(".")
    if not all(_DOMAIN_LABEL_RE.fullmatch(label) for label in labels):
        return None
    return cleaned


@dataclass(frozen=True, slots=True)
class ObservationV2:
    kind: str
    value: str
    evidence_tier: EvidenceTier
    location: str
    args: tuple[tuple[int, int | str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        item: dict[str, Any] = {
            "kind": self.kind,
            "value": self.value,
            "evidence_tier": self.evidence_tier,
            "location": self.location,
        }
        if self.args:
            item["args"] = [[idx, val] for idx, val in self.args]
        return item

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ObservationV2:
        raw_args = data.get("args", ())
        args = tuple((int(pair[0]), pair[1]) for pair in raw_args)
        return cls(
            kind=str(data["kind"]),
            value=str(data["value"]),
            evidence_tier=data["evidence_tier"],
            location=str(data["location"]),
            args=args,
        )


@dataclass(frozen=True, slots=True)
class FindingV2:
    rule_id: str
    category_id: str
    claim: str
    observed_value: str
    evidence_tier: EvidenceTier
    confidence: Confidence
    status: Literal["candidate"]
    version_status: Literal["not_versioned"]
    source_ids: tuple[str, ...]
    data_categories: tuple[str, ...]
    location: str
    android_api_min: int | None
    limitations: str
    resolved_args: dict[str, int | str] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "category_id": self.category_id,
            "claim": self.claim,
            "observed_value": self.observed_value,
            "evidence_tier": self.evidence_tier,
            "confidence": self.confidence,
            "status": self.status,
            "version_status": self.version_status,
            "source_ids": list(self.source_ids),
            "data_categories": list(self.data_categories),
            "location": self.location,
            "android_api_min": self.android_api_min,
            "limitations": self.limitations,
        }
        if self.resolved_args:
            out["resolved_args"] = dict(self.resolved_args)
        return out


@dataclass(frozen=True, slots=True)
class RuleV2:
    id: str
    category_id: str
    claim: str
    evidence_tier: EvidenceTier
    confidence: Confidence
    data_categories: tuple[str, ...]
    source_ids: tuple[str, ...]
    android_api_min: int | None
    limitations: str
    match_kind: str
    pattern: str
    arg_index: int | None = None
    equals: int | str | None = None
    equals_any: tuple[int | str, ...] = ()


@dataclass(frozen=True, slots=True)
class KnowledgePackV2:
    id: str
    version: str
    canonical_sha256: str
    categories: tuple[dict[str, str], ...]
    data_categories: tuple[str, ...]
    sources: tuple[dict[str, Any], ...]
    rules: tuple[RuleV2, ...]
    # Precompiled O(1) lookup tables
    exact_method_rules: dict[str, tuple[RuleV2, ...]]
    method_arg_rules: dict[str, tuple[RuleV2, ...]]
    exact_field_rules: dict[str, tuple[RuleV2, ...]]
    exact_class_rules: dict[str, tuple[RuleV2, ...]]
    class_prefix_rules: tuple[tuple[str, RuleV2], ...]
    domain_rules: dict[str, tuple[RuleV2, ...]]
    string_rules: dict[str, tuple[RuleV2, ...]]
    permission_rules: dict[str, tuple[RuleV2, ...]]
    manifest_flag_rules: dict[str, tuple[RuleV2, ...]]
    native_symbol_rules: dict[str, tuple[RuleV2, ...]]
    native_string_rules: dict[str, tuple[RuleV2, ...]]
    all_method_signatures: frozenset[str]
    all_field_signatures: frozenset[str]


def _validate_and_build(
    manifest: dict[str, Any],
    sources: list[dict[str, Any]],
    taxonomy: dict[str, Any],
    raw_rules: list[dict[str, Any]],
) -> KnowledgePackV2:
    if manifest.get("schema_version") != 2 or manifest.get("evidence_ceiling") != "E1":
        raise ValueError("unsupported KB v2 manifest")
    source_ids: set[str] = set()
    for src in sources:
        sid = src.get("id")
        lic = src.get("license_spdx")
        if not isinstance(sid, str) or not sid or sid in source_ids:
            raise ValueError(f"invalid or duplicate source id: {sid}")
        if lic not in _KNOWN_LICENSES:
            raise ValueError(f"unsupported source license {lic!r} for {sid}")
        source_ids.add(sid)

    categories = taxonomy.get("categories", [])
    cat_ids = {cat["id"] for cat in categories}
    data_categories = tuple(taxonomy.get("data_categories", []))
    dc_ids = set(data_categories)
    if len(cat_ids) != len(categories) or len(dc_ids) != len(data_categories):
        raise ValueError("duplicate category or data_category id")

    seen_rules: set[str] = set()
    rules: list[RuleV2] = []
    exact_methods: dict[str, list[RuleV2]] = defaultdict(list)
    arg_methods: dict[str, list[RuleV2]] = defaultdict(list)
    exact_fields: dict[str, list[RuleV2]] = defaultdict(list)
    exact_classes: dict[str, list[RuleV2]] = defaultdict(list)
    class_prefixes: list[tuple[str, RuleV2]] = []
    domains: dict[str, list[RuleV2]] = defaultdict(list)
    strings: dict[str, list[RuleV2]] = defaultdict(list)
    perms: dict[str, list[RuleV2]] = defaultdict(list)
    flags: dict[str, list[RuleV2]] = defaultdict(list)
    nat_syms: dict[str, list[RuleV2]] = defaultdict(list)
    nat_strs: dict[str, list[RuleV2]] = defaultdict(list)

    for raw in raw_rules:
        rid = raw.get("id")
        if not isinstance(rid, str) or not rid or rid in seen_rules:
            raise ValueError(f"invalid or duplicate rule id: {rid}")
        seen_rules.add(rid)
        if raw.get("category_id") not in cat_ids:
            raise ValueError(f"unknown category for {rid}")
        dcs = raw.get("data_categories", [])
        if len(dcs) != len(set(dcs)) or not set(dcs) <= dc_ids:
            raise ValueError(f"invalid data_categories for {rid}")
        sids = raw.get("source_ids", [])
        if not sids or len(sids) != len(set(sids)) or not set(sids) <= source_ids:
            raise ValueError(f"invalid source_ids for {rid}")
        tier = raw.get("evidence_tier")
        conf = raw.get("confidence")
        if tier not in ("E0", "E1") or conf not in ("low", "medium", "high"):
            raise ValueError(f"invalid tier/confidence for {rid}")
        match = raw.get("match", {})
        mkind = match.get("kind")
        pattern = match.get("pattern")
        if mkind not in _MATCH_KINDS or not isinstance(pattern, str) or not pattern:
            raise ValueError(f"invalid match definition for {rid}")

        if mkind in (
            "method_exact",
            "method_call_arg",
        ) and not _METHOD_SIG_RE.fullmatch(pattern):
            raise ValueError(f"malformed method signature for {rid}: {pattern}")
        if mkind == "field_exact" and not _FIELD_SIG_RE.fullmatch(pattern):
            raise ValueError(f"malformed field signature for {rid}: {pattern}")
        if mkind == "domain_subdomain":
            norm = normalize_domain(pattern)
            if norm is None or norm != pattern:
                raise ValueError(
                    f"domain pattern must be normalized for {rid}: {pattern}"
                )

        compiled = RuleV2(
            id=rid,
            category_id=raw["category_id"],
            claim=str(raw["claim"]),
            evidence_tier=tier,
            confidence=conf,
            data_categories=tuple(dcs),
            source_ids=tuple(sids),
            android_api_min=raw.get("android_api_min"),
            limitations=str(raw["limitations"]),
            match_kind=mkind,
            pattern=pattern,
            arg_index=match.get("arg_index"),
            equals=match.get("equals"),
            equals_any=tuple(match.get("equals_any", ())),
        )
        rules.append(compiled)

        if mkind == "method_exact":
            exact_methods[pattern].append(compiled)
        elif mkind == "method_call_arg":
            arg_methods[pattern].append(compiled)
        elif mkind == "field_exact":
            exact_fields[pattern].append(compiled)
        elif mkind == "class_exact":
            exact_classes[pattern].append(compiled)
        elif mkind == "class_prefix":
            class_prefixes.append((pattern, compiled))
        elif mkind == "domain_subdomain":
            domains[pattern].append(compiled)
        elif mkind == "string_exact":
            strings[pattern].append(compiled)
        elif mkind == "permission":
            perms[pattern].append(compiled)
        elif mkind == "manifest_flag":
            flags[pattern].append(compiled)
        elif mkind == "native_symbol":
            nat_syms[pattern].append(compiled)
        elif mkind == "native_string":
            nat_strs[pattern.lower()].append(compiled)

    canonical = json.dumps(
        {
            "manifest": manifest,
            "sources": sources,
            "taxonomy": taxonomy,
            "rules": raw_rules,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    return KnowledgePackV2(
        id=str(manifest["id"]),
        version=str(manifest["version"]),
        canonical_sha256=hashlib.sha256(canonical).hexdigest(),
        categories=tuple(categories),
        data_categories=data_categories,
        sources=tuple(sources),
        rules=tuple(rules),
        exact_method_rules={k: tuple(v) for k, v in exact_methods.items()},
        method_arg_rules={k: tuple(v) for k, v in arg_methods.items()},
        exact_field_rules={k: tuple(v) for k, v in exact_fields.items()},
        exact_class_rules={k: tuple(v) for k, v in exact_classes.items()},
        class_prefix_rules=tuple(class_prefixes),
        domain_rules={k: tuple(v) for k, v in domains.items()},
        string_rules={k: tuple(v) for k, v in strings.items()},
        permission_rules={k: tuple(v) for k, v in perms.items()},
        manifest_flag_rules={k: tuple(v) for k, v in flags.items()},
        native_symbol_rules={k: tuple(v) for k, v in nat_syms.items()},
        native_string_rules={k: tuple(v) for k, v in nat_strs.items()},
        all_method_signatures=frozenset(exact_methods) | frozenset(arg_methods),
        all_field_signatures=frozenset(exact_fields),
    )


@lru_cache(maxsize=1)
def load_pack_v2() -> KnowledgePackV2:
    """Load, validate, and index the bundled modular Knowledge Base v2 pack."""
    pack_dir = files(__package__).joinpath("packs")
    manifest = json.loads(pack_dir.joinpath("manifest.json").read_text("utf-8"))
    sources = json.loads(pack_dir.joinpath("sources.json").read_text("utf-8"))
    taxonomy = json.loads(pack_dir.joinpath("taxonomy.json").read_text("utf-8"))
    raw_rules: list[dict[str, Any]] = []
    for filename in manifest["rule_files"]:
        raw_rules.extend(json.loads(pack_dir.joinpath(filename).read_text("utf-8")))
    return _validate_and_build(manifest, sources, taxonomy, raw_rules)


def _match_domain(pack: KnowledgePackV2, hostname: str) -> list[RuleV2]:
    norm = normalize_domain(hostname)
    if norm is None:
        return []
    matched: list[RuleV2] = []
    labels = norm.split(".")
    for start in range(len(labels) - 1):
        suffix = ".".join(labels[start:])
        bucket = pack.domain_rules.get(suffix)
        if bucket:
            matched.extend(bucket)
    return matched


def _arg_matches(rule: RuleV2, args: dict[int, int | str]) -> bool:
    if rule.arg_index is None or rule.arg_index not in args:
        return False
    val = args[rule.arg_index]
    if rule.equals is not None:
        return val == rule.equals
    if rule.equals_any:
        return val in rule.equals_any
    return False


def _finding_from_rule(
    rule: RuleV2,
    obs: ObservationV2,
    *,
    resolved_args: dict[str, int | str] | None = None,
) -> FindingV2:
    effective_tier: EvidenceTier = (
        obs.evidence_tier
        if _TIER_RANK[obs.evidence_tier] < _TIER_RANK[rule.evidence_tier]
        else rule.evidence_tier
    )
    return FindingV2(
        rule_id=rule.id,
        category_id=rule.category_id,
        claim=rule.claim,
        observed_value=obs.value,
        evidence_tier=effective_tier,
        confidence=rule.confidence,
        status="candidate",
        version_status="not_versioned",
        source_ids=rule.source_ids,
        data_categories=rule.data_categories,
        location=obs.location,
        android_api_min=rule.android_api_min,
        limitations=rule.limitations,
        resolved_args=resolved_args,
    )


def evaluate_v2(
    pack: KnowledgePackV2, observations: list[ObservationV2] | tuple[ObservationV2, ...]
) -> list[FindingV2]:
    """Evaluate observations in O(N) using precompiled hash indexes."""
    findings: list[FindingV2] = []
    seen_prefix_rules: set[str] = set()
    for obs in observations:
        kind = obs.kind
        val = obs.value
        if kind == "method":
            arg_map = dict(obs.args) if obs.args else {}
            arg_matched = False
            arg_rules = pack.method_arg_rules.get(val)
            if arg_rules and arg_map:
                for rule in arg_rules:
                    if _arg_matches(rule, arg_map):
                        findings.append(
                            _finding_from_rule(
                                rule,
                                obs,
                                resolved_args={
                                    str(k): v for k, v in sorted(arg_map.items())
                                },
                            )
                        )
                        arg_matched = True
            # Only fall back to unresolved method_exact rule when argument-specific
            # rule didn't already confirm the exact callsite.
            if not arg_matched:
                exact_rules = pack.exact_method_rules.get(val)
                if exact_rules:
                    resolved = (
                        {str(k): v for k, v in sorted(arg_map.items())}
                        if arg_map
                        else None
                    )
                    # Suppress noisy "argument unresolved" fallback if arg was resolved
                    # to a different benign constant (e.g. hasTransport(WIFI=1)).
                    suppress_unresolved = bool(
                        arg_rules
                        and arg_map
                        and any(r.arg_index in arg_map for r in arg_rules)
                    )
                    if not suppress_unresolved:
                        for rule in exact_rules:
                            findings.append(
                                _finding_from_rule(rule, obs, resolved_args=resolved)
                            )
        elif kind == "field":
            for rule in pack.exact_field_rules.get(val, ()):
                findings.append(_finding_from_rule(rule, obs))
        elif kind == "class":
            for rule in pack.exact_class_rules.get(val, ()):
                findings.append(_finding_from_rule(rule, obs))
            for prefix, rule in pack.class_prefix_rules:
                if rule.id not in seen_prefix_rules and val.startswith(prefix):
                    seen_prefix_rules.add(rule.id)
                    findings.append(_finding_from_rule(rule, obs))
        elif kind == "domain":
            for rule in _match_domain(pack, val):
                findings.append(_finding_from_rule(rule, obs))
        elif kind == "string":
            for rule in pack.string_rules.get(val, ()):
                findings.append(_finding_from_rule(rule, obs))
        elif kind == "permission":
            for rule in pack.permission_rules.get(val, ()):
                findings.append(_finding_from_rule(rule, obs))
        elif kind == "manifest_flag":
            for rule in pack.manifest_flag_rules.get(val, ()):
                findings.append(_finding_from_rule(rule, obs))
        elif kind == "native_symbol":
            for rule in pack.native_symbol_rules.get(val, ()):
                findings.append(_finding_from_rule(rule, obs))
        elif kind == "native_string":
            for rule in pack.native_string_rules.get(val.lower(), ()):
                findings.append(_finding_from_rule(rule, obs))
    return findings
