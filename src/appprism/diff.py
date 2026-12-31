"""Structured comparison between two persisted AppPrism analysis runs."""

from __future__ import annotations

from typing import Any


def _primary_member(run: dict[str, Any]) -> dict[str, Any]:
    doc = run.get("document") or {}
    members = doc.get("members") or []
    for member in members:
        manifest = member.get("manifest") or {}
        if not manifest.get("split_name"):
            return member
    return members[0] if members else {}


def _run_brief(run: dict[str, Any]) -> dict[str, Any]:
    doc = run.get("document") or {}
    members = doc.get("members") or []
    return {
        "run_id": run["id"],
        "artifact_sha256": run["artifact_sha256"],
        "package_name": run.get("package_name"),
        "version_name": run.get("version_name"),
        "version_code": run.get("version_code"),
        "signature_state": run.get("signature_state"),
        "member_count": len(members),
        "finding_count": run.get("finding_count", 0),
        "extractor_version": run.get("extractor_version"),
        "knowledge_version": run.get("knowledge_version"),
        "knowledge_sha256": run.get("knowledge_sha256"),
        "created_at": run.get("created_at"),
    }


def _collect_sets(run: dict[str, Any]) -> dict[str, Any]:
    doc = run.get("document") or {}
    permissions: set[str] = set()
    sdks: set[str] = set()
    domains: set[str] = set()
    native_libs: set[str] = set()
    frameworks: set[str] = set()
    findings: dict[tuple[str, str, str], dict[str, Any]] = {}

    for member in doc.get("members") or []:
        manifest = member.get("manifest") or {}
        for perm in manifest.get("permissions") or []:
            if isinstance(perm, dict) and isinstance(perm.get("name"), str):
                permissions.add(perm["name"])
        for sdk in member.get("sdks") or []:
            if isinstance(sdk, str):
                sdks.add(sdk)
        for dom in member.get("domains") or []:
            if isinstance(dom, str):
                domains.add(dom)
        native = member.get("native") or {}
        for fw in native.get("frameworks") or []:
            if isinstance(fw, str):
                frameworks.add(fw)
        for lib in native.get("libraries") or []:
            if isinstance(lib, dict) and isinstance(lib.get("path"), str):
                native_libs.add(lib["path"])
        for finding in member.get("findings") or []:
            key = (
                str(finding.get("rule_id", "")),
                str(finding.get("category_id", "")),
                str(finding.get("observed_value", "")),
            )
            findings.setdefault(
                key,
                {
                    "rule_id": key[0],
                    "category_id": key[1],
                    "observed_value": key[2],
                    "claim": finding.get("claim", ""),
                    "evidence_tier": finding.get("evidence_tier", "E0"),
                    "confidence": finding.get("confidence", "low"),
                    "data_categories": list(finding.get("data_categories") or []),
                },
            )
    return {
        "permissions": permissions,
        "sdks": sdks,
        "domains": domains,
        "native_libs": native_libs,
        "frameworks": frameworks,
        "findings": findings,
    }


def diff_runs(base_run: dict[str, Any], target_run: dict[str, Any]) -> dict[str, Any]:
    """Compare two analysis runs and flag scope or toolchain changes explicitly."""
    base_brief = _run_brief(base_run)
    target_brief = _run_brief(target_run)
    base_primary = _primary_member(base_run)
    target_primary = _primary_member(target_run)
    base_man = base_primary.get("manifest") or {}
    target_man = target_primary.get("manifest") or {}
    base_sig = base_primary.get("signature") or {}
    target_sig = target_primary.get("signature") or {}

    scope_changed = (
        base_brief["package_name"] != target_brief["package_name"]
        or base_brief["member_count"] != target_brief["member_count"]
    )
    toolchain_changed = (
        base_brief["extractor_version"] != target_brief["extractor_version"]
        or base_brief["knowledge_sha256"] != target_brief["knowledge_sha256"]
    )

    manifest_changes: list[dict[str, Any]] = []
    for field in (
        "version_name",
        "long_version_code",
        "min_sdk",
        "target_sdk",
        "debuggable",
        "allow_backup",
        "uses_cleartext_traffic",
    ):
        b_val = base_man.get(field)
        t_val = target_man.get(field)
        if b_val != t_val:
            manifest_changes.append(
                {
                    "field": "version_code" if field == "long_version_code" else field,
                    "base": b_val,
                    "target": t_val,
                }
            )
    if base_sig.get("state") != target_sig.get("state"):
        manifest_changes.append(
            {
                "field": "signature_state",
                "base": base_sig.get("state"),
                "target": target_sig.get("state"),
            }
        )
    base_signers = sorted(base_sig.get("current_signer_sha256s") or [])
    target_signers = sorted(target_sig.get("current_signer_sha256s") or [])
    if base_signers != target_signers:
        manifest_changes.append(
            {
                "field": "signers_changed",
                "base": base_signers,
                "target": target_signers,
            }
        )

    b_sets = _collect_sets(base_run)
    t_sets = _collect_sets(target_run)

    b_keys = set(b_sets["findings"])
    t_keys = set(t_sets["findings"])

    return {
        "base": base_brief,
        "target": target_brief,
        "scope_changed": scope_changed,
        "toolchain_changed": toolchain_changed,
        "manifest_changes": manifest_changes,
        "permissions": {
            "added": sorted(t_sets["permissions"] - b_sets["permissions"]),
            "removed": sorted(b_sets["permissions"] - t_sets["permissions"]),
            "unchanged_count": len(b_sets["permissions"] & t_sets["permissions"]),
        },
        "sdks": {
            "added": sorted(t_sets["sdks"] - b_sets["sdks"]),
            "removed": sorted(b_sets["sdks"] - t_sets["sdks"]),
            "unchanged": sorted(b_sets["sdks"] & t_sets["sdks"]),
        },
        "domains": {
            "added": sorted(t_sets["domains"] - b_sets["domains"]),
            "removed": sorted(b_sets["domains"] - t_sets["domains"]),
            "unchanged_count": len(b_sets["domains"] & t_sets["domains"]),
        },
        "native_libs": {
            "added": sorted(t_sets["native_libs"] - b_sets["native_libs"]),
            "removed": sorted(b_sets["native_libs"] - t_sets["native_libs"]),
            "frameworks_added": sorted(t_sets["frameworks"] - b_sets["frameworks"]),
            "frameworks_removed": sorted(b_sets["frameworks"] - t_sets["frameworks"]),
        },
        "findings": {
            "added": [t_sets["findings"][k] for k in sorted(t_keys - b_keys)],
            "removed": [b_sets["findings"][k] for k in sorted(b_keys - t_keys)],
            "unchanged_count": len(b_keys & t_keys),
        },
    }
