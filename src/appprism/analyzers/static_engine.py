"""Unified static APK analysis engine (AXML, NSC, DEX+constprop, ELF/native, signatures, ARSC)."""

from __future__ import annotations

import hashlib
import re
import zipfile
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from appprism.analyzers.axml import (
    ManifestInfo,
    NetworkSecurityConfigInfo,
    extract_arsc_urls,
    parse_manifest,
    parse_network_security_config,
)
from appprism.analyzers.dex import scan_dex
from appprism.analyzers.native import scan_native_and_assets
from appprism.analyzers.signatures import inspect_apk_signatures
from appprism.knowledge.v2 import (
    KnowledgePackV2,
    ObservationV2,
    evaluate_v2,
    load_pack_v2,
    normalize_domain,
)
from appprism.locations import (
    ArchiveLocation,
    DexLocation,
    ManifestElement,
    ManifestLocation,
    NativeLocation,
    ResourceLocation,
)

EXTRACTOR_NAME = "appprism-static"
EXTRACTOR_VERSION = "2.0.0"

_URL_IN_STR_RE = re.compile(r"https?://[^\s\"'<>\\\x00-\x1f]{4,512}", re.IGNORECASE)
_MAX_FINDINGS_PER_MEMBER = 5000
_MAX_OBS_PER_MEMBER = 10_000
_MAX_DEX_FILES = 128

_PERMISSION_API_HINTS: dict[str, tuple[str, ...]] = {
    "android.permission.ACCESS_FINE_LOCATION": ("location",),
    "android.permission.ACCESS_COARSE_LOCATION": ("location",),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("location",),
    "android.permission.READ_PHONE_STATE": ("device_id", "carrier_info"),
    "android.permission.READ_PRIVILEGED_PHONE_STATE": ("device_id",),
    "android.permission.CAMERA": ("camera",),
    "android.permission.RECORD_AUDIO": ("audio",),
    "android.permission.READ_CONTACTS": ("contacts",),
    "android.permission.READ_SMS": ("sms",),
    "android.permission.READ_CALL_LOG": ("call_log",),
    "android.permission.READ_CALENDAR": ("calendar",),
    "android.permission.QUERY_ALL_PACKAGES": ("installed_apps",),
    "android.permission.PACKAGE_USAGE_STATS": ("usage_telemetry", "installed_apps"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("accessibility",),
    "com.google.android.gms.permission.AD_ID": ("advertising_id",),
}

_BOOT_ACTIONS = {
    "android.intent.action.BOOT_COMPLETED",
    "android.intent.action.QUICKBOOT_POWERON",
    "android.intent.action.LOCKED_BOOT_COMPLETED",
}


def _url_domain(raw_url: str) -> str | None:
    try:
        host = urlsplit(raw_url).hostname
    except ValueError:
        return None
    return normalize_domain(host) if host else None


def _manifest_to_dict(manifest: ManifestInfo | None) -> dict[str, Any]:
    if manifest is None:
        return {}
    return {
        "package_name": manifest.package_name,
        "version_name": manifest.version_name,
        "version_code": manifest.version_code,
        "long_version_code": manifest.long_version_code,
        "min_sdk": manifest.min_sdk,
        "target_sdk": manifest.target_sdk,
        "compile_sdk": manifest.compile_sdk,
        "split_name": manifest.split_name,
        "is_feature_split": manifest.is_feature_split,
        "config_for_split": manifest.config_for_split,
        "uses_splits": list(manifest.uses_splits),
        "required_split_types": list(manifest.required_split_types),
        "split_types": list(manifest.split_types),
        "debuggable": manifest.debuggable,
        "allow_backup": manifest.allow_backup,
        "uses_cleartext_traffic": manifest.uses_cleartext_traffic,
        "has_code": manifest.has_code,
        "extract_native_libs": manifest.extract_native_libs,
        "request_legacy_external_storage": manifest.request_legacy_external_storage,
        "permissions": [asdict(p) for p in manifest.permissions],
        "components": [asdict(c) for c in manifest.components],
        "queries_packages": list(manifest.queries_packages),
        "meta_data": [[k, v] for k, v in manifest.meta_data],
    }


def _nsc_to_dict(nsc: NetworkSecurityConfigInfo | None) -> dict[str, Any] | None:
    if nsc is None:
        return None
    return asdict(nsc)


def _manifest_loc(member_sha256: str, tag: str, index: int = 0) -> str:
    return ManifestLocation(
        member_sha256=member_sha256,
        path=(
            ManifestElement(None, "manifest", 0),
            ManifestElement(None, tag, index),
        ),
    ).format()


def _dedupe_findings(
    findings: list[dict[str, Any]], limit: int
) -> tuple[list[dict[str, Any]], bool]:
    seen: set[tuple[str, str, str]] = set()
    selected: list[dict[str, Any]] = []
    truncated = False
    for item in findings:
        key = (item["rule_id"], item["location"], item["observed_value"])
        if key in seen:
            continue
        seen.add(key)
        if len(selected) >= limit:
            truncated = True
            break
        selected.append(item)
    return selected, truncated


def _compute_permission_usage(
    manifest: ManifestInfo | None, findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if manifest is None:
        return []
    used_categories: dict[str, list[str]] = {}
    for finding in findings:
        if finding["evidence_tier"] == "E1":
            for dc in finding["data_categories"]:
                used_categories.setdefault(dc, [])
                if finding["rule_id"] not in used_categories[dc]:
                    used_categories[dc].append(finding["rule_id"])
    rows: list[dict[str, Any]] = []
    seen_perms: set[str] = set()
    for perm in manifest.permissions:
        if perm.name in seen_perms:
            continue
        seen_perms.add(perm.name)
        hints = _PERMISSION_API_HINTS.get(perm.name, ())
        matched_rules: list[str] = []
        for cat in hints:
            for rid in used_categories.get(cat, ()):
                if rid not in matched_rules:
                    matched_rules.append(rid)
        rows.append(
            {
                "permission": perm.name,
                "max_sdk_version": perm.max_sdk_version,
                "evidence_status": (
                    "api_reference_found"
                    if matched_rules
                    else ("declared_only" if hints else "not_mapped")
                ),
                "matched_rules": sorted(matched_rules)[:10],
            }
        )
    return rows


def extract_apk_analysis(
    apk_path: Path,
    *,
    member_sha256: str,
    member_name: str,
    pack: KnowledgePackV2 | None = None,
    max_findings: int = _MAX_FINDINGS_PER_MEMBER,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Analyze one APK member completely and return (member_report, stored_observations)."""
    kb = pack or load_pack_v2()
    warnings: list[str] = []
    observations: list[ObservationV2] = []
    manifest: ManifestInfo | None = None
    nsc_info: NetworkSecurityConfigInfo | None = None
    all_domains: set[str] = set()
    dex_names: list[str] = []
    parsed_dex_names: list[str] = []
    total_methods = 0
    total_callsites = 0
    total_field_refs = 0
    total_strings = 0
    dex_versions: set[str] = set()

    with zipfile.ZipFile(apk_path, "r") as archive:
        names = archive.namelist()
        if "AndroidManifest.xml" in names:
            try:
                manifest = parse_manifest(archive.read("AndroidManifest.xml"))
            except (ValueError, zipfile.BadZipFile, OSError) as exc:
                warnings.append(f"AndroidManifest.xml: {type(exc).__name__}: {exc}")
        else:
            warnings.append("AndroidManifest.xml missing")

        # Network Security Config candidates (XML files under res/xml/)
        for name in sorted(names):
            if (
                name.startswith("res/xml/")
                and name.endswith(".xml")
                and archive.getinfo(name).file_size <= 512 * 1024
            ):
                try:
                    candidate = parse_network_security_config(archive.read(name), name)
                except (OSError, zipfile.BadZipFile):
                    candidate = None
                if candidate is not None:
                    nsc_info = candidate
                    break

        # Manifest observations (permissions & security flags)
        if manifest is not None:
            for idx, perm in enumerate(manifest.permissions):
                observations.append(
                    ObservationV2(
                        kind="permission",
                        value=perm.name,
                        evidence_tier="E0",
                        location=_manifest_loc(member_sha256, "uses-permission", idx),
                    )
                )
            flags_to_emit = [
                ("debuggable", bool(manifest.debuggable)),
                ("allow_backup", manifest.allow_backup is True),
                ("uses_cleartext_traffic", manifest.uses_cleartext_traffic is True),
                (
                    "request_legacy_external_storage",
                    manifest.request_legacy_external_storage is True,
                ),
                (
                    "has_boot_receiver",
                    any(
                        c.kind == "receiver"
                        and bool(set(c.intent_actions) & _BOOT_ACTIONS)
                        for c in manifest.components
                    ),
                ),
                (
                    "has_unprotected_exported_component",
                    any(
                        c.kind in ("service", "receiver", "provider")
                        and c.exported is True
                        and not c.permission
                        for c in manifest.components
                    ),
                ),
            ]
            for flag_name, active in flags_to_emit:
                if active:
                    observations.append(
                        ObservationV2(
                            kind="manifest_flag",
                            value=flag_name,
                            evidence_tier="E0",
                            location=_manifest_loc(member_sha256, "application", 0),
                        )
                    )
        if nsc_info is not None:
            nsc_loc = ResourceLocation(
                member_sha256=member_sha256,
                path=nsc_info.source_path,
                key="network-security-config",
            ).format()
            if nsc_info.trusts_user_certs:
                observations.append(
                    ObservationV2(
                        kind="manifest_flag",
                        value="nsc_trusts_user_certs",
                        evidence_tier="E0",
                        location=nsc_loc,
                    )
                )
            if nsc_info.cleartext_permitted is True:
                observations.append(
                    ObservationV2(
                        kind="manifest_flag",
                        value="nsc_cleartext_permitted",
                        evidence_tier="E0",
                        location=nsc_loc,
                    )
                )
            for dom in (*nsc_info.pinned_domains, *nsc_info.cleartext_domains):
                norm = normalize_domain(dom)
                if norm:
                    all_domains.add(norm)

        # Signature inspection (v1/v2/v3 + apksigner when present)
        sig_report = inspect_apk_signatures(apk_path, archive)

        # Native ELF libraries, frameworks, and textual assets
        native_inv = scan_native_and_assets(archive)
        for lib in native_inv.libraries:
            for sym in (*lib.jni_exports, *lib.notable_imports):
                observations.append(
                    ObservationV2(
                        kind="native_symbol",
                        value=sym,
                        evidence_tier="E1",
                        location=NativeLocation(
                            member_sha256=member_sha256,
                            elf_sha256=lib.sha256,
                            path=lib.path,
                            byte_offset=0,
                            symbol=sym,
                        ).format(),
                    )
                )
            for marker in lib.markers:
                observations.append(
                    ObservationV2(
                        kind="native_string",
                        value=marker,
                        evidence_tier="E0",
                        location=NativeLocation(
                            member_sha256=member_sha256,
                            elf_sha256=lib.sha256,
                            path=lib.path,
                            byte_offset=0,
                        ).format(),
                    )
                )
            for raw_url in lib.urls:
                dom = _url_domain(raw_url)
                if dom:
                    all_domains.add(dom)
                    observations.append(
                        ObservationV2(
                            kind="domain",
                            value=dom,
                            evidence_tier="E0",
                            location=NativeLocation(
                                member_sha256=member_sha256,
                                elf_sha256=lib.sha256,
                                path=lib.path,
                                byte_offset=0,
                            ).format(),
                        )
                    )
        for asset_url in native_inv.asset_urls:
            dom = _url_domain(asset_url)
            if dom:
                all_domains.add(dom)
                observations.append(
                    ObservationV2(
                        kind="domain",
                        value=dom,
                        evidence_tier="E0",
                        location=ArchiveLocation(
                            member_sha256=member_sha256, path="assets/*"
                        ).format(),
                    )
                )

        # resources.arsc URLs
        if "resources.arsc" in names:
            arsc_info = archive.getinfo("resources.arsc")
            if arsc_info.file_size <= 64 * 1024 * 1024:
                try:
                    for url in extract_arsc_urls(archive.read(arsc_info)):
                        dom = _url_domain(url)
                        if dom:
                            all_domains.add(dom)
                            observations.append(
                                ObservationV2(
                                    kind="domain",
                                    value=dom,
                                    evidence_tier="E0",
                                    location=ResourceLocation(
                                        member_sha256=member_sha256,
                                        path="resources.arsc",
                                        key="string_pool",
                                    ).format(),
                                )
                            )
                except (OSError, zipfile.BadZipFile):
                    pass

        # Streaming per-DEX binary analysis (no global break across DEX files)
        dex_entries = sorted(
            (n for n in names if re.fullmatch(r"classes\d*\.dex", n)),
            key=lambda n: 0 if n == "classes.dex" else int(n[7:-4]),
        )
        dex_names = dex_entries[:]
        if len(dex_entries) > _MAX_DEX_FILES:
            warnings.append(
                f"DEX count cap reached: scanning {_MAX_DEX_FILES} of {len(dex_entries)}"
            )
        seen_domain_obs: set[str] = set()
        seen_class_prefixes: set[str] = set()
        seen_string_obs: set[str] = set()

        for dex_name in dex_entries[:_MAX_DEX_FILES]:
            try:
                raw_dex = archive.read(dex_name)
            except (OSError, zipfile.BadZipFile) as exc:
                warnings.append(f"{dex_name}: {type(exc).__name__}: {exc}")
                continue
            scan = scan_dex(
                raw_dex,
                dex_name,
                emit_call_filter=set(kb.all_method_signatures),
                emit_field_filter=set(kb.all_field_signatures),
            )
            stats = scan.stats
            total_methods += stats.methods_count
            total_callsites += stats.callsites_count
            total_field_refs += stats.field_refs_count
            total_strings += stats.strings_count
            dex_versions.add(stats.dex_version)
            if stats.complete:
                parsed_dex_names.append(dex_name)
            elif stats.warning:
                warnings.append(stats.warning)

            # Classes (emit exact class matches and unique namespace prefix representatives)
            for cls_desc in scan.classes:
                if not (cls_desc.startswith("L") and cls_desc.endswith(";")):
                    continue
                cls_java = cls_desc[1:-1].replace("/", ".").replace("$", ".")
                if cls_java in kb.exact_class_rules:
                    observations.append(
                        ObservationV2(
                            kind="class",
                            value=cls_java,
                            evidence_tier="E1",
                            location=f"{member_sha256}!{dex_name}:class:{cls_java}",
                        )
                    )
                for prefix, _r in kb.class_prefix_rules:
                    if prefix not in seen_class_prefixes and cls_java.startswith(
                        prefix
                    ):
                        seen_class_prefixes.add(prefix)
                        observations.append(
                            ObservationV2(
                                kind="class",
                                value=cls_java,
                                evidence_tier="E1",
                                location=f"{member_sha256}!{dex_name}:class:{cls_java}",
                            )
                        )

            # Exact matched method calls with resolved constant arguments
            for call in scan.calls:
                loc = DexLocation(
                    member_sha256=member_sha256,
                    dex_sha256=call.dex_sha256,
                    dex_name=call.dex_name,
                    method=f"{call.owner_class}->{call.owner_method}{call.owner_descriptor}",
                    offset=call.offset_code_units,
                    offset_unit="code_unit",
                ).format()
                observations.append(
                    ObservationV2(
                        kind="method",
                        value=call.target_signature,
                        evidence_tier="E1",
                        location=loc,
                        args=call.resolved_args,
                    )
                )

            # Field references
            for fref in scan.field_refs:
                loc = DexLocation(
                    member_sha256=member_sha256,
                    dex_sha256=fref.dex_sha256,
                    dex_name=fref.dex_name,
                    method=f"{fref.owner_class}->{fref.owner_method}{fref.owner_descriptor}",
                    offset=fref.offset_code_units,
                    offset_unit="code_unit",
                ).format()
                observations.append(
                    ObservationV2(
                        kind="field",
                        value=fref.target_signature,
                        evidence_tier="E1",
                        location=loc,
                    )
                )

            # Strings -> literal rule matches + URLs/domains
            for string_id, value in scan.strings:
                if value in kb.string_rules and value not in seen_string_obs:
                    seen_string_obs.add(value)
                    observations.append(
                        ObservationV2(
                            kind="string",
                            value=value,
                            evidence_tier="E0",
                            location=f"{member_sha256}!{dex_name}:string_id[{string_id}]",
                        )
                    )
                if "http" in value.lower() and ("://" in value):
                    for url_match in _URL_IN_STR_RE.findall(value):
                        dom = _url_domain(url_match)
                        if dom:
                            all_domains.add(dom)
                            if dom not in seen_domain_obs:
                                seen_domain_obs.add(dom)
                                observations.append(
                                    ObservationV2(
                                        kind="domain",
                                        value=dom,
                                        evidence_tier="E0",
                                        location=f"{member_sha256}!{dex_name}:string_id[{string_id}]",
                                    )
                                )

    raw_findings = [f.to_dict() for f in evaluate_v2(kb, observations)]
    findings, findings_truncated = _dedupe_findings(raw_findings, max_findings)
    if findings_truncated:
        warnings.append(f"findings capped at {max_findings} unique matches")

    sdks = sorted(
        {
            f["rule_id"]
            for f in findings
            if f["rule_id"].startswith("sdk.")
            and f["category_id"] in ("analytics", "ads", "trackers", "telemetry")
        }
    )
    permission_usage = _compute_permission_usage(manifest, findings)
    status = "partial" if warnings else "complete"

    member_report: dict[str, Any] = {
        "sha256": member_sha256,
        "member_name": member_name,
        "package_name": manifest.package_name if manifest else None,
        "version_name": manifest.version_name if manifest else None,
        "version_code": manifest.long_version_code if manifest else None,
        "status": status,
        "manifest": _manifest_to_dict(manifest),
        "network_security_config": _nsc_to_dict(nsc_info),
        "signature": {
            "state": sig_report.verification.state,
            "current_signer_sha256s": list(
                sig_report.verification.current_signer_sha256s
            ),
            "certificate_sha256s": list(sig_report.verification.certificate_sha256s),
            "schemes": list(sig_report.detected_schemes),
            "verifier_name": sig_report.verification.verifier_name,
            "verifier_version": sig_report.verification.verifier_version,
            "diagnostics": list(sig_report.verification.diagnostics),
            "certificates": [asdict(cert) for cert in sig_report.certificates],
        },
        "native": {
            "frameworks": list(native_inv.frameworks),
            "abis": list(native_inv.abis),
            "libraries": [asdict(lib) for lib in native_inv.libraries],
            "asset_urls": list(native_inv.asset_urls),
        },
        "domains": sorted(all_domains)[:500],
        "sdks": sdks,
        "permission_usage": permission_usage,
        "coverage": {
            "dex_files": len(dex_names),
            "parsed_dex_files": len(parsed_dex_names),
            "dex_versions": sorted(dex_versions),
            "methods": total_methods,
            "callsites": total_callsites,
            "field_references": total_field_refs,
            "strings": total_strings,
            "findings_truncated": findings_truncated,
            "warnings": warnings,
            "limits": {"max_dex_files": _MAX_DEX_FILES, "max_findings": max_findings},
        },
        "findings": findings,
    }
    stored_obs = [obs.to_dict() for obs in observations[:_MAX_OBS_PER_MEMBER]]
    return member_report, stored_obs


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()
