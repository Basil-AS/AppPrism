"""Tests for RunsStore, KB re-evaluation, JobRunner, BuildStore sync, diff, and exporters."""

from __future__ import annotations

import json
import time
import zipfile
from pathlib import Path

from appprism.analyzers.static_engine import EXTRACTOR_NAME, EXTRACTOR_VERSION
from appprism.build_store import BuildStore
from appprism.diff import diff_runs
from appprism.exporter import export_run
from appprism.importer import Catalog
from appprism.job_runner import JobRunner
from appprism.knowledge.v2 import load_pack_v2
from appprism.models import SourceRecord
from appprism.runs_store import RunsStore
from appprism.worker import analysis_config_sha256


def _write_apk(path: Path, asset_text: str) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"stub manifest")
        zf.writestr("assets/endpoints.txt", asset_text.encode("utf-8"))


def _synthetic_run_doc(
    sha: str,
    *,
    pkg: str,
    ver: str,
    vc: int,
    domains: list[str],
    findings: list[dict],
    obs: list[dict],
):
    pack = load_pack_v2()
    return {
        "schema_version": 2,
        "config_sha256": analysis_config_sha256(),
        "artifact_sha256": sha,
        "extractor": {"name": EXTRACTOR_NAME, "version": EXTRACTOR_VERSION},
        "knowledge": {"version": pack.version, "sha256": pack.canonical_sha256},
        "status": "completed",
        "coverage": {"finding_limit": 5000, "findings_truncated": False},
        "members": [
            {
                "sha256": sha,
                "member_name": "base.apk",
                "package_name": pkg,
                "version_name": ver,
                "version_code": vc,
                "status": "complete",
                "manifest": {
                    "package_name": pkg,
                    "version_name": ver,
                    "long_version_code": vc,
                    "min_sdk": 24,
                    "target_sdk": 35,
                    "debuggable": False,
                    "allow_backup": True,
                    "uses_cleartext_traffic": False,
                    "permissions": [
                        {"name": "android.permission.INTERNET", "max_sdk_version": None}
                    ],
                },
                "network_security_config": None,
                "signature": {
                    "state": "unsigned",
                    "current_signer_sha256s": [],
                    "certificate_sha256s": [],
                    "schemes": [],
                    "diagnostics": [],
                },
                "native": {
                    "frameworks": [],
                    "abis": [],
                    "libraries": [],
                    "asset_urls": [],
                },
                "domains": domains,
                "sdks": ["sdk.appsflyer"]
                if any("appsflyer" in f["rule_id"] for f in findings)
                else [],
                "permission_usage": [],
                "coverage": {
                    "dex_files": 0,
                    "parsed_dex_files": 0,
                    "warnings": [],
                    "limits": {},
                },
                "findings": findings,
            }
        ],
        "observations": {sha: obs},
    }


def test_runs_store_reevaluate_chain_and_multilevel_delete(tmp_path):
    catalog = Catalog(tmp_path / "data")
    runs = RunsStore(catalog.database_path)
    apk = tmp_path / "sample.apk"
    _write_apk(apk, "https://app.adjust.com/event")
    imported = catalog.import_artifact(apk, SourceRecord(source="local"))
    sha = imported.sha256

    doc = _synthetic_run_doc(
        sha,
        pkg="com.example.chain",
        ver="1.0",
        vc=1,
        domains=["app.adjust.com"],
        findings=[],
        obs=[
            {
                "kind": "domain",
                "value": "app.adjust.com",
                "evidence_tier": "E0",
                "location": f"{sha}!assets/endpoints.txt",
            }
        ],
    )
    run1 = runs.save_run(
        sha, doc, isolation_backend="docker", isolation_level="container"
    )
    assert run1["has_observations"] is True
    assert run1["finding_count"] == 0

    # Instant KB-only re-evaluation produces child run with Adjust match!
    run2 = runs.reevaluate_run(run1["id"])
    assert run2["parent_run_id"] == run1["id"]
    assert run2["isolation_backend"] == "kb-reeval"
    assert run2["finding_count"] >= 1
    assert any(
        f["rule_id"] == "domain.adjust_app"
        for f in run2["document"]["members"][0]["findings"]
    )

    # Third-level chain to verify arbitrary-depth delete_artifact
    run3 = runs.reevaluate_run(run2["id"])
    assert run3["parent_run_id"] == run2["id"]
    assert catalog.delete_artifact(sha) is True
    assert runs.get_run(run1["id"]) is None
    assert runs.get_run(run2["id"]) is None
    assert runs.get_run(run3["id"]) is None


def test_job_runner_idempotency_recovery_and_build_store_sync(tmp_path):
    catalog = Catalog(tmp_path / "data")
    runs = RunsStore(catalog.database_path)
    builds = BuildStore(catalog.database_path)
    apk = tmp_path / "app.apk"
    _write_apk(apk, "https://app.adjust.com/event")
    imported = catalog.import_artifact(apk, SourceRecord(source="local"))

    # Simulate crashed leftover job before JobRunner starts
    stale, _ = runs.create_job(imported.sha256)
    runs.update_job(stale["id"], status="running")

    runner = JobRunner(catalog, runs, builds)
    try:
        recovered = runs.get_job(stale["id"])
        assert recovered is not None and recovered["status"] == "failed"
        assert "restart" in (recovered["reason"] or "")

        job1, created1 = runner.enqueue(imported.sha256, idempotency_key="idem-1")
        job2, created2 = runner.enqueue(imported.sha256, idempotency_key="idem-1")
        assert created1 is True
        assert created2 is False
        assert job1["id"] == job2["id"]

        deadline = time.monotonic() + 30
        final = None
        while time.monotonic() < deadline:
            cur = runs.get_job(job1["id"])
            if cur and cur["status"] in (
                "completed",
                "partial",
                "failed",
                "unavailable",
                "cancelled",
            ):
                final = cur
                break
            time.sleep(0.1)
        assert final is not None
        assert final["status"] in ("completed", "partial"), final["reason"]
        assert final["run_id"] is not None

        # Verify BuildStore was actually populated!
        build_items = builds.list_builds()
        assert len(build_items) >= 1
        assert builds.get_candidate(build_items[0]["id"]) is not None
    finally:
        runner.shutdown()


def test_diff_runs_and_exporters_escape_untrusted_strings():
    sha1 = "a" * 64
    sha2 = "b" * 64
    xss = "<script>alert(1)</script>"
    base_doc = _synthetic_run_doc(
        sha1,
        pkg="com.example.diff",
        ver="1.0",
        vc=1,
        domains=["app.adjust.com"],
        findings=[
            {
                "rule_id": "domain.adjust_app",
                "category_id": "trackers",
                "claim": f"Adjust endpoint {xss}",
                "observed_value": "app.adjust.com",
                "evidence_tier": "E0",
                "confidence": "medium",
                "status": "candidate",
                "version_status": "not_versioned",
                "source_ids": ["exodus-trackers"],
                "data_categories": ["analytics_events"],
                "location": f"{sha1}!classes.dex:string_id[1]",
                "android_api_min": None,
                "limitations": "Static string only",
            }
        ],
        obs=[],
    )
    target_doc = _synthetic_run_doc(
        sha2,
        pkg="com.example.diff",
        ver="2.0",
        vc=2,
        domains=["app.adjust.com", "api.mixpanel.com"],
        findings=[
            *base_doc["members"][0]["findings"],
            {
                "rule_id": "domain.mixpanel",
                "category_id": "analytics",
                "claim": "Mixpanel endpoint",
                "observed_value": "api.mixpanel.com",
                "evidence_tier": "E0",
                "confidence": "medium",
                "status": "candidate",
                "version_status": "not_versioned",
                "source_ids": ["exodus-trackers"],
                "data_categories": ["analytics_events"],
                "location": f"{sha2}!classes.dex:string_id[9]",
                "android_api_min": None,
                "limitations": "Static string only",
            },
        ],
        obs=[],
    )
    target_doc["members"][0]["manifest"]["permissions"].append(
        {"name": "android.permission.ACCESS_FINE_LOCATION", "max_sdk_version": None}
    )
    base_run = {
        "id": "run-1",
        "artifact_sha256": sha1,
        "package_name": "com.example.diff",
        "version_name": "1.0",
        "version_code": "1",
        "signature_state": "unsigned",
        "extractor_version": "2.0.0",
        "knowledge_version": "2.0.0",
        "knowledge_sha256": "c" * 64,
        "isolation_backend": "docker",
        "isolation_level": "container",
        "status": "completed",
        "finding_count": 1,
        "category_counts": {"trackers": 1},
        "created_at": "2026-12-29T00:00:00+00:00",
        "document": base_doc,
    }
    target_run = {
        **base_run,
        "id": "run-2",
        "artifact_sha256": sha2,
        "version_name": "2.0",
        "version_code": "2",
        "knowledge_sha256": "d" * 64,
        "finding_count": 2,
        "document": target_doc,
    }
    diff = diff_runs(base_run, target_run)
    assert diff["scope_changed"] is False
    assert diff["toolchain_changed"] is True
    assert diff["permissions"]["added"] == ["android.permission.ACCESS_FINE_LOCATION"]
    assert diff["domains"]["added"] == ["api.mixpanel.com"]
    assert [f["rule_id"] for f in diff["findings"]["added"]] == ["domain.mixpanel"]
    assert diff["findings"]["unchanged_count"] == 1

    # Exporters
    j_bytes, j_type, _ = export_run(base_run, "json")
    assert "application/json" in j_type
    assert json.loads(j_bytes)["run_id"] == "run-1"

    s_bytes, s_type, _ = export_run(target_run, "sarif")
    assert "sarif" in s_type
    sarif = json.loads(s_bytes)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2

    m_bytes, m_type, _ = export_run(target_run, "markdown")
    assert "text/markdown" in m_type
    assert "api.mixpanel.com" in m_bytes.decode("utf-8")

    h_bytes, h_type, _ = export_run(base_run, "html")
    assert "text/html" in h_type
    html_text = h_bytes.decode("utf-8")
    assert xss not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "https://" not in html_text
    assert "http://" not in html_text
