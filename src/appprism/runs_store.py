"""Immutable analysis run storage, gzipped observation snapshots, and job CRUD."""

from __future__ import annotations

import gzip
import hashlib
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from appprism.analyzers.static_engine import (
    _PERMISSION_API_HINTS,
    EXTRACTOR_NAME,
    EXTRACTOR_VERSION,
    _dedupe_findings,
)
from appprism.db import initialize, query, read_snapshot, transaction
from appprism.knowledge.v2 import (
    KnowledgePackV2,
    ObservationV2,
    evaluate_v2,
    load_pack_v2,
)

_MAX_FINDINGS = 5000


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _primary_member(document: dict[str, Any]) -> dict[str, Any]:
    members = document.get("members") or []
    if not members:
        return {}
    for member in members:
        manifest = member.get("manifest") or {}
        if not manifest.get("split_name"):
            return member
    return members[0]


def _summarize_document(document: dict[str, Any]) -> dict[str, Any]:
    primary = _primary_member(document)
    manifest = primary.get("manifest") or {}
    sig = primary.get("signature") or {}
    counts: Counter[str] = Counter()
    total_findings = 0
    for member in document.get("members") or []:
        for finding in member.get("findings") or []:
            total_findings += 1
            cat = finding.get("category_id")
            if isinstance(cat, str) and cat:
                counts[cat] += 1
    version_code = primary.get("version_code")
    if version_code is None:
        version_code = manifest.get("long_version_code", manifest.get("version_code"))
    return {
        "package_name": primary.get("package_name") or manifest.get("package_name"),
        "version_name": primary.get("version_name") or manifest.get("version_name"),
        "version_code": str(version_code) if version_code is not None else None,
        "signature_state": sig.get("state"),
        "finding_count": total_findings,
        "category_counts": dict(sorted(counts.items())),
    }


def _recompute_permission_usage(
    manifest_dict: dict[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    raw_perms = manifest_dict.get("permissions") or []
    if not raw_perms:
        return []
    used_categories: dict[str, list[str]] = {}
    for finding in findings:
        if finding.get("evidence_tier") == "E1":
            for dc in finding.get("data_categories") or []:
                used_categories.setdefault(dc, [])
                if finding["rule_id"] not in used_categories[dc]:
                    used_categories[dc].append(finding["rule_id"])
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for perm in raw_perms:
        if not isinstance(perm, dict):
            continue
        name = perm.get("name")
        if not isinstance(name, str) or name in seen:
            continue
        seen.add(name)
        hints = _PERMISSION_API_HINTS.get(name, ())
        matched: list[str] = []
        for cat in hints:
            for rid in used_categories.get(cat, ()):
                if rid not in matched:
                    matched.append(rid)
        rows.append(
            {
                "permission": name,
                "max_sdk_version": perm.get("max_sdk_version"),
                "evidence_status": (
                    "api_reference_found"
                    if matched
                    else ("declared_only" if hints else "not_mapped")
                ),
                "matched_rules": sorted(matched)[:10],
            }
        )
    return rows


def _config_digest_for_pack(pack: KnowledgePackV2) -> str:
    config = {
        "schema_version": 2,
        "extractor": {"name": EXTRACTOR_NAME, "version": EXTRACTOR_VERSION},
        "knowledge_sha256": pack.canonical_sha256,
        "max_findings": _MAX_FINDINGS,
    }
    return hashlib.sha256(_canonical_json(config).encode("utf-8")).hexdigest()


def _row_to_run_summary(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "artifact_sha256": row["artifact_sha256"],
        "parent_run_id": row["parent_run_id"],
        "config_sha256": row["config_sha256"],
        "extractor_name": row["extractor_name"],
        "extractor_version": row["extractor_version"],
        "knowledge_version": row["knowledge_version"],
        "knowledge_sha256": row["knowledge_sha256"],
        "isolation_backend": row["isolation_backend"],
        "isolation_level": row["isolation_level"],
        "status": row["status"],
        "package_name": row["package_name"],
        "version_name": row["version_name"],
        "version_code": row["version_code"],
        "signature_state": row["signature_state"],
        "finding_count": int(row["finding_count"]),
        "category_counts": json.loads(row["category_counts"]),
        "created_at": row["created_at"],
    }


def _row_to_job(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "artifact_sha256": row["artifact_sha256"],
        "idempotency_key": row["idempotency_key"],
        "status": row["status"],
        "run_id": row["run_id"],
        "reason": row["reason"],
        "require_container": bool(row["require_container"]),
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
    }


_RUN_SUMMARY_COLS = """
    id, artifact_sha256, parent_run_id, config_sha256,
    extractor_name, extractor_version, knowledge_version, knowledge_sha256,
    isolation_backend, isolation_level, status,
    package_name, version_name, version_code, signature_state,
    finding_count, category_counts, created_at
"""


class RunsStore:
    """Persist immutable analysis runs, observations, and background job states."""

    def __init__(self, database_path: Path):
        self.database_path = database_path
        initialize(database_path)

    def save_run(
        self,
        artifact_sha256: str,
        document: dict[str, Any],
        *,
        isolation_backend: str,
        isolation_level: str,
        parent_run_id: str | None = None,
        observations_override: dict[str, list[dict[str, Any]]] | None = None,
    ) -> dict[str, Any]:
        run_id = str(uuid4())
        created_at = _now_iso()

        clean_doc = dict(document)
        raw_obs = (
            observations_override
            if observations_override is not None
            else clean_doc.pop("observations", None)
        )
        clean_doc.pop("observations", None)

        summary = _summarize_document(clean_doc)
        extractor = clean_doc.get("extractor") or {}
        knowledge = clean_doc.get("knowledge") or {}
        status = clean_doc.get("status", "failed")
        if status not in ("completed", "partial", "failed"):
            raise ValueError(f"unsupported run status: {status}")

        doc_json = _canonical_json(clean_doc)
        obs_blob: tuple[bytes, str, int] | None = None
        if isinstance(raw_obs, dict) and any(raw_obs.values()):
            obs_bytes = _canonical_json(raw_obs).encode("utf-8")
            obs_gz = gzip.compress(obs_bytes, compresslevel=6, mtime=0)
            obs_blob = (
                obs_gz,
                hashlib.sha256(obs_bytes).hexdigest(),
                len(obs_bytes),
            )

        with transaction(self.database_path) as connection:
            connection.execute(
                """INSERT INTO analysis_runs (
                       id, artifact_sha256, parent_run_id, config_sha256,
                       extractor_name, extractor_version,
                       knowledge_version, knowledge_sha256,
                       isolation_backend, isolation_level, status,
                       package_name, version_name, version_code, signature_state,
                       finding_count, category_counts, created_at, document
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    run_id,
                    artifact_sha256,
                    parent_run_id,
                    str(clean_doc.get("config_sha256", "")),
                    str(extractor.get("name", EXTRACTOR_NAME)),
                    str(extractor.get("version", EXTRACTOR_VERSION)),
                    str(knowledge.get("version", "unknown")),
                    str(knowledge.get("sha256", "")),
                    isolation_backend,
                    isolation_level,
                    status,
                    summary["package_name"],
                    summary["version_name"],
                    summary["version_code"],
                    summary["signature_state"],
                    summary["finding_count"],
                    _canonical_json(summary["category_counts"]),
                    created_at,
                    doc_json,
                ),
            )
            if obs_blob is not None:
                connection.execute(
                    """INSERT INTO analysis_observations
                           (run_id, payload_gzip, payload_sha256, byte_size)
                       VALUES (?, ?, ?, ?)""",
                    (run_id, obs_blob[0], obs_blob[1], obs_blob[2]),
                )

        return {
            "id": run_id,
            "artifact_sha256": artifact_sha256,
            "parent_run_id": parent_run_id,
            "config_sha256": str(clean_doc.get("config_sha256", "")),
            "extractor_name": str(extractor.get("name", EXTRACTOR_NAME)),
            "extractor_version": str(extractor.get("version", EXTRACTOR_VERSION)),
            "knowledge_version": str(knowledge.get("version", "unknown")),
            "knowledge_sha256": str(knowledge.get("sha256", "")),
            "isolation_backend": isolation_backend,
            "isolation_level": isolation_level,
            "status": status,
            **summary,
            "created_at": created_at,
            "has_observations": obs_blob is not None,
            "document": clean_doc,
        }

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with read_snapshot(self.database_path) as connection:
            row = connection.execute(
                f"""SELECT {_RUN_SUMMARY_COLS}, document,
                           EXISTS(SELECT 1 FROM analysis_observations o WHERE o.run_id = analysis_runs.id) AS has_observations
                    FROM analysis_runs WHERE id = ?""",
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        out = _row_to_run_summary(row)
        out["has_observations"] = bool(row["has_observations"])
        out["document"] = json.loads(row["document"])
        return out

    def load_observations(self, run_id: str) -> dict[str, list[dict[str, Any]]] | None:
        rows = query(
            self.database_path,
            "SELECT payload_gzip, payload_sha256 FROM analysis_observations WHERE run_id = ?",
            (run_id,),
        )
        if not rows:
            return None
        raw = gzip.decompress(rows[0]["payload_gzip"])
        if hashlib.sha256(raw).hexdigest() != rows[0]["payload_sha256"]:
            raise ValueError("stored observation snapshot failed SHA-256 verification")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise TypeError("stored observations payload is malformed")
        return data

    def list_runs(
        self, artifact_sha256: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        if artifact_sha256 is not None:
            rows = query(
                self.database_path,
                f"""SELECT {_RUN_SUMMARY_COLS},
                           EXISTS(SELECT 1 FROM analysis_observations o WHERE o.run_id = analysis_runs.id) AS has_observations
                    FROM analysis_runs
                    WHERE artifact_sha256 = ?
                    ORDER BY created_at DESC, id DESC
                    LIMIT ?""",
                (artifact_sha256, safe_limit),
            )
        else:
            rows = query(
                self.database_path,
                f"""SELECT {_RUN_SUMMARY_COLS},
                           EXISTS(SELECT 1 FROM analysis_observations o WHERE o.run_id = analysis_runs.id) AS has_observations
                    FROM analysis_runs
                    ORDER BY created_at DESC, id DESC
                    LIMIT ?""",
                (safe_limit,),
            )
        items: list[dict[str, Any]] = []
        for row in rows:
            item = _row_to_run_summary(row)
            item["has_observations"] = bool(row["has_observations"])
            items.append(item)
        return items

    def latest_run_summary_by_artifact(self) -> dict[str, dict[str, Any]]:
        rows = query(
            self.database_path,
            f"""SELECT {_RUN_SUMMARY_COLS}
                FROM analysis_runs r
                WHERE r.id = (
                    SELECT r2.id FROM analysis_runs r2
                    WHERE r2.artifact_sha256 = r.artifact_sha256
                    ORDER BY r2.created_at DESC, r2.id DESC
                    LIMIT 1
                )""",
        )
        return {row["artifact_sha256"]: _row_to_run_summary(row) for row in rows}

    def reevaluate_run(
        self, run_id: str, *, pack: KnowledgePackV2 | None = None
    ) -> dict[str, Any]:
        """Re-evaluate stored observations against KB v2 without re-parsing APKs."""
        parent = self.get_run(run_id)
        if parent is None:
            raise KeyError(run_id)
        obs_by_member = self.load_observations(run_id)
        if not obs_by_member:
            raise ValueError("run has no stored observations for re-evaluation")

        kb = pack or load_pack_v2()
        base_doc = parent["document"]
        new_members: list[dict[str, Any]] = []
        remaining = _MAX_FINDINGS
        truncated_any = False
        for member in base_doc.get("members") or []:
            digest = member["sha256"]
            raw_list = obs_by_member.get(digest) or []
            typed_obs = [ObservationV2.from_dict(item) for item in raw_list]
            raw_findings = [f.to_dict() for f in evaluate_v2(kb, typed_obs)]
            findings, truncated = _dedupe_findings(raw_findings, max(1, remaining))
            if remaining <= 0 and raw_findings:
                findings = []
                truncated = True
            else:
                remaining = max(0, remaining - len(findings))
            truncated_any |= truncated
            sdks = sorted(
                {
                    f["rule_id"]
                    for f in findings
                    if f["rule_id"].startswith("sdk.")
                    and f["category_id"]
                    in ("analytics", "ads", "trackers", "telemetry")
                }
            )
            perm_usage = _recompute_permission_usage(
                member.get("manifest") or {}, findings
            )
            updated_member = dict(member)
            updated_coverage = dict(member.get("coverage") or {})
            updated_coverage["findings_truncated"] = truncated
            updated_member["coverage"] = updated_coverage
            updated_member["findings"] = findings
            updated_member["sdks"] = sdks
            updated_member["permission_usage"] = perm_usage
            new_members.append(updated_member)

        partial = truncated_any or any(
            m.get("status") == "partial" for m in new_members
        )
        new_doc: dict[str, Any] = {
            **base_doc,
            "config_sha256": _config_digest_for_pack(kb),
            "knowledge": {"version": kb.version, "sha256": kb.canonical_sha256},
            "status": "partial" if partial else "completed",
            "coverage": {
                **(base_doc.get("coverage") or {}),
                "finding_limit": _MAX_FINDINGS,
                "findings_truncated": truncated_any,
            },
            "members": new_members,
        }
        return self.save_run(
            parent["artifact_sha256"],
            new_doc,
            isolation_backend="kb-reeval",
            isolation_level="observations_only",
            parent_run_id=run_id,
            observations_override=obs_by_member,
        )

    def create_job(
        self,
        artifact_sha256: str,
        *,
        idempotency_key: str | None = None,
        require_container: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        job_id = str(uuid4())
        created_at = _now_iso()
        with transaction(self.database_path) as connection:
            if idempotency_key:
                existing = connection.execute(
                    "SELECT * FROM analysis_jobs WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                if existing is not None:
                    return _row_to_job(existing), False
            connection.execute(
                """INSERT INTO analysis_jobs (
                       id, artifact_sha256, idempotency_key, status,
                       require_container, created_at
                   ) VALUES (?, ?, ?, 'queued', ?, ?)""",
                (
                    job_id,
                    artifact_sha256,
                    idempotency_key,
                    1 if require_container else 0,
                    created_at,
                ),
            )
            row = connection.execute(
                "SELECT * FROM analysis_jobs WHERE id = ?", (job_id,)
            ).fetchone()
        return _row_to_job(row), True

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        rows = query(
            self.database_path, "SELECT * FROM analysis_jobs WHERE id = ?", (job_id,)
        )
        return _row_to_job(rows[0]) if rows else None

    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        rows = query(
            self.database_path,
            "SELECT * FROM analysis_jobs ORDER BY created_at DESC, id DESC LIMIT ?",
            (safe_limit,),
        )
        return [_row_to_job(row) for row in rows]

    def update_job(
        self,
        job_id: str,
        *,
        status: str | None = None,
        run_id: str | None = None,
        reason: str | None = None,
        started_at: str | None = None,
        finished_at: str | None = None,
    ) -> dict[str, Any] | None:
        assignments: list[str] = []
        params: list[Any] = []
        for col, val in (
            ("status", status),
            ("run_id", run_id),
            ("reason", reason),
            ("started_at", started_at),
            ("finished_at", finished_at),
        ):
            if val is not None:
                assignments.append(f"{col} = ?")
                params.append(val)
        if not assignments:
            return self.get_job(job_id)
        params.append(job_id)
        with transaction(self.database_path) as connection:
            connection.execute(
                f"UPDATE analysis_jobs SET {', '.join(assignments)} WHERE id = ?",
                tuple(params),
            )
            row = connection.execute(
                "SELECT * FROM analysis_jobs WHERE id = ?", (job_id,)
            ).fetchone()
        return _row_to_job(row) if row is not None else None

    def recover_interrupted_jobs(self) -> int:
        finished_at = _now_iso()
        with transaction(self.database_path) as connection:
            cursor = connection.execute(
                """UPDATE analysis_jobs
                   SET status = 'failed',
                       reason = 'interrupted by process restart',
                       finished_at = ?
                   WHERE status IN ('queued', 'running')""",
                (finished_at,),
            )
            return int(cursor.rowcount)
