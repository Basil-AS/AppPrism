"""Single-worker background job runner, v2 document validator, and BuildStore sync."""

from __future__ import annotations

import json
import queue
import sys
import threading
from contextlib import ExitStack
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from appprism.analyzers.static_engine import EXTRACTOR_NAME, EXTRACTOR_VERSION
from appprism.build_store import BuildStore
from appprism.importer import Catalog
from appprism.knowledge.v2 import load_pack_v2
from appprism.models import (
    APKMember,
    APKOrigin,
    SignatureVerification,
    validate_sha256,
)
from appprism.runs_store import RunsStore
from appprism.worker import analysis_config_sha256
from appprism.worker_manifest import MAX_MEMBERS, JobManifest, ResourceLimits
from appprism.worker_result import MAX_OUTPUT_BYTES
from appprism.worker_supervisor import (
    SupervisorResult,
    supervise_v2,
    worker_readiness,
)

ANALYSIS_LIMITS = ResourceLimits(
    cpu_capacity_millicores=2000,
    memory_bytes=2 << 30,
    max_processes=128,
    wall_time_seconds=240,
    guest_storage_bytes=128 << 20,
    output_bytes=MAX_OUTPUT_BYTES,
)

_FINDING_REQUIRED_FIELDS = {
    "rule_id",
    "category_id",
    "claim",
    "observed_value",
    "evidence_tier",
    "confidence",
    "status",
    "version_status",
    "source_ids",
    "data_categories",
    "location",
    "android_api_min",
    "limitations",
}
_FINDING_OPTIONAL_FIELDS = {"resolved_args"}
_MEMBER_REQUIRED_FIELDS = {
    "sha256",
    "member_name",
    "package_name",
    "version_name",
    "version_code",
    "status",
    "manifest",
    "network_security_config",
    "signature",
    "native",
    "domains",
    "sdks",
    "permission_usage",
    "coverage",
    "findings",
}


class AnalysisExecutionError(RuntimeError):
    """Structured error carrying an HTTP-friendly status code."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def validate_v2_analysis_document(
    data: bytes, member_digests: tuple[str, ...], config_sha256: str
) -> dict[str, Any]:
    """Strictly validate a worker schema_version=2 analysis document."""
    if len(data) > MAX_OUTPUT_BYTES // 2:
        raise ValueError("analysis document exceeds its result budget")
    try:
        payload = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("worker analysis document is invalid JSON") from exc

    pack = load_pack_v2()
    expected_top = {
        "schema_version",
        "config_sha256",
        "artifact_sha256",
        "extractor",
        "knowledge",
        "status",
        "coverage",
        "members",
        "observations",
    }
    if (
        type(payload) is not dict
        or set(payload) != expected_top
        or type(payload["schema_version"]) is not int
        or payload["schema_version"] != 2
        or payload["config_sha256"] != config_sha256
        or payload["status"] not in {"completed", "partial"}
        or payload["artifact_sha256"]
        != (member_digests[0] if len(member_digests) == 1 else None)
        or payload["extractor"]
        != {"name": EXTRACTOR_NAME, "version": EXTRACTOR_VERSION}
        or type(payload["knowledge"]) is not dict
        or set(payload["knowledge"]) != {"version", "sha256"}
        or payload["knowledge"]["version"] != pack.version
        or payload["knowledge"]["sha256"] != pack.canonical_sha256
        or type(payload["coverage"]) is not dict
        or type(payload["coverage"].get("finding_limit")) is not int
        or type(payload["coverage"].get("findings_truncated")) is not bool
        or type(payload["members"]) is not list
        or len(payload["members"]) != len(member_digests)
        or type(payload["observations"]) is not dict
    ):
        raise ValueError("worker v2 analysis document header is invalid")

    expected_members = set(member_digests)
    seen_members: set[str] = set()
    for member in payload["members"]:
        if (
            type(member) is not dict
            or set(member) != _MEMBER_REQUIRED_FIELDS
            or member["sha256"] not in expected_members
            or member["sha256"] in seen_members
            or member["status"] not in {"complete", "partial"}
            or type(member["member_name"]) is not str
            or any(
                member[k] is not None and type(member[k]) is not str
                for k in ("package_name", "version_name")
            )
            or (
                member["version_code"] is not None
                and (
                    type(member["version_code"]) is not int
                    or isinstance(member["version_code"], bool)
                )
            )
            or type(member["manifest"]) is not dict
            or (
                member["network_security_config"] is not None
                and type(member["network_security_config"]) is not dict
            )
            or type(member["signature"]) is not dict
            or type(member["native"]) is not dict
            or type(member["domains"]) is not list
            or any(type(d) is not str for d in member["domains"])
            or type(member["sdks"]) is not list
            or any(type(s) is not str for s in member["sdks"])
            or type(member["permission_usage"]) is not list
            or any(type(p) is not dict for p in member["permission_usage"])
            or type(member["coverage"]) is not dict
            or type(member["findings"]) is not list
        ):
            raise ValueError("worker v2 member result is invalid")
        seen_members.add(member["sha256"])
        for finding in member["findings"]:
            if (
                type(finding) is not dict
                or not _FINDING_REQUIRED_FIELDS <= set(finding)
                or not set(finding)
                <= (_FINDING_REQUIRED_FIELDS | _FINDING_OPTIONAL_FIELDS)
                or not all(
                    type(finding[k]) is str and finding[k]
                    for k in (
                        "rule_id",
                        "category_id",
                        "claim",
                        "observed_value",
                        "evidence_tier",
                        "confidence",
                        "status",
                        "version_status",
                        "location",
                        "limitations",
                    )
                )
                or finding["evidence_tier"] not in {"E0", "E1"}
                or finding["confidence"] not in {"low", "medium", "high"}
                or finding["status"] != "candidate"
                or not finding["location"].startswith(member["sha256"] + "!")
                or type(finding["source_ids"]) is not list
                or any(type(item) is not str for item in finding["source_ids"])
                or type(finding["data_categories"]) is not list
                or any(type(item) is not str for item in finding["data_categories"])
                or (
                    finding["android_api_min"] is not None
                    and (
                        type(finding["android_api_min"]) is not int
                        or finding["android_api_min"] < 1
                    )
                )
            ):
                raise ValueError("worker v2 finding is invalid")

    if seen_members != expected_members:
        raise ValueError("worker v2 member set is incomplete")

    for obs_sha, obs_list in payload["observations"].items():
        if (
            obs_sha not in expected_members
            or type(obs_list) is not list
            or any(type(item) is not dict for item in obs_list)
        ):
            raise ValueError("worker v2 observations block is invalid")

    return payload


def _clean_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or any(ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
        return None
    return stripped


def _build_signature_record(
    sig: dict[str, Any], provenance_id: str | None
) -> SignatureVerification:
    state = sig.get("state", "unavailable")
    if state not in ("valid", "invalid", "unsigned", "unavailable"):
        state = "unavailable"
    valid_current: list[str] = []
    for digest in sig.get("current_signer_sha256s") or ():
        try:
            validate_sha256(digest)
            valid_current.append(digest)
        except ValueError:
            continue
    valid_certs: list[str] = []
    for digest in sig.get("certificate_sha256s") or ():
        try:
            validate_sha256(digest)
            valid_certs.append(digest)
        except ValueError:
            continue
    if state == "valid" and not valid_current:
        state = "unavailable"
    elif state != "valid":
        valid_current = []
    v_name = _clean_text(sig.get("verifier_name"))
    v_ver = _clean_text(sig.get("verifier_version"))
    if (v_name is None) != (v_ver is None):
        v_name = None
        v_ver = None
    schemes = tuple(s for s in (sig.get("schemes") or ()) if _clean_text(s) is not None)
    diagnostics = tuple(
        d for d in (sig.get("diagnostics") or ()) if _clean_text(d) is not None
    )
    return SignatureVerification(
        state=state,
        current_signer_sha256s=tuple(valid_current),
        certificate_sha256s=tuple(valid_certs),
        schemes=schemes,
        diagnostics=diagnostics,
        verifier_name=v_name,
        verifier_version=v_ver,
        provenance_id=provenance_id if v_name is not None else None,
    )


def sync_run_to_build_store(
    catalog: Catalog,
    build_store: BuildStore,
    artifact_sha256: str,
    document: dict[str, Any],
) -> list[str]:
    """Persist APKMember observations and resolved BuildCandidates into BuildStore."""
    summary = catalog.artifact_summary(artifact_sha256)
    provenance = catalog.latest_provenance(artifact_sha256)
    if summary is None or provenance is None:
        return []
    member_paths: dict[str, list[str]] = {}
    if summary.container_kind != "apk":
        for item in catalog.members_for(artifact_sha256, summary.container_kind):
            if item.role == "apk_candidate":
                member_paths.setdefault(item.sha256, []).append(item.path)

    apk_members: list[APKMember] = []
    for member in document.get("members") or []:
        sha = member["sha256"]
        manifest = member.get("manifest") or {}
        package_name = _clean_text(
            manifest.get("package_name") or member.get("package_name")
        )
        version_name = manifest.get("version_name") or member.get("version_name")
        if version_name is not None and not isinstance(version_name, str):
            version_name = str(version_name)
        raw_vc = manifest.get("long_version_code", member.get("version_code"))
        long_vc = raw_vc if type(raw_vc) is int and 0 <= raw_vc < 2**64 else None
        split_name = _clean_text(manifest.get("split_name"))
        config_for = manifest.get("config_for_split")
        if config_for is not None and config_for != "":
            config_for = _clean_text(config_for)
        if split_name is not None:
            role = (
                "config"
                if config_for is not None
                else ("feature" if manifest.get("is_feature_split") else "config")
            )
            if role != "config":
                config_for = None
        else:
            role = "base"
            config_for = None

        if summary.container_kind == "apk":
            origins = (APKOrigin(provenance_id=provenance.id, member_path=None),)
        else:
            paths = member_paths.get(sha) or []
            origins = tuple(
                APKOrigin(provenance_id=provenance.id, member_path=p) for p in paths
            )

        sig_record = _build_signature_record(
            member.get("signature") or {}, provenance.id
        )
        cov = member.get("coverage") or {}
        dex_count = cov.get("dex_files")
        has_dex = bool(dex_count > 0) if type(dex_count) is int else None
        uses_splits = (
            tuple(
                s
                for s in (manifest.get("uses_splits") or ())
                if _clean_text(s) is not None
            )
            or None
        )
        req_splits = (
            tuple(
                s
                for s in (manifest.get("required_split_types") or ())
                if _clean_text(s) is not None
            )
            or None
        )
        split_types = (
            tuple(
                s
                for s in (manifest.get("split_types") or ())
                if _clean_text(s) is not None
            )
            or None
        )
        extractor = document.get("extractor") or {}
        p_name = _clean_text(extractor.get("name")) or EXTRACTOR_NAME
        p_ver = _clean_text(extractor.get("version")) or EXTRACTOR_VERSION

        apk_members.append(
            APKMember(
                sha256=sha,
                package_name=package_name,
                version_name=version_name,
                long_version_code=long_vc,
                role=role,
                split_name=split_name,
                uses_splits=uses_splits,
                config_for_split=config_for,
                required_split_types=req_splits,
                split_types=split_types,
                has_dex=has_dex,
                signature=sig_record,
                origins=origins,
                parser_name=p_name,
                parser_version=p_ver,
            )
        )

    if not apk_members:
        return []
    candidates = build_store.reconcile(apk_members)
    resolution_ids: list[str] = []
    for candidate in candidates:
        res = build_store.save(candidate)
        resolution_ids.append(res.id)
    return resolution_ids


def resolve_artifact_members(catalog: Catalog, artifact_sha256: str) -> tuple[str, ...]:
    summary = catalog.artifact_summary(artifact_sha256)
    if summary is None:
        raise AnalysisExecutionError(404, "Artifact not found")
    if summary.container_kind == "apk":
        return (artifact_sha256,)
    members = tuple(
        sorted(
            {
                member.sha256
                for member in catalog.members_for(
                    artifact_sha256, summary.container_kind
                )
                if member.role == "apk_candidate"
            }
        )
    )
    if not members:
        raise AnalysisExecutionError(415, "No APK members found")
    if len(members) > MAX_MEMBERS:
        raise AnalysisExecutionError(
            422, f"Analysis supports at most {MAX_MEMBERS} unique APK members"
        )
    return members


class JobRunner:
    """Single-worker background analysis queue backed by SQLite."""

    def __init__(
        self,
        catalog: Catalog,
        runs_store: RunsStore,
        build_store: BuildStore | None = None,
    ):
        self.catalog = catalog
        self.runs_store = runs_store
        self.build_store = build_store
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._cancel_events: dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stopped = False
        self.runs_store.recover_interrupted_jobs()

    def _ensure_started(self) -> None:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._stopped = False
                self._thread = threading.Thread(
                    target=self._loop, name="appprism-job-runner", daemon=True
                )
                self._thread.start()

    def run_sync(
        self,
        artifact_sha256: str,
        *,
        require_container: bool = False,
        preferred_backend: str | None = None,
        cancel: threading.Event | None = None,
    ) -> tuple[dict[str, Any], SupervisorResult]:
        members = resolve_artifact_members(self.catalog, artifact_sha256)
        readiness = worker_readiness(
            preferred_backend=preferred_backend,
            require_container=require_container,
        )
        if not readiness.available:
            raise AnalysisExecutionError(503, readiness.reason)
        config_digest = analysis_config_sha256()
        job = JobManifest(
            job_id=uuid4(),
            member_sha256=members,
            config_sha256=config_digest,
            image_sha256=readiness.image_sha256,
            tool_name=EXTRACTOR_NAME,
            tool_version=EXTRACTOR_VERSION,
            limits=ANALYSIS_LIMITS,
        )
        try:
            with ExitStack() as stack:
                sources = {
                    member: stack.enter_context(
                        self.catalog.blob_path(member).open("rb")
                    )
                    for member in members
                }
                sup_result = supervise_v2(
                    job,
                    sources,
                    cancel=cancel,
                    preferred_backend=preferred_backend,
                    require_container=require_container,
                )
        except OSError as exc:
            raise AnalysisExecutionError(500, "Catalog APK could not be read") from exc

        stage = sup_result.stage
        if stage.status == "unavailable":
            raise AnalysisExecutionError(
                503,
                f"Analysis worker unavailable: {stage.reason or 'runtime validation failed'}",
            )
        if stage.status == "cancelled":
            raise AnalysisExecutionError(409, stage.reason or "job cancelled")
        if stage.status not in {"completed", "partial"}:
            raise AnalysisExecutionError(
                502, f"Analysis did not complete: {stage.reason or stage.status}"
            )
        raw_doc = next(
            (item.data for item in stage.files if item.name == "analysis.json"), None
        )
        if raw_doc is None:
            code = 504 if stage.reason == "wall time limit reached" else 502
            raise AnalysisExecutionError(
                code,
                f"Analysis stopped without usable evidence: {stage.reason or 'no document'}",
            )
        try:
            payload = validate_v2_analysis_document(raw_doc, members, config_digest)
        except (ValueError, TypeError, KeyError) as exc:
            raise AnalysisExecutionError(
                502, f"Analysis worker returned invalid evidence: {exc}"
            ) from exc

        saved_run = self.runs_store.save_run(
            artifact_sha256,
            payload,
            isolation_backend=sup_result.backend,
            isolation_level=sup_result.isolation_level,
        )
        if self.build_store is not None:
            try:
                sync_run_to_build_store(
                    self.catalog,
                    self.build_store,
                    artifact_sha256,
                    saved_run["document"],
                )
            except (ValueError, TypeError, OSError) as exc:
                sys.stderr.write(
                    f"warning: build store sync skipped for {artifact_sha256[:12]}: {exc}\n"
                )
        return saved_run, sup_result

    def enqueue(
        self,
        artifact_sha256: str,
        *,
        idempotency_key: str | None = None,
        require_container: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        # Validate artifact exists before creating a job row.
        resolve_artifact_members(self.catalog, artifact_sha256)
        job_row, created = self.runs_store.create_job(
            artifact_sha256,
            idempotency_key=idempotency_key,
            require_container=require_container,
        )
        if created:
            self._ensure_started()
            with self._lock:
                self._cancel_events[job_row["id"]] = threading.Event()
            self._queue.put(job_row["id"])
        return job_row, created

    def cancel(self, job_id: str) -> dict[str, Any] | None:
        job = self.runs_store.get_job(job_id)
        if job is None:
            return None
        if job["status"] not in ("queued", "running"):
            return job
        with self._lock:
            ev = self._cancel_events.get(job_id)
        if ev is not None:
            ev.set()
        if job["status"] == "queued":
            return self.runs_store.update_job(
                job_id,
                status="cancelled",
                reason="cancelled by user",
                finished_at=_now_iso(),
            )
        return job

    def _loop(self) -> None:
        while True:
            job_id = self._queue.get()
            if job_id is None:
                self._queue.task_done()
                return
            try:
                job = self.runs_store.get_job(job_id)
                if job is None or job["status"] == "cancelled":
                    continue
                with self._lock:
                    cancel_ev = self._cancel_events.get(job_id) or threading.Event()
                if cancel_ev.is_set():
                    self.runs_store.update_job(
                        job_id,
                        status="cancelled",
                        reason="cancelled by user",
                        finished_at=_now_iso(),
                    )
                    continue
                self.runs_store.update_job(
                    job_id, status="running", started_at=_now_iso()
                )
                try:
                    saved, _ = self.run_sync(
                        job["artifact_sha256"],
                        require_container=bool(job["require_container"]),
                        cancel=cancel_ev,
                    )
                    self.runs_store.update_job(
                        job_id,
                        status=saved["status"],
                        run_id=saved["id"],
                        finished_at=_now_iso(),
                    )
                except AnalysisExecutionError as exc:
                    final_status = (
                        "cancelled"
                        if exc.status_code == 409
                        else ("unavailable" if exc.status_code == 503 else "failed")
                    )
                    self.runs_store.update_job(
                        job_id,
                        status=final_status,
                        reason=exc.detail[:240],
                        finished_at=_now_iso(),
                    )
                except Exception as exc:  # noqa: BLE001 - isolate worker loop crashes
                    self.runs_store.update_job(
                        job_id,
                        status="failed",
                        reason=f"{type(exc).__name__}: {str(exc)[:200]}",
                        finished_at=_now_iso(),
                    )
            finally:
                with self._lock:
                    self._cancel_events.pop(job_id, None)
                self._queue.task_done()

    def shutdown(self, timeout: float = 5.0) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            for ev in self._cancel_events.values():
                ev.set()
            thread = self._thread
        if thread is not None and thread.is_alive():
            self._queue.put(None)
            thread.join(timeout=timeout)
