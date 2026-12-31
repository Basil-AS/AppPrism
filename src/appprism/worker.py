"""Isolated static APK analysis worker speaking protocol v1 (document schema v2)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tarfile
from pathlib import Path
from typing import Any

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX platforms
    resource = None  # type: ignore[assignment]

from .analyzers.static_engine import (
    EXTRACTOR_NAME,
    EXTRACTOR_VERSION,
    extract_apk_analysis,
)
from .knowledge.v2 import load_pack_v2
from .worker_manifest import JobManifest
from .worker_result import MAX_OUTPUT_BYTES

_MAX_FINDINGS = 5000


def analysis_config_sha256() -> str:
    """Deterministic digest of extractor version, KB v2 hash, and limits."""
    pack = load_pack_v2()
    config = {
        "schema_version": 2,
        "extractor": {"name": EXTRACTOR_NAME, "version": EXTRACTOR_VERSION},
        "knowledge_sha256": pack.canonical_sha256,
        "max_findings": _MAX_FINDINGS,
    }
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _archive(
    job: JobManifest,
    status: str,
    payload: bytes | None,
    *,
    output_cap: int = MAX_OUTPUT_BYTES,
) -> bytes:
    files = []
    if payload is not None:
        files.append(
            {
                "name": "analysis.json",
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        )
    envelope = json.dumps(
        {
            "schema_version": 1,
            "job": json.loads(job.to_json()),
            "status": status,
            "files": files,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in (("result.json", envelope), ("analysis.json", payload)):
            if data is None:
                continue
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o600
            member.uid = 1000
            member.gid = 1000
            member.uname = ""
            member.gname = ""
            member.mtime = 0
            archive.addfile(member, io.BytesIO(data))
    stream = output.getvalue()
    if len(stream) > output_cap:
        raise ValueError("worker output exceeds the configured output cap")
    return stream


def analyze(job_path: Path, input_dir: Path) -> bytes:
    job = JobManifest.from_json(job_path.read_bytes())
    if job.config_sha256 != analysis_config_sha256():
        raise ValueError("worker configuration digest mismatch")
    expected_names = {"job.json", *job.member_sha256}
    entries = list(input_dir.iterdir())
    if {entry.name for entry in entries} != expected_names or any(
        entry.is_symlink() or not entry.is_file() for entry in entries
    ):
        raise ValueError("worker input set does not match the job manifest")

    pack = load_pack_v2()
    members: list[dict[str, Any]] = []
    observations_by_member: dict[str, list[dict[str, Any]]] = {}
    remaining_findings = _MAX_FINDINGS
    truncated_any = False
    for digest in job.member_sha256:
        path = input_dir / digest
        member_name = (
            "base.apk" if len(job.member_sha256) == 1 else f"{digest[:12]}.apk"
        )
        member_report, obs = extract_apk_analysis(
            path,
            member_sha256=digest,
            member_name=member_name,
            pack=pack,
            max_findings=max(1, remaining_findings),
        )
        findings = member_report["findings"]
        if remaining_findings <= 0 and findings:
            member_report["findings"] = []
            truncated_any = True
        else:
            if len(findings) > remaining_findings:
                member_report["findings"] = findings[:remaining_findings]
                truncated_any = True
            remaining_findings = max(
                0, remaining_findings - len(member_report["findings"])
            )
        truncated_any |= bool(member_report["coverage"]["findings_truncated"])
        members.append(member_report)
        observations_by_member[digest] = obs

    partial = truncated_any or any(m["status"] == "partial" for m in members)
    document: dict[str, Any] = {
        "schema_version": 2,
        "config_sha256": job.config_sha256,
        "artifact_sha256": (
            job.member_sha256[0] if len(job.member_sha256) == 1 else None
        ),
        "extractor": {"name": EXTRACTOR_NAME, "version": EXTRACTOR_VERSION},
        "knowledge": {"version": pack.version, "sha256": pack.canonical_sha256},
        "status": "partial" if partial else "completed",
        "coverage": {
            "finding_limit": _MAX_FINDINGS,
            "findings_truncated": truncated_any,
        },
        "members": members,
        "observations": observations_by_member,
    }
    output_cap = min(job.limits.output_bytes, MAX_OUTPUT_BYTES)
    payload_cap = max(1024, output_cap // 2)
    payload = json.dumps(
        document, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    if len(payload) > payload_cap:
        # Drop optional reusable observations first before failing the entire report.
        document["observations"] = {}
        document["coverage"]["observations_dropped"] = True
        payload = json.dumps(
            document, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    if len(payload) > payload_cap:
        raise ValueError("analysis document exceeds its result budget")
    return _archive(
        job, "partial" if partial else "completed", payload, output_cap=output_cap
    )


def _apply_process_rlimits() -> None:
    """Apply optional CPU/FD/file-size ceilings passed by the process sandbox."""
    if resource is None:
        return
    for env_key, kind, default in (
        ("APPPRISM_RLIMIT_CPU", resource.RLIMIT_CPU, None),
        ("APPPRISM_RLIMIT_NOFILE", resource.RLIMIT_NOFILE, 256),
        ("APPPRISM_RLIMIT_FSIZE", resource.RLIMIT_FSIZE, None),
    ):
        raw = os.environ.get(env_key)
        limit: int | None
        if raw is None:
            limit = default
        else:
            try:
                parsed = int(raw)
                limit = parsed if parsed > 0 else default
            except ValueError:
                limit = default
        if limit is None:
            continue
        try:
            _soft, hard = resource.getrlimit(kind)
            capped = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
            resource.setrlimit(kind, (capped, capped))
        except (ValueError, OSError):
            sys.stderr.write(f"warning: unable to apply {env_key}\n")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args != ["--protocol=1"]:
        return 2
    _apply_process_rlimits()
    job_path = Path("/input/job.json")
    input_dir = Path("/input")
    # Process-sandbox backend passes the isolated staging dir via env var.
    override = os.environ.get("APPPRISM_INPUT_DIR")
    if override:
        input_dir = Path(override)
        job_path = input_dir / "job.json"
    try:
        result = analyze(job_path, input_dir)
    except Exception as exc:  # noqa: BLE001 - emit structured failure envelope
        try:
            job = JobManifest.from_json(job_path.read_bytes())
            sys.stdout.buffer.write(_archive(job, "failed", None))
            sys.stdout.buffer.flush()
        except Exception as archive_exc:  # noqa: BLE001
            sys.stderr.write(
                f"failed to emit failure archive: {type(archive_exc).__name__}\n"
            )
        sys.stderr.write(f"{type(exc).__name__}: {str(exc)[:240]}\n")
        sys.stderr.flush()
        return 1
    sys.stdout.buffer.write(result)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
