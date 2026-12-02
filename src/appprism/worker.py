"""APK analysis process used only inside the isolated worker container."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
from dataclasses import asdict
from pathlib import Path

from .analyzers.androguard import AnalyzerLimits, extract_static_model
from .analyzers.behaviors import run_behavior_rules
from .knowledge import load_core_pack
from .worker_manifest import JobManifest
from .worker_result import MAX_OUTPUT_BYTES

_MAX_FINDINGS = 5000
ANALYZER_LIMITS = AnalyzerLimits(
    max_dex_files=64,
    max_methods=150_000,
    max_callsites=500_000,
    max_field_refs=300_000,
    max_strings=200_000,
)


def analysis_config_sha256() -> str:
    pack = load_core_pack()
    config = {
        "schema_version": 1,
        "tool": {"name": "Androguard", "version": "4.1.4"},
        "adapter_revision": 2,
        "knowledge_sha256": pack.canonical_sha256,
        "limits": asdict(ANALYZER_LIMITS),
        "max_findings": _MAX_FINDINGS,
    }
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _archive(job: JobManifest, status: str, payload: bytes | None) -> bytes:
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
    if len(stream) > MAX_OUTPUT_BYTES:
        raise ValueError("worker output exceeds the protocol cap")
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

    pack = load_core_pack()
    members = []
    finding_count = 0
    truncated_findings = False
    limits = ANALYZER_LIMITS
    for digest in job.member_sha256:
        path = input_dir / digest
        parsed = extract_static_model(
            str(path),
            member_sha256=digest,
            member_name="base.apk" if len(job.member_sha256) == 1 else f"{digest}.apk",
            limits=limits,
        )
        findings = run_behavior_rules(parsed.model, pack)
        remaining = max(0, _MAX_FINDINGS - finding_count)
        selected_findings = findings[:remaining]
        finding_count += len(selected_findings)
        truncated_findings |= len(selected_findings) != len(findings)
        members.append(
            {
                "sha256": digest,
                "package_name": parsed.model.package_name,
                "version_name": parsed.model.version_name,
                "status": parsed.status,
                "coverage": {
                    "dex_files": len(parsed.model.dex_names),
                    "parsed_dex_files": len(parsed.model.bytecode_dex_names),
                    "methods": len(parsed.model.methods),
                    "callsites": len(parsed.model.callsites),
                    "field_references": len(parsed.model.field_refs),
                    "strings": len(parsed.model.strings),
                    "warnings": list(parsed.warnings),
                    "limits": asdict(limits),
                },
                "findings": [asdict(item) for item in selected_findings],
            }
        )

    partial = truncated_findings or any(
        member["status"] == "partial" for member in members
    )
    payload = json.dumps(
        {
            "schema_version": 1,
            "config_sha256": job.config_sha256,
            "artifact_sha256": job.member_sha256[0]
            if len(job.member_sha256) == 1
            else None,
            "parser": {"name": "Androguard", "version": "4.1.4"},
            "knowledge": {"version": pack.version, "sha256": pack.canonical_sha256},
            "status": "partial" if partial else "completed",
            "coverage": {
                "finding_limit": _MAX_FINDINGS,
                "findings_truncated": truncated_findings,
            },
            "members": members,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if len(payload) > MAX_OUTPUT_BYTES // 2:
        raise ValueError("analysis document exceeds its result budget")
    return _archive(job, "partial" if partial else "completed", payload)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args != ["--protocol=1"]:
        return 2
    try:
        result = analyze(Path("/input/job.json"), Path("/input"))
    except Exception:  # noqa: BLE001 - parser failures are returned as bounded stage failures
        result = b""
        return 1
    sys.stdout.buffer.write(result)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
