import hashlib
import io
import json
import shutil
import subprocess
import tarfile
import threading
import zipfile
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest

from appprism import worker as worker_mod
from appprism import worker_supervisor as supervisor
from appprism.worker_manifest import JobManifest, ResourceLimits
from appprism.worker_result import MAX_OUTPUT_BYTES, ResultError, validate_result

MEMBER = b"synthetic member only"
FILE = b"synthetic result"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def job() -> JobManifest:
    return JobManifest(
        uuid4(),
        (digest(MEMBER),),
        "c" * 64,
        "d" * 64,
        "fixture",
        "1",
        ResourceLimits(1250, 64 << 20, 32, 3, 1 << 20, 64 << 10),
    )


def document(job: JobManifest) -> dict:
    return {
        "schema_version": 1,
        "job": json.loads(job.to_json()),
        "status": "completed",
        "files": [{"name": "segment", "size": len(FILE), "sha256": digest(FILE)}],
    }


def archive(report: bytes, members=(("segment", FILE, tarfile.REGTYPE),)) -> bytes:
    target = io.BytesIO()
    with tarfile.open(fileobj=target, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data, kind in [("result.json", report, tarfile.REGTYPE), *members]:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.size = len(data)
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = "/outside"
            tar.addfile(info, io.BytesIO(data))
    return target.getvalue()


def bundle(job: JobManifest, /, **changes) -> bytes:
    return archive(json.dumps(document(job) | changes).encode())


def make_minimal_apk(path: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("assets/config.json", '{"endpoint":"https://app.adjust.com/event"}')
    data = buf.getvalue()
    path.write_bytes(data)
    return data


@pytest.mark.parametrize("status", ["completed", "partial"])
def test_accepts_only_validated_opaque_payloads(job, status):
    result = validate_result(job, bundle(job, status=status))
    assert result.status == status
    assert [(file.name, file.data) for file in result.files] == [("segment", FILE)]


@pytest.mark.parametrize(
    "field,value",
    [
        ("job_id", str(uuid4())),
        ("member_sha256", ["b" * 64]),
        ("tool", {"name": "fixture", "version": "2"}),
        ("image_sha256", "9" * 64),
        ("config_sha256", "8" * 64),
    ],
)
def test_result_is_bound_to_exact_manifest(job, field, value):
    changed = json.loads(job.to_json()) | {field: value}
    with pytest.raises(ResultError):
        validate_result(job, bundle(job, job=changed))


@pytest.mark.parametrize(
    "kind",
    [
        "duplicate-json",
        "truncated-json",
        "oversize-json",
        "oversize-stream",
        "truncated-tar",
        "symlink",
        "hardlink",
        "fifo",
        "directory",
        "traversal",
        "absolute",
        "backslash",
        "extra",
        "missing",
        "duplicate-file",
        "duplicate-descriptor",
        "mismatched-hash",
        "mismatched-size",
        "bool-size",
        "unknown-status",
        "bad-version",
        "extra-field",
        "bad-footer",
        "trailing-nonzero",
    ],
)
def test_rejects_malformed_result_as_a_unit(job, kind):
    record = document(job)
    members = [("segment", FILE, tarfile.REGTYPE)]
    if kind == "duplicate-descriptor":
        record["files"] *= 2
    if kind == "mismatched-hash":
        record["files"][0]["sha256"] = "0" * 64
    if kind in {"mismatched-size", "bool-size"}:
        record["files"][0]["size"] = True if kind == "bool-size" else 0
    if kind == "unknown-status":
        record["status"] = "clean"
    if kind == "bad-version":
        record["schema_version"] = True
    if kind == "extra-field":
        record["command"] = "ignored?"
    if kind in {"symlink", "hardlink", "fifo", "directory"}:
        types = {
            "symlink": tarfile.SYMTYPE,
            "hardlink": tarfile.LNKTYPE,
            "fifo": tarfile.FIFOTYPE,
            "directory": tarfile.DIRTYPE,
        }
        members = [("segment", b"", types[kind])]
    if kind in {"traversal", "absolute", "backslash"}:
        name = {"traversal": "../segment", "absolute": "/segment", "backslash": "a\\b"}[
            kind
        ]
        record["files"][0]["name"] = name
        members = [(name, FILE, tarfile.REGTYPE)]
    if kind == "extra":
        members.append(("extra", FILE, tarfile.REGTYPE))
    if kind == "missing":
        members = []
    if kind == "duplicate-file":
        members *= 2
    report = json.dumps(record).encode()
    if kind == "duplicate-json":
        report = report.replace(
            b'"name": "fixture"', b'"name": "fixture","name":"fixture"'
        )
    if kind == "truncated-json":
        report = report[:-1]
    if kind == "oversize-json":
        job = replace(job, limits=replace(job.limits, output_bytes=256 << 10))
        report = json.dumps(document(job)).encode() + b" " * 65536
    stream = archive(report, members)
    if kind == "oversize-stream":
        stream += bytes(job.limits.output_bytes)
    if kind == "truncated-tar":
        stream = stream[:600]
    if kind == "bad-footer":
        stream = stream[:-1]
    if kind == "trailing-nonzero":
        stream += b"x" * 512
    with pytest.raises(ResultError):
        validate_result(job, stream)


def test_readiness_refuses_process_when_container_required(monkeypatch):
    monkeypatch.setattr(supervisor, "_probe_container_cli", lambda *args: None)
    monkeypatch.setattr(supervisor, "_probe_bwrap", lambda: None)
    result = supervisor.worker_readiness(
        preferred_backend="process", require_container=True
    )
    assert result.available is False
    assert result.isolation_level == "none"

    auto_required = supervisor.worker_readiness(
        preferred_backend="auto", require_container=True
    )
    assert auto_required.available is False


def test_readiness_reports_missing_image_hint_and_capabilities(monkeypatch):
    image_id = "sha256:" + "a" * 64
    monkeypatch.setattr(
        supervisor.shutil,
        "which",
        lambda name: "/usr/bin/docker" if name == "docker" else None,
    )

    def fake_missing(argv, **kwargs):
        if "info" in argv:
            return (
                0,
                json.dumps(
                    {
                        "OSType": "linux",
                        "MemoryLimit": True,
                        "PidsLimit": False,
                        "SecurityOptions": ["name=seccomp,profile=builtin"],
                        "CgroupVersion": "2",
                    }
                ).encode(),
                b"",
            )
        return 1, b"", b"No such image"

    monkeypatch.setattr(supervisor, "_run_bounded", fake_missing)
    missing = supervisor._probe_container_cli("docker", "appprism/worker:v2")
    assert missing is not None
    assert missing.available is False
    assert "docker build -t appprism/worker:v2" in missing.reason
    assert missing.capabilities == {
        "memory_limit": True,
        "pids_limit": False,
        "seccomp": True,
        "cgroup_version": "2",
    }
    assert any("PidsLimit" in warning for warning in missing.warnings)

    def fake_ready(argv, **kwargs):
        if "info" in argv:
            return (
                0,
                json.dumps(
                    {
                        "OSType": "linux",
                        "MemoryLimit": True,
                        "PidsLimit": True,
                        "SecurityOptions": ["name=seccomp,profile=builtin"],
                        "CgroupVersion": "2",
                    }
                ).encode(),
                b"",
            )
        return 0, (image_id + "\n").encode(), b""

    monkeypatch.setattr(supervisor, "_run_bounded", fake_ready)
    ready = supervisor._probe_container_cli("docker", "appprism/worker:v2")
    assert ready is not None
    assert ready.available is True
    assert ready.isolation_level == "container"
    assert ready.image_sha256 == "a" * 64
    assert ready.warnings == ()


def test_container_supervisor_flags_and_cleanup(job, monkeypatch):
    image_id = "sha256:" + "d" * 64
    readiness = supervisor.WorkerReadiness(
        available=True,
        reason="ready",
        backend="docker",
        isolation_level="container",
        image_id=image_id,
    )
    monkeypatch.setattr(supervisor, "worker_readiness", lambda **kwargs: readiness)
    monkeypatch.setattr(supervisor.shutil, "which", lambda name: "/usr/bin/docker")
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if "create" in argv:
            mount = argv[argv.index("--mount") + 1]
            src = Path(mount.split("src=")[1].split(",")[0])
            assert src.stat().st_mode & 0o777 == 0o755
            assert (src / job.member_sha256[0]).read_bytes() == MEMBER
            assert JobManifest.from_json((src / "job.json").read_bytes()) == job
            return 0, b"1" * 64 + b"\n", b""
        if "start" in argv:
            return 0, bundle(job), b""
        if "inspect" in argv:
            return 0, b"false\n", b""
        assert argv[1:4] == ["rm", "--force", "--volumes"]
        return 0, b"", b""

    monkeypatch.setattr(supervisor, "_run_bounded", fake_run)
    res = supervisor.supervise_v2(
        job, {job.member_sha256[0]: io.BytesIO(MEMBER)}, preferred_backend="docker"
    )
    assert res.stage.status == "completed"
    assert res.backend == "docker"
    assert res.isolation_level == "container"
    create, start, inspect, cleanup = calls
    assert {
        "--pull=never",
        "--network=none",
        "--read-only",
        "--user=1000:1000",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--ipc=none",
        "--log-driver=none",
        "--cpus=1.250",
        "--memory=67108864",
        "--memory-swap=67108864",
        "--pids-limit=32",
    } <= set(create)
    assert create[-2:] == [image_id, "--protocol=1"]
    assert start[1:3] == ["start", "--attach"]
    assert inspect[1:3] == ["container", "inspect"]
    assert cleanup[-1] == "1" * 64


@pytest.mark.parametrize("mode", ["oom", "timeout", "cancel"])
def test_container_supervisor_oom_timeout_cancel_and_cleanup(job, monkeypatch, mode):
    image_id = "sha256:" + "d" * 64
    readiness = supervisor.WorkerReadiness(
        available=True,
        reason="ready",
        backend="docker",
        isolation_level="container",
        image_id=image_id,
    )
    monkeypatch.setattr(supervisor, "worker_readiness", lambda **kwargs: readiness)
    monkeypatch.setattr(supervisor.shutil, "which", lambda name: "/usr/bin/docker")
    cleaned: list[str] = []

    def fake_run(argv, **kwargs):
        if "create" in argv:
            return 0, b"2" * 64 + b"\n", b""
        if "start" in argv:
            if mode == "timeout":
                raise TimeoutError("wall time limit reached")
            if mode == "cancel":
                raise supervisor._CancelledError("job cancelled")
            return 137, b"", b""
        if "inspect" in argv:
            return 0, b"true\n" if mode == "oom" else b"false\n", b""
        cleaned.append(argv[-1])
        return 0, b"", b""

    monkeypatch.setattr(supervisor, "_run_bounded", fake_run)
    cancel_ev = threading.Event()
    res = supervisor.supervise_v2(
        job, {job.member_sha256[0]: io.BytesIO(MEMBER)}, cancel=cancel_ev
    )
    assert cleaned == ["2" * 64]
    if mode == "oom":
        assert res.stage.status == "partial"
        assert "memory" in (res.stage.reason or "")
    elif mode == "timeout":
        assert res.stage.status == "partial"
        assert "wall time" in (res.stage.reason or "")
    else:
        assert res.stage.status == "cancelled"


def test_live_process_sandbox_end_to_end(tmp_path):
    apk_path = tmp_path / "sample.apk"
    apk_bytes = make_minimal_apk(apk_path)
    sha = digest(apk_bytes)
    readiness = supervisor.worker_readiness(preferred_backend="process")
    assert readiness.available is True
    job = JobManifest(
        uuid4(),
        (sha,),
        worker_mod.analysis_config_sha256(),
        readiness.image_sha256,
        supervisor.DEFAULT_EXTRACTOR_NAME,
        supervisor.DEFAULT_EXTRACTOR_VERSION,
        ResourceLimits(2000, 1 << 30, 128, 60, 64 << 20, MAX_OUTPUT_BYTES),
    )
    result = supervisor.supervise_v2(
        job, {sha: io.BytesIO(apk_bytes)}, preferred_backend="process"
    )
    assert result.backend == "process"
    assert result.isolation_level == "process_sandbox"
    assert result.stage.status in ("completed", "partial"), result.stage.reason
    payload = next(f.data for f in result.stage.files if f.name == "analysis.json")
    doc = json.loads(payload)
    assert doc["schema_version"] == 2
    assert doc["extractor"]["name"] == "appprism-static"
    assert doc["members"][0]["sha256"] == sha
    assert "app.adjust.com" in doc["members"][0]["domains"]
    assert sha in doc["observations"]


def test_live_docker_container_end_to_end(tmp_path):
    readiness = supervisor.worker_readiness(preferred_backend="docker")
    if not readiness.available:
        pytest.skip(readiness.reason)
    apk_path = tmp_path / "sample.apk"
    apk_bytes = make_minimal_apk(apk_path)
    sha = digest(apk_bytes)
    job = JobManifest(
        uuid4(),
        (sha,),
        worker_mod.analysis_config_sha256(),
        readiness.image_sha256,
        supervisor.DEFAULT_EXTRACTOR_NAME,
        supervisor.DEFAULT_EXTRACTOR_VERSION,
        ResourceLimits(2000, 1 << 30, 128, 60, 64 << 20, MAX_OUTPUT_BYTES),
    )
    result = supervisor.supervise_v2(
        job,
        {sha: io.BytesIO(apk_bytes)},
        preferred_backend="docker",
        require_container=True,
    )
    assert result.backend == "docker"
    assert result.isolation_level == "container"
    assert result.stage.status in ("completed", "partial"), result.stage.reason
    payload = next(f.data for f in result.stage.files if f.name == "analysis.json")
    doc = json.loads(payload)
    assert doc["schema_version"] == 2
    assert doc["members"][0]["sha256"] == sha
    assert "app.adjust.com" in doc["members"][0]["domains"]
    assert any(
        f["rule_id"] == "domain.adjust_app" for f in doc["members"][0]["findings"]
    )
    if shutil.which("docker"):
        leftover = subprocess.run(
            [
                "docker",
                "ps",
                "-a",
                "--filter",
                "name=appprism-",
                "--format",
                "{{.Names}}",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert leftover.stdout.strip() == ""


def test_bwrap_uses_tmpfs_mounts_and_probes_namespaces(job, monkeypatch):
    monkeypatch.setattr(supervisor.sys, "platform", "linux")
    monkeypatch.setattr(
        supervisor.shutil,
        "which",
        lambda name: "/usr/bin/bwrap" if name == "bwrap" else None,
    )
    probe_calls: list[list[str]] = []

    def fail_probe(argv, **kwargs):
        probe_calls.append(argv)
        return 1, b"", b"creating new namespace failed"

    monkeypatch.setattr(supervisor, "_run_bounded", fail_probe)
    assert supervisor._probe_bwrap() is None
    assert probe_calls and "--tmpfs" in probe_calls[0]

    captured: dict = {}

    def ok_run(argv, **kwargs):
        if "/bin/true" in argv:
            return 0, b"", b""
        captured["argv"] = argv
        captured["env"] = kwargs["env"]
        return 0, bundle(job), b""

    monkeypatch.setattr(supervisor, "_run_bounded", ok_run)
    res = supervisor.supervise_v2(
        job, {job.member_sha256[0]: io.BytesIO(MEMBER)}, preferred_backend="bwrap"
    )
    assert res.backend == "bwrap"
    assert res.isolation_level == "namespace_sandbox"
    assert res.stage.status == "completed"
    argv = captured["argv"]
    env = captured["env"]
    assert env["APPPRISM_INPUT_DIR"] == "/tmp/input"
    assert env["HOME"] == "/tmp/work"
    assert env["TMPDIR"] == "/tmp/work"
    assert "/input" not in argv
    tmpfs_idx = argv.index("--tmpfs")
    assert argv[tmpfs_idx + 1] == "/tmp"
    assert argv[argv.index("--chdir") + 1] == "/tmp/work"
    ro_pairs = [
        (argv[i + 1], argv[i + 2]) for i, tok in enumerate(argv) if tok == "--ro-bind"
    ]
    assert any(dst == "/tmp/input" for _src, dst in ro_pairs)
    bind_idx = argv.index("--bind")
    assert argv[bind_idx + 2] == "/tmp/work"
