import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from appprism import worker_supervisor as worker
from appprism.worker_manifest import JobManifest, ResourceLimits
from appprism.worker_result import ResultError, validate_result

MEMBER = b"synthetic member only"
FILE = b"synthetic result"


def digest(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def job():
    return JobManifest(
        uuid4(),
        (digest(MEMBER),),
        "c" * 64,
        "d" * 64,
        "fixture",
        "1",
        ResourceLimits(1250, 64 << 20, 32, 3, 1 << 20, 64 << 10),
    )


def document(job):
    return {
        "schema_version": 1,
        "job": json.loads(job.to_json()),
        "status": "completed",
        "files": [{"name": "segment", "size": len(FILE), "sha256": digest(FILE)}],
    }


def archive(report, members=(("segment", FILE, tarfile.REGTYPE),)):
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


def bundle(job, /, **changes):
    return archive(json.dumps(document(job) | changes).encode())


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


def inputs(job):
    return {job.member_sha256[0]: io.BytesIO(MEMBER)}


def test_default_has_no_approved_runtime_or_worker(job, monkeypatch):
    def forbidden(*args):
        pytest.fail("unavailable gate called CLI")

    monkeypatch.setattr(worker, "_command", forbidden)
    assert worker.supervise(job, inputs(job)).status == "unavailable"


@pytest.fixture
def runtime(tmp_path, monkeypatch, job):
    root = tmp_path / "jobs"
    root.mkdir(mode=0o700)
    backend = worker._Runtime(root, "unix:///fixture/docker.sock", 4096, 2, 512 << 20)
    monkeypatch.setattr(worker, "_probe", lambda *args: backend)
    calls = []

    def command(argv, control, cap):
        calls.append(argv)
        if "create" in argv:
            (mount,) = [a for a in argv if a.startswith("type=bind,")]
            path = Path(mount.split("src=")[1].split(",")[0])
            assert path.parent.stat().st_mode & 0o777 == 0o700
            assert (path / job.member_sha256[0]).read_bytes() == MEMBER
            assert JobManifest.from_json((path / "job.json").read_bytes()) == job
            return b"1" * 64 + b"\n"
        if "start" in argv:
            return bundle(job)
        if "inspect" in argv:
            return b'{"Status":"exited","ExitCode":0,"OOMKilled":false}'
        assert "rm" in argv
        return (argv[-1] + "\n").encode()

    monkeypatch.setattr(worker, "_command", command)
    return root, calls, command


def test_supervises_fixed_container_and_removes_private_stage(job, runtime):
    root, calls, _ = runtime
    assert worker.supervise(job, inputs(job)).status == "completed"
    create, start, inspect, cleanup = calls
    assert inspect[-1] == start[-1]
    name = create[create.index("--name") + 1]
    assert name.startswith("appprism-")
    assert start[-1] == cleanup[-1] == "1" * 64
    assert "--force" in cleanup
    assert {
        "--runtime=runc",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=1000:1000",
        "--cpus=1.250",
        "--memory=67108864",
        "--memory-swap=67108864",
        "--pids-limit=32",
        "--ipc=none",
        "--log-driver=none",
        "--pull=never",
    } <= set(create)
    assert create.count("--mount") == 1
    assert create[create.index("--mount") + 1].endswith("dst=/input,readonly")
    assert "size=1048576" in create[create.index("--tmpfs") + 1]
    assert create[-2:] == ["appprism/worker:sha256-" + job.image_sha256, "--protocol=1"]
    assert "--env" not in create and "--privileged" not in create
    assert "--entrypoint" not in create
    assert not list(root.iterdir())


@pytest.mark.parametrize(
    "change",
    [
        {"guest_storage_bytes": 1},
        {"memory_bytes": 1024},
        {"cpu_capacity_millicores": 1},
        {"cpu_capacity_millicores": 3000},
        {"memory_bytes": 1 << 30},
        {"output_bytes": 1 << 40},
        {"wall_time_seconds": 1 << 50},
        {"max_processes": 1 << 50},
    ],
)
def test_refuses_unrepresentable_or_out_of_policy_limits(job, runtime, change):
    root, calls, _ = runtime
    changed = replace(job, limits=replace(job.limits, **change))
    assert worker.supervise(changed, inputs(job)).status == "unavailable"
    assert not calls and not list(root.iterdir())


def test_rejects_changed_input_and_extra_members_before_create(job, runtime):
    root, calls, _ = runtime
    assert (
        worker.supervise(job, {job.member_sha256[0]: io.BytesIO(b"changed")}).status
        == "failed"
    )
    assert (
        worker.supervise(job, inputs(job) | {"/etc/passwd": io.BytesIO()}).status
        == "failed"
    )
    assert not calls and not list(root.iterdir())


@pytest.mark.parametrize(
    "failure,status",
    [
        ("timeout", "partial"),
        ("cancel", "cancelled"),
        ("bad-result", "failed"),
        ("worker-error", "failed"),
        ("over-cap", "partial"),
        ("cleanup", "failed"),
    ],
)
def test_always_removes_exact_container_and_reports_outcome(
    job, runtime, monkeypatch, failure, status
):
    root, calls, success = runtime

    def command(argv, control, cap):
        if "start" in argv:
            if failure == "timeout":
                raise TimeoutError
            if failure == "cancel":
                raise worker._Cancelled
            if failure == "worker-error":
                raise worker._CommandError
            if failure == "over-cap":
                raise worker._OutputLimit
            if failure == "bad-result":
                return b"not a result"
        if failure == "cleanup" and "rm" in argv:
            calls.append(argv)
            raise worker._CommandError
        return success(argv, control, cap)

    monkeypatch.setattr(worker, "_command", command)
    result = worker.supervise(job, inputs(job))
    assert result.status == status and not result.files
    assert calls[-1][-1] == "1" * 64 and "--force" in calls[-1]
    if failure == "cleanup":
        assert "cleanup" in result.reason
    assert not list(root.iterdir())


@pytest.mark.parametrize("failure", ["time", "cancel", "stdout", "stderr"])
def test_real_cli_reader_stops_owned_fixture_at_deadline_cancel_or_byte_cap(
    tmp_path, failure
):
    event = threading.Event()
    marker = tmp_path / "started"
    script = "import os,sys,time; open(sys.argv[1],'w').write(str(os.getpid())); " + (
        f"os.write({1 if failure == 'stdout' else 2}, b'x'*8192)"
        if failure in {"stdout", "stderr"}
        else "time.sleep(10)"
    )
    timer = threading.Timer(0.35, event.set)
    if failure == "cancel":
        timer.start()
    try:
        error = {"time": TimeoutError, "cancel": worker._Cancelled}.get(
            failure, worker._OutputLimit
        )
        with pytest.raises(error):
            worker._command(
                [sys.executable, "-c", script, str(marker)],
                worker._Control(
                    time.monotonic() + (0.4 if failure == "time" else 3), event
                ),
                1024,
            )
        with pytest.raises(ProcessLookupError):
            os.kill(int(marker.read_text()), 0)
    finally:
        timer.cancel()


@pytest.fixture
def probe_fixture(job, tmp_path, monkeypatch):
    from appprism import worker as parser_worker

    monkeypatch.setattr(
        parser_worker, "analysis_config_sha256", lambda: job.config_sha256
    )
    home = tmp_path
    if sys.platform != "darwin":
        # These synthetic profile tests exercise the daemon contract off macOS.
        monkeypatch.setattr(worker, "has_restrictive_acl", lambda fd: True)
    monkeypatch.setattr(Path, "home", lambda: home)
    root = home / ".appprism-worker" / "staging"
    root.mkdir(mode=0o700, parents=True)
    endpoint = "unix://" + str(home / ".colima" / "appprism-worker" / "docker.sock")
    monkeypatch.setattr(worker.platform, "mac_ver", lambda: ("15.7.1", (), ""))
    monkeypatch.setattr(worker.platform, "machine", lambda: "arm64")
    pin = worker._ValidatedWorker(
        "15.7.1",
        "29.0.0",
        "a" * 40,
        "sha256:" + "e" * 64,
        job.image_sha256,
        job.config_sha256,
        job.tool_name,
        job.tool_version,
    )
    monkeypatch.setattr(worker, "_VALIDATED", pin)
    status = {
        "cpu": 2,
        "memory": 512 << 20,
        "driver": "macOS Virtualization.Framework",
        "runtime": "docker",
        "arch": "aarch64",
        "mount_type": "virtiofs",
        "docker_socket": endpoint,
        "kubernetes": False,
    }
    info = {
        "ServerVersion": "29.0.0",
        "Runtimes": {"runc": {"path": "runc"}},
        "DefaultRuntime": "runc",
        "RuncCommit": {"ID": pin.runc_commit},
        "CgroupVersion": "2",
        "OSType": "linux",
        "SecurityOptions": ["name=seccomp,profile=builtin"],
        **dict.fromkeys(
            ("CpuCfsQuota", "CpuCfsPeriod", "MemoryLimit", "SwapLimit", "PidsLimit"),
            True,
        ),
    }
    image = {
        "Id": pin.image_id,
        "Architecture": "arm64",
        "Os": "linux",
        "Config": {"Volumes": None},
    }
    tag = "lima-" + digest(f"{root}:{root}".encode())[:16]
    mount = {"location": str(root), "mountPoint": str(root)}
    instance = {
        "name": "colima-appprism-worker",
        "status": "Running",
        "vmType": "vz",
        "mounts": [mount],
    }
    live = [f"{tag} {root} virtiofs ro 0 0"]
    args = []

    def probe(argv, control, cap):
        args.append(argv)
        if argv[-1] == "version":
            return b"colima version 0.10.3\ngit commit: fixture"
        if argv[-1] == "--version":
            if argv[0].endswith("limactl"):
                return b"limactl version 2.3.0"
            return b"Docker version 29.10.1, build fixture"
        if "status" in argv:
            return json.dumps(status).encode()
        if "/proc/mounts" in argv:
            return "\n".join(live).encode()
        if "list" in argv and argv[0].endswith("limactl"):
            assert "colima-appprism-worker" in argv
            return json.dumps(instance).encode()
        if "PAGESIZE" in argv:
            return b"4096\n"
        if "info" in argv:
            return json.dumps(info).encode()
        if "image" in argv:
            return json.dumps([image]).encode()
        pytest.fail(f"unexpected probe {argv}")

    monkeypatch.setattr(worker, "_command", probe)
    return SimpleNamespace(
        root=root,
        endpoint=endpoint,
        instance=instance,
        live=live,
        status=status,
        info=info,
        image=image,
        args=args,
    )


def test_read_only_probe_requires_all_pins_and_live_capabilities(job, probe_fixture):
    root, endpoint = probe_fixture.root, probe_fixture.endpoint
    info, image, status = probe_fixture.info, probe_fixture.image, probe_fixture.status
    control = worker._Control(time.monotonic() + 3, threading.Event())
    assert worker._probe(job, control) == worker._Runtime(
        root, endpoint, 4096, 2, 512 << 20
    )
    for obj, key, wrong in [
        (status, "driver", "QEMU"),
        (status, "docker_socket", "tcp://remote"),
        (info, "PidsLimit", False),
        (info, "CgroupVersion", "1"),
        (image, "Id", "sha256:" + "f" * 64),
        (image, "Config", {"Volumes": {"/extra": {}}}),
    ]:
        saved = obj[key]
        obj[key] = wrong
        assert worker.supervise(job, inputs(job)).status == "unavailable"
        obj[key] = saved
    assert (
        worker.supervise(replace(job, config_sha256="b" * 64), inputs(job)).status
        == "unavailable"
    )
    assert all(
        not {"run", "create", "start", "rm", "pull", "install"} & set(argv)
        for argv in probe_fixture.args
    )


def test_worker_readiness_reuses_read_only_runtime_validation(probe_fixture):
    assert worker.worker_readiness().available
    probe_fixture.instance["mounts"].append(
        {"location": "/private", "mountPoint": "/private"}
    )
    result = worker.worker_readiness()
    assert not result.available
    assert all(
        not {"run", "create", "start", "rm", "pull", "install"} & set(argv)
        for argv in probe_fixture.args
    )


def test_worker_readiness_explains_missing_package_without_running_tools(monkeypatch):
    monkeypatch.setattr(worker, "_VALIDATED", None)
    monkeypatch.setattr(
        worker, "_command", lambda *args: pytest.fail("unavailable worker called CLI")
    )
    result = worker.worker_readiness()
    assert not result.available
    assert "macOS release wheel" in result.reason
    assert "appprism setup-worker" in result.reason


def test_worker_readiness_rejects_stale_packaged_configuration(
    probe_fixture, monkeypatch
):
    from appprism import worker as parser_worker

    monkeypatch.setattr(parser_worker, "analysis_config_sha256", lambda: "f" * 64)
    result = worker.worker_readiness()
    assert not result.available
    assert "does not match this analysis configuration" in result.reason
    assert "Rebuild and package" in result.reason
    assert not probe_fixture.args


def test_worker_readiness_explains_unsupported_host(probe_fixture, monkeypatch):
    monkeypatch.setattr(worker.platform, "mac_ver", lambda: ("different", (), ""))
    result = worker.worker_readiness()
    assert not result.available
    assert "Apple Silicon macOS 15.7.1" in result.reason
    assert not probe_fixture.args


def test_worker_readiness_handles_stopped_runtime_and_timeout(
    probe_fixture, monkeypatch
):
    def stopped(*args):
        raise worker._CommandError

    monkeypatch.setattr(worker, "_command", stopped)
    result = worker.worker_readiness()
    assert not result.available
    assert "colima" in result.reason
    assert "appprism setup-worker" in result.reason

    def stalled(argv, control, cap):
        assert 0 < control.deadline - time.monotonic() <= 8
        raise TimeoutError

    monkeypatch.setattr(worker, "_command", stalled)
    result = worker.worker_readiness()
    assert not result.available
    assert "timed out" in result.reason


def assert_unavailable(job):
    control = worker._Control(time.monotonic() + 2, threading.Event())
    with pytest.raises(worker._Unavailable):
        worker._probe(job, control)


@pytest.mark.parametrize("field", ["location", "mountPoint"])
def test_profile_refuses_wrong_endpoint_of_mount(job, probe_fixture, field):
    probe_fixture.instance["mounts"][0][field] = str(
        probe_fixture.root.parent / "other"
    )
    assert_unavailable(job)


def test_refuses_additional_configured_share(job, probe_fixture):
    probe_fixture.instance["mounts"].append(
        {"location": "/outside", "mountPoint": "/outside"}
    )
    assert_unavailable(job)


@pytest.mark.parametrize("additional", [False, True])
def test_refuses_wrong_or_extra_live_share(job, probe_fixture, additional):
    other = f"lima-deadbeefdeadbeef {probe_fixture.root} virtiofs ro 0 0"
    if additional:
        probe_fixture.live.append(other)
    else:
        probe_fixture.live[0] = other
    assert_unavailable(job)


@pytest.mark.parametrize(
    "source,key,value",
    [
        ("instance", "name", "colima-other"),
        ("instance", "status", "Stopped"),
        ("info", "DefaultRuntime", "custom"),
        ("info", "Runtimes", {"other": {}}),
        ("info", "RuncCommit", {"ID": "b" * 40}),
    ],
)
def test_profile_refuses_different_runtime(job, probe_fixture, source, key, value):
    getattr(probe_fixture, source)[key] = value
    assert_unavailable(job)


@pytest.mark.parametrize("depth,mode", [(0, 0o770), (1, 0o777)])
def test_refuses_writable_staging_ancestors(job, probe_fixture, depth, mode):
    probe_fixture.root.parents[depth].chmod(mode)
    assert_unavailable(job)


def test_refuses_linked_staging_parent(job, probe_fixture):
    original = probe_fixture.root.parent
    target = original.rename(original.with_name("elsewhere"))
    original.symlink_to(target, target_is_directory=True)
    assert_unavailable(job)


@contextmanager
def temporary_acl(path, entry):
    subprocess.run(["/bin/chmod", "+a", entry, path], check=True)
    try:
        yield
    finally:
        subprocess.run(["/bin/chmod", "-a", entry, path], check=True)


@pytest.mark.skipif(sys.platform != "darwin", reason="real macOS extended ACL")
@pytest.mark.parametrize("level", ["home", "worker-parent", "staging"])
def test_mode_0700_cannot_hide_a_host_acl_grant(job, probe_fixture, level):
    root = probe_fixture.root
    ancestor = {
        "home": root.parent.parent,
        "worker-parent": root.parent,
        "staging": root,
    }[level]
    ancestor.chmod(0o700)
    # This ACL makes another principal able to mutate or inherit access to the
    # fixture tree even though group/other mode bits remain clear.
    entry = "group:everyone allow add_file,delete_child,file_inherit,directory_inherit"
    with temporary_acl(ancestor, entry):
        assert ancestor.stat().st_mode & 0o777 == 0o700
        assert_unavailable(job)
        assert not probe_fixture.args


@pytest.mark.skipif(sys.platform != "darwin", reason="real macOS extended ACL")
def test_mode_0700_and_standard_deny_delete_acl_still_pass(job, probe_fixture):
    root = probe_fixture.root
    with temporary_acl(root.parent.parent, "group:everyone deny delete"):
        control = worker._Control(time.monotonic() + 2, threading.Event())
        assert worker._probe(job, control).root == root


@pytest.mark.skipif(sys.platform != "darwin", reason="Darwin ACL capability")
@pytest.mark.parametrize("failure", ["unsupported-volume", "missing-api"])
def test_acl_probe_requires_positive_platform_support(
    job, probe_fixture, monkeypatch, failure
):
    from appprism import darwin_acl

    if failure == "unsupported-volume":
        monkeypatch.setattr(os, "fpathconf", lambda *args: 0)
    else:

        def missing():
            raise OSError("controlled missing API")

        monkeypatch.setattr(darwin_acl, "_libsystem", missing)
    assert_unavailable(job)
    assert not probe_fixture.args


@pytest.mark.parametrize("found", [True, False])
def test_interrupted_create_recovers_only_a_proven_owned_container(
    job, runtime, monkeypatch, found
):
    root, calls, success = runtime
    now = [100.0]
    monkeypatch.setattr(
        worker,
        "time",
        SimpleNamespace(
            monotonic=lambda: now[0],
            sleep=lambda delay: now.__setitem__(0, now[0] + delay),
        ),
    )
    lookups = []

    def command(argv, control, cap):
        control.check()
        if "create" in argv:
            calls.append(argv)
            raise TimeoutError
        if "ls" in argv:
            lookups.append(argv)
            if len(lookups) == 1:
                raise worker._CommandError
            return b"2" * 64 + b"\n" if found and len(lookups) > 2 else b""
        return success(argv, control, cap)

    monkeypatch.setattr(worker, "_command", command)
    result = worker.supervise(job, inputs(job))
    create = calls[0]
    name = create[create.index("--name") + 1]
    label = create[create.index("--label") + 1]
    assert len(lookups) >= 3
    assert all(
        f"name=^/{name}$" in lookup and "label=" + label in lookup for lookup in lookups
    )
    if found:
        assert result.status == "partial"
        assert len(calls) == 2 and calls[-1][-1] == "2" * 64
    else:
        assert result.status == "failed" and "cleanup" in result.reason
        assert len(calls) == 1
        assert now[0] == pytest.approx(105.0)
    assert not list(root.iterdir())


@pytest.mark.parametrize(
    "oom,exit_code,cleanup_ok,status,reason",
    [
        (True, 137, True, "partial", "memory limit"),
        (False, 137, True, "failed", "exit code 137"),
        (False, 2, True, "failed", "exit code 2"),
        (True, 137, False, "failed", "cleanup"),
    ],
)
def test_observes_owned_worker_exit_before_removal(
    job, runtime, monkeypatch, oom, exit_code, cleanup_ok, status, reason
):
    root, calls, success = runtime

    def command(argv, control, cap):
        if "start" in argv:
            calls.append(argv)
            raise worker._CommandError
        if "inspect" in argv:
            calls.append(argv)
            return json.dumps(
                {"Status": "exited", "OOMKilled": oom, "ExitCode": exit_code}
            ).encode()
        if "rm" in argv and not cleanup_ok:
            calls.append(argv)
            raise worker._CommandError
        return success(argv, control, cap)

    monkeypatch.setattr(worker, "_command", command)
    result = worker.supervise(job, inputs(job))
    assert result.status == status and reason in result.reason and not result.files
    assert len(calls) == 4 and "inspect" in calls[-2] and "rm" in calls[-1]
    assert calls[-2][-1] == calls[-1][-1] == "1" * 64
    assert not list(root.iterdir())


@pytest.mark.parametrize("count", [1, 20])
@pytest.mark.parametrize("boundary", ["old-floor", "one-short", "exact"])
def test_rejects_impossible_output_ceiling_and_accepts_exact_minimum(
    job, runtime, monkeypatch, count, boundary
):
    sources = {digest(bytes([i])): bytes([i]) for i in range(count)}
    job = replace(job, member_sha256=tuple(sources))

    def minimum(job):
        document = {
            "schema_version": 1,
            "job": json.loads(job.to_json()),
            "status": "failed",
            "files": [],
        }
        raw = json.dumps(document, separators=(",", ":")).encode()
        stream = archive(raw, members=())
        size = 512 * (3 + (len(raw) + 511) // 512)
        return stream[:size]

    limit = len(minimum(job))
    root, calls, _ = runtime
    budget = {"old-floor": 2048, "one-short": limit - 1, "exact": limit}[boundary]
    request = replace(job, limits=replace(job.limits, output_bytes=budget))
    stream = minimum(request)

    def command(argv, control, cap):
        calls.append(argv)
        if "create" in argv:
            return b"1" * 64
        if "start" in argv:
            return stream
        if "inspect" in argv:
            return b'{"Status":"exited","ExitCode":0,"OOMKilled":false}'
        assert "rm" in argv
        return argv[-1].encode()

    monkeypatch.setattr(worker, "_command", command)
    result = worker.supervise(request, {k: io.BytesIO(v) for k, v in sources.items()})
    if budget < limit:
        assert result.status == "unavailable" and not calls
    else:
        assert result.reason == "worker reported failure"
        assert len(calls) == 4
    assert not list(root.iterdir())


def test_overlong_json_integer_is_a_result_error(job):
    raw = json.dumps(document(job)).replace('"size": 16', '"size": ' + "1" * 5000)
    with pytest.raises(ResultError):
        validate_result(job, archive(raw.encode()))


def test_private_staging_cleanup_failure_discards_valid_result(
    job, runtime, monkeypatch
):
    root, _, _ = runtime
    cleanup = worker.tempfile.TemporaryDirectory.cleanup

    def fail_cleanup(self):
        cleanup(self)
        raise OSError("fixture cleanup error")

    monkeypatch.setattr(worker.tempfile.TemporaryDirectory, "cleanup", fail_cleanup)
    result = worker.supervise(job, inputs(job))
    assert result.status == "failed" and not result.files
    assert result.reason.startswith("staging cleanup unconfirmed")
    assert not list(root.iterdir())


@pytest.mark.parametrize(
    "field", ["command", "entrypoint", "mount", "environment", "network", "host_path"]
)
def test_job_cannot_override_runtime_options(job, field):
    from appprism.worker_manifest import ManifestError

    job_data = json.loads(job.to_json())
    job_data[field] = "/tmp/example"
    with pytest.raises(ManifestError):
        JobManifest.from_json(json.dumps(job_data).encode())


def test_unknown_runtime_revision_cannot_be_approved(job, probe_fixture, monkeypatch):
    monkeypatch.setattr(
        worker, "_VALIDATED", replace(worker._VALIDATED, runc_commit="N/A")
    )
    probe_fixture.info["RuncCommit"]["ID"] = "N/A"
    with pytest.raises(worker._Unavailable):
        worker._probe(job, worker._Control(time.monotonic() + 2, threading.Event()))


def test_lima_cli_reads_dedicated_colima_store(tmp_path, monkeypatch):
    monkeypatch.setattr(worker, "_BIN", tmp_path)
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "other"))
    cli = tmp_path / "limactl"
    cli.symlink_to(sys.executable)
    result = worker._command(
        [str(cli), "-c", "import os; print(os.environ['LIMA_HOME'])"],
        worker._Control(time.monotonic() + 3, threading.Event()),
        1024,
    )
    assert result.decode().strip() == str(Path.home() / ".colima" / "_lima")
