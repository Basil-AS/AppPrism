"""Cross-platform capability-based worker supervision.

Backends (auto-detected, overridable via APPPRISM_WORKER_BACKEND):
1. docker / podman — hardened Linux container (--network=none, --read-only,
   --cap-drop=ALL, no-new-privileges, resource/PID limits, immutable image ID).
2. bwrap — Linux Bubblewrap namespace/network sandbox (if installed).
3. process_sandbox — isolated subprocess with minimal env, read-only staged
   input, rlimits, bounded stdout/stderr, and wall-time deadline. Explicitly
   marked as `isolation_level="process_sandbox"` and refused when
   `APPPRISM_REQUIRE_CONTAINER=1`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO
from uuid import uuid4

from .archive import MAX_EXPANDED_BYTES, MAX_MEMBER_BYTES
from .worker_manifest import JobManifest
from .worker_result import MAX_OUTPUT_BYTES, ResultError, StageResult, validate_result

WORKER_IMAGE_TAG = os.environ.get("APPPRISM_WORKER_IMAGE", "appprism/worker:v2")
DEFAULT_EXTRACTOR_NAME = "appprism-static"
DEFAULT_EXTRACTOR_VERSION = "2.0.0"
_STDERR_CAP = 64 * 1024
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class WorkerReadiness:
    available: bool
    reason: str
    backend: str = "none"
    isolation_level: str = "none"
    image_id: str | None = None
    capabilities: dict[str, Any] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()

    @property
    def image_sha256(self) -> str:
        return worker_runtime_sha256(self)


def worker_runtime_sha256(readiness: WorkerReadiness) -> str:
    """Return a valid 64-hex digest identifying the active worker runtime."""
    if readiness.image_id and readiness.image_id.startswith("sha256:"):
        candidate = readiness.image_id.removeprefix("sha256:")
        if _HEX64_RE.fullmatch(candidate):
            return candidate
    seed = f"{readiness.backend}:{DEFAULT_EXTRACTOR_NAME}:{DEFAULT_EXTRACTOR_VERSION}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class SupervisorResult:
    stage: StageResult
    backend: str
    isolation_level: str
    image_id: str | None = None


def _run_bounded(
    argv: list[str],
    *,
    env: dict[str, str],
    cwd: str,
    timeout: float,
    stdout_cap: int,
    stderr_cap: int = _STDERR_CAP,
    cancel: threading.Event | None = None,
) -> tuple[int, bytes, bytes]:
    """Run a command with separate stdout/stderr caps and zero CPU busy-spin."""
    deadline = time.monotonic() + max(0.1, timeout)
    cancel_ev = cancel or threading.Event()
    stdout = bytearray()
    stderr = bytearray()
    with subprocess.Popen(
        argv,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        env=env,
        cwd=cwd,
    ) as proc:
        try:
            with selectors.DefaultSelector() as sel:
                assert proc.stdout is not None and proc.stderr is not None
                sel.register(proc.stdout, selectors.EVENT_READ, data="out")
                sel.register(proc.stderr, selectors.EVENT_READ, data="err")
                while True:
                    if cancel_ev.is_set():
                        raise _CancelledError("job cancelled")
                    remaining_time = deadline - time.monotonic()
                    if remaining_time <= 0:
                        raise TimeoutError("wall time limit reached")
                    if not sel.get_map():
                        if proc.poll() is not None:
                            break
                        time.sleep(min(0.05, remaining_time))
                        continue
                    events = sel.select(min(0.05, remaining_time))
                    for key, _ in events:
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            sel.unregister(key.fileobj)
                            continue
                        if key.data == "out":
                            if len(stdout) + len(chunk) > stdout_cap:
                                raise _OutputLimitError("worker output limit reached")
                            stdout.extend(chunk)
                        else:
                            # Keep bounded tail of stderr without starving stdout cap.
                            if len(stderr) < stderr_cap:
                                stderr.extend(chunk[: stderr_cap - len(stderr)])
            return (
                proc.wait(timeout=max(0.1, deadline - time.monotonic())),
                bytes(stdout),
                bytes(stderr),
            )
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, OSError):
                proc.kill()
            proc.wait(timeout=2)
            raise


class _CancelledError(Exception):
    pass


class _OutputLimitError(Exception):
    pass


def _probe_container_cli(binary_name: str, image_tag: str) -> WorkerReadiness | None:
    exe = shutil.which(binary_name)
    if not exe:
        return None
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(Path.home()),
        "LC_ALL": "C",
    }
    try:
        code, out, _err = _run_bounded(
            [exe, "info", "--format", "{{json .}}"],
            env=env,
            cwd="/",
            timeout=5.0,
            stdout_cap=256 * 1024,
        )
        if code != 0:
            return None
        info = json.loads(out.decode("utf-8", "replace"))
        if info.get("OSType") not in ("linux", None) and binary_name == "docker":
            return None
        security_options = info.get("SecurityOptions") or []
        if not isinstance(security_options, list):
            security_options = []
        seccomp = any(
            isinstance(opt, str) and "seccomp" in opt.lower()
            for opt in security_options
        )
        memory_limit = info.get("MemoryLimit") is True
        pids_limit = info.get("PidsLimit") is True
        cgroup_version = (
            str(info["CgroupVersion"])
            if info.get("CgroupVersion") is not None
            else None
        )
        capabilities: dict[str, Any] = {
            "memory_limit": memory_limit,
            "pids_limit": pids_limit,
            "seccomp": seccomp,
            "cgroup_version": cgroup_version,
        }
        warnings: list[str] = []
        if not memory_limit:
            warnings.append("container runtime does not report MemoryLimit support")
        if not pids_limit:
            warnings.append("container runtime does not report PidsLimit support")
        if not seccomp:
            warnings.append("container runtime does not report seccomp support")
        icode, iout, _ierr = _run_bounded(
            [exe, "image", "inspect", image_tag, "--format", "{{.Id}}"],
            env=env,
            cwd="/",
            timeout=5.0,
            stdout_cap=1024,
        )
        if icode != 0:
            return WorkerReadiness(
                available=False,
                reason=(
                    f"{binary_name} daemon is reachable, but image '{image_tag}' is not built. "
                    f"Run: {binary_name} build -t {image_tag} -f workers/Dockerfile ."
                ),
                backend=binary_name,
                isolation_level="none",
                capabilities=capabilities,
                warnings=tuple(warnings),
            )
        image_id = iout.decode("utf-8").strip()
        if not image_id.startswith("sha256:"):
            return None
        return WorkerReadiness(
            available=True,
            reason=f"Hardened {binary_name} container isolation ready ({image_tag}).",
            backend=binary_name,
            isolation_level="container",
            image_id=image_id,
            capabilities=capabilities,
            warnings=tuple(warnings),
        )
    except (OSError, ValueError, TimeoutError, _OutputLimitError):
        return None


def _probe_bwrap() -> WorkerReadiness | None:
    if sys.platform != "linux":
        return None
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return None
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
    try:
        code, _out, _err = _run_bounded(
            [
                bwrap,
                "--unshare-net",
                "--unshare-pid",
                "--die-with-parent",
                "--ro-bind",
                "/",
                "/",
                "--tmpfs",
                "/tmp",
                "--",
                "/bin/true",
            ],
            env=env,
            cwd="/",
            timeout=3.0,
            stdout_cap=1024,
        )
        if code != 0:
            return None
    except (OSError, ValueError, TimeoutError, _OutputLimitError):
        return None
    return WorkerReadiness(
        available=True,
        reason="Linux Bubblewrap (bwrap) namespace isolation ready.",
        backend="bwrap",
        isolation_level="namespace_sandbox",
    )


def _probe_process_sandbox() -> WorkerReadiness:
    return WorkerReadiness(
        available=True,
        reason=(
            "Isolated local subprocess sandbox ready (no network blocking; "
            "install Docker/Podman and build appprism/worker:v2 for container isolation)."
        ),
        backend="process",
        isolation_level="process_sandbox",
    )


def worker_readiness(
    *,
    preferred_backend: str | None = None,
    require_container: bool | None = None,
    image_tag: str | None = None,
) -> WorkerReadiness:
    """Discover the strongest available worker isolation backend on this host."""
    backend = (
        preferred_backend or os.environ.get("APPPRISM_WORKER_BACKEND") or "auto"
    ).lower()
    req_container = (
        require_container
        if require_container is not None
        else os.environ.get("APPPRISM_REQUIRE_CONTAINER", "") in ("1", "true", "yes")
    )
    tag = image_tag or os.environ.get("APPPRISM_WORKER_IMAGE") or WORKER_IMAGE_TAG

    if backend in ("docker", "podman"):
        probe = _probe_container_cli(backend, tag)
        if probe is not None:
            return probe
        return WorkerReadiness(
            available=False,
            reason=f"Requested container backend '{backend}' is unavailable.",
            backend=backend,
        )
    if backend == "bwrap":
        probe = _probe_bwrap()
        if probe is not None and not req_container:
            return probe
        return WorkerReadiness(
            available=False,
            reason="Bubblewrap backend is unavailable or disallowed by require-container.",
            backend="bwrap",
        )
    if backend == "process":
        if req_container:
            return WorkerReadiness(
                available=False,
                reason="Container isolation is required; process sandbox is disabled.",
                backend="process",
            )
        return _probe_process_sandbox()

    # Auto mode: prefer Docker -> Podman -> bwrap -> process sandbox
    missing_image_hint: WorkerReadiness | None = None
    for cli in ("docker", "podman"):
        probe = _probe_container_cli(cli, tag)
        if probe is not None:
            if probe.available:
                return probe
            missing_image_hint = probe
    if req_container:
        return missing_image_hint or WorkerReadiness(
            available=False,
            reason="Container isolation is required, but no Docker/Podman worker image is ready.",
            backend="container",
        )
    bwrap = _probe_bwrap()
    if bwrap is not None:
        return bwrap
    return _probe_process_sandbox()


def _stage_inputs(
    inputs: Mapping[str, BinaryIO],
    job: JobManifest,
    target_dir: Path,
    *,
    world_readable: bool = False,
) -> None:
    if set(inputs) != set(job.member_sha256):
        raise ValueError("input set mismatch")
    target_dir.mkdir(mode=0o700, exist_ok=True)
    file_mode = 0o444 if world_readable else 0o400
    dir_mode = 0o755 if world_readable else 0o700
    total = 0
    for digest in job.member_sha256:
        source = inputs[digest]
        dest = target_dir / digest
        size = 0
        sha = hashlib.sha256()
        with dest.open("xb") as fh:
            while chunk := source.read(1 << 20):
                size += len(chunk)
                total += len(chunk)
                if size > MAX_MEMBER_BYTES or total > MAX_EXPANDED_BYTES:
                    raise ValueError("staged input exceeds import budget")
                sha.update(chunk)
                fh.write(chunk)
        if sha.hexdigest() != digest:
            raise ValueError("input digest mismatch")
        dest.chmod(file_mode)
    manifest_file = target_dir / "job.json"
    manifest_file.write_bytes(job.to_json())
    manifest_file.chmod(file_mode)
    target_dir.chmod(dir_mode)


def _run_container(
    backend: str,
    image_id: str,
    job: JobManifest,
    input_dir: Path,
    *,
    cancel: threading.Event | None,
) -> StageResult:
    exe = shutil.which(backend)
    if not exe:
        return StageResult("unavailable", f"{backend} binary disappeared")
    limits = job.limits
    cores, milli = divmod(limits.cpu_capacity_millicores, 1000)
    cname = f"appprism-{uuid4().hex}"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(Path.home()),
        "LC_ALL": "C",
    }
    create_cmd = [
        exe,
        "create",
        "--name",
        cname,
        "--pull=never",
        "--network=none",
        "--read-only",
        "--user=1000:1000",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--ipc=none",
        "--log-driver=none",
        "--restart=no",
        f"--cpus={cores}.{milli:03}",
        f"--memory={limits.memory_bytes}",
        f"--memory-swap={limits.memory_bytes}",
        f"--pids-limit={limits.max_processes}",
        "--ulimit",
        "nofile=256:256",
        "--mount",
        f"type=bind,src={input_dir},dst=/input,readonly",
        "--tmpfs",
        f"/output:rw,noexec,nosuid,nodev,size={limits.guest_storage_bytes},uid=1000,gid=1000,mode=0700",
        "--workdir=/output",
        image_id,
        "--protocol=1",
    ]
    container_id: str | None = None
    try:
        c_code, c_out, c_err = _run_bounded(
            create_cmd, env=env, cwd="/", timeout=15.0, stdout_cap=4096, cancel=cancel
        )
        if c_code != 0:
            reason = (
                c_err.decode("utf-8", "replace").strip()[:160]
                or "container create failed"
            )
            return StageResult("failed", reason)
        container_id = c_out.decode("ascii", "ignore").strip()
        if not container_id:
            return StageResult("failed", "container daemon returned empty ID")

        s_code, s_out, s_err = _run_bounded(
            [exe, "start", "--attach", container_id],
            env=env,
            cwd="/",
            timeout=float(min(limits.wall_time_seconds, 3600)),
            stdout_cap=min(limits.output_bytes, MAX_OUTPUT_BYTES),
            cancel=cancel,
        )
        # Always check container OOMKilled separately from CLI exit status.
        oom_killed = False
        i_code, i_out, _ = _run_bounded(
            [
                exe,
                "container",
                "inspect",
                "--format",
                "{{json .State.OOMKilled}}",
                container_id,
            ],
            env=env,
            cwd="/",
            timeout=5.0,
            stdout_cap=128,
        )
        if i_code == 0 and i_out.strip() == b"true":
            oom_killed = True
        if oom_killed:
            return StageResult("partial", "worker memory limit reached")
        if s_code != 0:
            err_msg = s_err.decode("utf-8", "replace").strip()[:200]
            return StageResult("failed", err_msg or f"worker exited with code {s_code}")
        return validate_result(job, s_out)
    except _CancelledError:
        return StageResult("cancelled", "job cancelled")
    except TimeoutError:
        return StageResult("partial", "wall time limit reached")
    except _OutputLimitError:
        return StageResult("partial", "worker output limit reached")
    except ResultError as exc:
        return StageResult("failed", f"invalid worker result: {exc}")
    finally:
        if container_id:
            try:
                _run_bounded(
                    [exe, "rm", "--force", "--volumes", container_id],
                    env=env,
                    cwd="/",
                    timeout=10.0,
                    stdout_cap=4096,
                )
            except (OSError, TimeoutError, _OutputLimitError) as cleanup_exc:
                sys.stderr.write(
                    f"warning: container cleanup failed for {container_id[:12]}: {type(cleanup_exc).__name__}\n"
                )


def _run_process_sandbox(
    job: JobManifest,
    input_dir: Path,
    *,
    cancel: threading.Event | None,
    use_bwrap: bool = False,
) -> StageResult:
    src_root = str(Path(__file__).resolve().parents[1])
    wall = int(min(job.limits.wall_time_seconds, 3600))
    with tempfile.TemporaryDirectory(prefix="appprism-work-") as work_dir:
        path_env = "/usr/bin:/bin"
        if shutil.which("apksigner"):
            apksigner_dir = str(Path(shutil.which("apksigner") or "").parent)
            if apksigner_dir and apksigner_dir not in path_env.split(":"):
                path_env = f"{path_env}:{apksigner_dir}"
        env = {
            "PATH": path_env,
            "HOME": work_dir,
            "TMPDIR": work_dir,
            "PYTHONPATH": src_root,
            "PYTHONDONTWRITEBYTECODE": "1",
            "APPPRISM_INPUT_DIR": str(input_dir),
            "APPPRISM_RLIMIT_CPU": str(wall),
            "APPPRISM_RLIMIT_NOFILE": "256",
            "APPPRISM_RLIMIT_FSIZE": str(job.limits.guest_storage_bytes),
            "LC_ALL": "C",
        }
        if use_bwrap:
            bwrap = shutil.which("bwrap")
            assert bwrap
            env["APPPRISM_INPUT_DIR"] = "/tmp/input"
            env["HOME"] = "/tmp/work"
            env["TMPDIR"] = "/tmp/work"
            cmd = [
                bwrap,
                "--unshare-net",
                "--unshare-pid",
                "--die-with-parent",
                "--ro-bind",
                "/",
                "/",
                "--tmpfs",
                "/tmp",
                "--ro-bind",
                str(input_dir),
                "/tmp/input",
                "--bind",
                work_dir,
                "/tmp/work",
                "--chdir",
                "/tmp/work",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--",
                sys.executable,
                "-m",
                "appprism.worker",
                "--protocol=1",
            ]
        else:
            cmd = [sys.executable, "-m", "appprism.worker", "--protocol=1"]
        try:
            code, out, err = _run_bounded(
                cmd,
                env=env,
                cwd=work_dir,
                timeout=float(wall),
                stdout_cap=min(job.limits.output_bytes, MAX_OUTPUT_BYTES),
                cancel=cancel,
            )
        except _CancelledError:
            return StageResult("cancelled", "job cancelled")
        except TimeoutError:
            return StageResult("partial", "wall time limit reached")
        except _OutputLimitError:
            return StageResult("partial", "worker output limit reached")
        if code != 0:
            msg = err.decode("utf-8", "replace").strip()[:200]
            return StageResult("failed", msg or f"worker exited with code {code}")
        try:
            return validate_result(job, out)
        except ResultError as exc:
            return StageResult("failed", f"invalid worker result: {exc}")


def supervise_v2(
    job: JobManifest,
    inputs: Mapping[str, BinaryIO],
    *,
    cancel: threading.Event | None = None,
    preferred_backend: str | None = None,
    require_container: bool | None = None,
) -> SupervisorResult:
    """Run one analysis job using the strongest available isolation backend."""
    readiness = worker_readiness(
        preferred_backend=preferred_backend,
        require_container=require_container,
    )
    if not readiness.available:
        return SupervisorResult(
            StageResult("unavailable", readiness.reason),
            backend=readiness.backend,
            isolation_level="none",
        )
    is_container = readiness.backend in ("docker", "podman")
    with tempfile.TemporaryDirectory(prefix="appprism-stage-") as stage_root:
        os.chmod(stage_root, 0o755 if is_container else 0o700)
        input_dir = Path(stage_root) / "input"
        try:
            _stage_inputs(inputs, job, input_dir, world_readable=is_container)
        except (OSError, ValueError) as exc:
            return SupervisorResult(
                StageResult("failed", f"input staging failed: {exc}"),
                backend=readiness.backend,
                isolation_level=readiness.isolation_level,
                image_id=readiness.image_id,
            )
        if is_container:
            assert readiness.image_id is not None
            stage = _run_container(
                readiness.backend, readiness.image_id, job, input_dir, cancel=cancel
            )
        elif readiness.backend == "bwrap":
            stage = _run_process_sandbox(job, input_dir, cancel=cancel, use_bwrap=True)
        else:
            stage = _run_process_sandbox(job, input_dir, cancel=cancel, use_bwrap=False)
    return SupervisorResult(
        stage=stage,
        backend=readiness.backend,
        isolation_level=readiness.isolation_level,
        image_id=readiness.image_id,
    )


def supervise(
    job: JobManifest,
    inputs: Mapping[str, BinaryIO],
    *,
    cancel: threading.Event | None = None,
) -> StageResult:
    """Compatibility wrapper returning StageResult directly."""
    return supervise_v2(job, inputs, cancel=cancel).stage


def validated_worker() -> WorkerReadiness | None:
    """Return active worker readiness if available."""
    readiness = worker_readiness()
    return readiness if readiness.available else None
