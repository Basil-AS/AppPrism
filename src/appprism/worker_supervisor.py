"""Service-owned Colima/VZ worker boundary for the packaged alpha runtime.

Call supervise off the request thread, with already opened, trusted local blob
streams. Job data cannot select runtime executables, paths, flags or an image
repository. A release approval requires independent supported-host isolation
evidence and tool, image and configuration provenance.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

from .archive import MAX_EXPANDED_BYTES, MAX_MEMBER_BYTES
from .darwin_acl import has_restrictive_acl
from .worker_manifest import JobManifest, decode_strict_json
from .worker_result import (
    MAX_OUTPUT_BYTES,
    ResultError,
    StageResult,
    minimum_result_bytes,
    validate_result,
)

_BIN = Path("/opt/homebrew/bin")
_PROFILE = "appprism-worker"
_OCI_RUNTIME = "runc"
_RUNC_ID = re.compile(
    r"(?:[a-f0-9]{40}|[a-f0-9]{64}|v[0-9]+\.[0-9]+\.[0-9]+"
    r"(?:-[A-Za-z0-9][A-Za-z0-9.+-]{0,63})?)\Z"
)


@dataclass(frozen=True)
class _ValidatedWorker:
    host_version: str
    server_version: str
    runc_commit: str
    image_id: str
    image_sha256: str
    config_sha256: str
    tool_name: str
    tool_version: str


# Service release data, never set from a manifest, environment or API request.
def _load_validated_worker() -> _ValidatedWorker | None:
    try:
        raw = json.loads(
            files("appprism").joinpath("worker-runtime.json").read_text("utf-8")
        )
    except (FileNotFoundError, ModuleNotFoundError, json.JSONDecodeError, OSError):
        return None
    expected = {
        "schema_version",
        "host_version",
        "server_version",
        "runc_commit",
        "image_id",
        "image_sha256",
        "config_sha256",
        "tool_name",
        "tool_version",
    }
    if type(raw) is not dict or set(raw) != expected or raw["schema_version"] != 1:
        return None
    values = {key: value for key, value in raw.items() if key != "schema_version"}
    if not all(isinstance(value, str) and value for value in values.values()):
        return None
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", values["image_id"]):
        return None
    if not re.fullmatch(r"[a-f0-9]{64}", values["image_sha256"]):
        return None
    if any(
        not re.fullmatch(r"[a-f0-9]{64}", values[key]) for key in ("config_sha256",)
    ):
        return None
    return _ValidatedWorker(**values)


# Release data is generated alongside the pinned worker image at package build.
_VALIDATED: _ValidatedWorker | None = _load_validated_worker()


def validated_worker() -> _ValidatedWorker | None:
    """Return the immutable worker pin bundled with this AppPrism build."""

    return _VALIDATED


@dataclass(frozen=True)
class WorkerReadiness:
    available: bool
    reason: str


def worker_readiness() -> WorkerReadiness:
    """Inspect the pinned runtime without importing inputs or starting a job."""

    if _VALIDATED is not None:
        from .worker import analysis_config_sha256

        if _VALIDATED.config_sha256 != analysis_config_sha256():
            return WorkerReadiness(
                False,
                "Packaged worker does not match this analysis configuration. "
                "Rebuild and package the worker from the current source, then "
                "run appprism setup-worker. For a release, reinstall its complete wheel.",
            )
    control = _Control(time.monotonic() + 8, threading.Event())
    try:
        _probe_runtime(control)
    except _Unavailable as exc:
        return WorkerReadiness(False, str(exc))
    except TimeoutError:
        return WorkerReadiness(
            False,
            "Worker inspection timed out. Check the appprism-worker Colima profile "
            "and retry appprism doctor.",
        )
    return WorkerReadiness(True, "Pinned analysis worker is ready.")


class _Unavailable(Exception):
    pass


class _OutputLimit(Exception):
    pass


class _CommandError(Exception):
    pass


class _Cancelled(Exception):
    pass


@dataclass(frozen=True)
class _Control:
    deadline: float
    cancel: threading.Event

    def check(self) -> None:
        if self.cancel.is_set():
            raise _Cancelled
        if time.monotonic() >= self.deadline:
            raise TimeoutError


@dataclass(frozen=True)
class _Runtime:
    root: Path
    endpoint: str
    page_size: int
    cpus: int
    memory_bytes: int

    def docker(self, *args: str) -> list[str]:
        return [str(_BIN / "docker"), "--host", self.endpoint, *args]


def _command(argv: list[str], control: _Control, cap: int) -> bytes:
    """Bound both output pipes together. Never forward diagnostics or stdin."""
    control.check()
    env = {
        "HOME": str(Path.home()),
        "PATH": f"{_BIN}:/usr/bin:/bin",
        "LC_ALL": "C",
        "DOCKER_CONFIG": "/var/empty",
    }
    if argv[0] == str(_BIN / "limactl"):
        # Colima v0.10.3's dedicated Lima store, independent of user environment.
        env["LIMA_HOME"] = str(Path.home() / ".colima" / "_lima")
    with subprocess.Popen(
        argv,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        env=env,
        cwd="/",
    ) as process:
        try:
            stdout = bytearray()
            remaining = cap
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                selector.register(process.stderr, selectors.EVENT_READ)
                while selector.get_map() or process.poll() is None:
                    control.check()
                    wait = min(0.05, max(0, control.deadline - time.monotonic()))
                    for key, _ in selector.select(wait):
                        data = os.read(key.fd, min(65536, remaining + 1))
                        if not data:
                            selector.unregister(key.fileobj)
                            continue
                        remaining -= len(data)
                        if remaining < 0:
                            raise _OutputLimit
                        if key.fileobj is process.stdout:
                            stdout.extend(data)
            if process.returncode:
                raise _CommandError
            return bytes(stdout)
        except BaseException:
            # Killing the client process does not remove a daemon-owned job.
            # The caller separately issues rm --force for its exact container.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise


def _image(job: JobManifest) -> str:
    return f"appprism/worker:sha256-{job.image_sha256}"


def _check_staging_path(home: Path, root: Path) -> None:
    if root.resolve() != root or any(c in str(root) for c in ',:"\n\r\\'):
        raise _Unavailable("invalid private staging root")
    # Walk from the trusted owner outward. A writable parent permits renaming
    # even when the child directory itself has mode 0700.
    for directory in (home, root.parent, root):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            entry = os.fstat(fd)
            if (
                entry.st_uid != os.getuid()
                or entry.st_mode & 0o022
                or not has_restrictive_acl(fd)
            ):
                raise _Unavailable("unsafe or unverified staging directory access")
            if directory == root and stat.S_IMODE(entry.st_mode) != 0o700:
                raise _Unavailable("invalid private staging root")
        finally:
            os.close(fd)


def _probe(job: JobManifest, control: _Control) -> _Runtime:
    pin = _VALIDATED
    if pin is None:
        return _probe_runtime(control)
    if (
        job.image_sha256,
        job.config_sha256,
        job.tool_name,
        job.tool_version,
    ) != (
        pin.image_sha256,
        pin.config_sha256,
        pin.tool_name,
        pin.tool_version,
    ):
        raise _Unavailable(
            "image, tool or configuration differs from validated release"
        )
    return _probe_runtime(control)


def _probe_runtime(control: _Control) -> _Runtime:
    pin = _VALIDATED
    if pin is None:
        raise _Unavailable(
            "This installation has no packaged analysis worker. Install the macOS "
            "release wheel, then run appprism setup-worker. A source checkout "
            "requires a separately built and packaged worker."
        )
    if (platform.mac_ver()[0], platform.machine()) != (pin.host_version, "arm64"):
        raise _Unavailable(
            f"This worker requires Apple Silicon macOS {pin.host_version}. "
            "The current host does not match the validated runtime."
        )

    root = Path.home() / ".appprism-worker" / "staging"
    endpoint = "unix://" + str(Path.home() / ".colima" / _PROFILE / "docker.sock")
    colima = [str(_BIN / "colima"), "--profile", _PROFILE]
    docker = [str(_BIN / "docker"), "--host", endpoint]
    # Bound total inspection time even for a missing/misconfigured daemon.
    probe_control = _Control(
        min(control.deadline, time.monotonic() + 8), control.cancel
    )

    def read(argv: list[str]) -> str:
        try:
            return _command(argv, probe_control, 64 << 10).decode("utf-8").strip()
        except TimeoutError:
            raise
        except (OSError, _CommandError) as exc:
            raise _Unavailable(
                f"{Path(argv[0]).name} could not inspect the dedicated worker. "
                "Run appprism setup-worker, then retry appprism doctor."
            ) from exc

    def metadata(argv: list[str]):
        return decode_strict_json(read(argv).encode("utf-8"))

    try:
        _check_staging_path(Path.home(), root)
        if read([*colima, "version"]).splitlines()[0] != "colima version 0.10.3":
            raise _Unavailable("This worker requires Colima 0.10.3.")
        if read([str(_BIN / "limactl"), "--version"]) != "limactl version 2.3.0":
            raise _Unavailable("This worker requires Lima 2.3.0.")
        if read([*docker, "--version"]).split(",")[0] != "Docker version 29.10.1":
            raise _Unavailable("This worker requires Docker CLI 29.10.1.")
        status = metadata([*colima, "status", "--json"])
        expected = {
            "driver": "macOS Virtualization.Framework",
            "runtime": "docker",
            "arch": "aarch64",
            "mount_type": "virtiofs",
            "docker_socket": endpoint,
            "kubernetes": False,
        }
        if any(status[key] != value for key, value in expected.items()):
            raise _Unavailable("dedicated VZ Docker profile unavailable")
        cpus, memory = status["cpu"], status["memory"]
        if any(type(n) is not int or n <= 0 for n in (cpus, memory)):
            raise _Unavailable("missing VM resource capacity")
        # Inspect the resolved config for Colima's named Lima instance. A guest
        # mount point alone says nothing about which host directory it exposes.
        instance_id = f"colima-{_PROFILE}"
        instance = metadata(
            [
                str(_BIN / "limactl"),
                "list",
                instance_id,
                "--format",
                "json",
                "--yq",
                '{"name": .name, "status": .status, "vmType": .vmType, "mounts": .config.mounts}',
            ]
        )
        if (
            instance["name"] != instance_id
            or instance["status"] != "Running"
            or instance["vmType"] != "vz"
        ):
            raise _Unavailable("configured Lima VZ instance unavailable")
        (share,) = instance["mounts"]
        if Path(share["location"]) != root or Path(share["mountPoint"]) != root:
            raise _Unavailable("unexpected host-to-guest share")
        # Lima 2.3.0 MountTag binds the live VZ share to both resolved paths.
        mount_point = share["mountPoint"]
        tag = (
            "lima-" + hashlib.sha256(f"{root}:{mount_point}".encode()).hexdigest()[:16]
        )
        mounts = [
            line.split()
            for line in read([*colima, "ssh", "--", "cat", "/proc/mounts"]).splitlines()
        ]
        shares = [
            m
            for m in mounts
            if m[2] in ("virtiofs", "9p", "cifs", "nfs", "nfs4")
            or m[2] == "fuse"
            or m[2].startswith("fuse.")
        ]
        if len(shares) != 1 or shares[0][:3] != [tag, str(root), "virtiofs"]:
            raise _Unavailable("unexpected VM shares")
        page_size = int(read([*colima, "ssh", "--", "getconf", "PAGESIZE"]))
        if page_size not in (4096, 16384, 65536):
            raise _Unavailable("unknown guest page size")
        info = metadata([*docker, "info", "--format", "{{json .}}"])
        if (
            info["ServerVersion"] != pin.server_version
            or info["DefaultRuntime"] != _OCI_RUNTIME
            or not isinstance(info["Runtimes"], dict)
            or not isinstance(info["Runtimes"].get(_OCI_RUNTIME), dict)
            or not _RUNC_ID.fullmatch(pin.runc_commit)
            or info["RuncCommit"]["ID"] != pin.runc_commit
            or info["CgroupVersion"] != "2"
            or info["OSType"] != "linux"
            or "name=seccomp,profile=builtin" not in info["SecurityOptions"]
            or not all(
                info[k] is True
                for k in (
                    "CpuCfsPeriod",
                    "CpuCfsQuota",
                    "MemoryLimit",
                    "SwapLimit",
                    "PidsLimit",
                )
            )
        ):
            raise _Unavailable("Docker security or quota capability mismatch")
        (image,) = metadata(
            [*docker, "image", "inspect", f"appprism/worker:sha256-{pin.image_sha256}"]
        )
        if (
            image["Id"] != pin.image_id
            or image["Architecture"] != "arm64"
            or image["Os"] != "linux"
            or image["Config"].get("Volumes")
        ):
            raise _Unavailable("local worker image configuration mismatch")
    except TimeoutError:
        raise
    except FileNotFoundError as exc:
        raise _Unavailable(
            "Worker prerequisites or staging directory are missing. "
            "Run appprism setup-worker, then retry appprism doctor."
        ) from exc
    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        IndexError,
        KeyError,
        _CommandError,
        _OutputLimit,
        RecursionError,
    ) as exc:
        raise _Unavailable("could not verify the pinned runtime and image") from exc
    return _Runtime(root, endpoint, page_size, cpus, memory)


def _admit(job: JobManifest, runtime: _Runtime) -> None:
    limits = job.limits
    if not (
        10 <= limits.cpu_capacity_millicores <= min(4000, 1000 * runtime.cpus)
        and 6 << 20 <= limits.memory_bytes <= min(2 << 30, runtime.memory_bytes)
        and limits.memory_bytes % runtime.page_size == 0
        and limits.max_processes <= 256
        and limits.wall_time_seconds <= 3600
        and limits.guest_storage_bytes <= limits.memory_bytes
        and limits.guest_storage_bytes % runtime.page_size == 0
        and minimum_result_bytes(job) <= limits.output_bytes <= MAX_OUTPUT_BYTES
    ):
        raise _Unavailable("requested resource ceilings are unsupported")


def _stage(
    inputs: Mapping[str, BinaryIO], job: JobManifest, path: Path, control: _Control
) -> None:
    if set(inputs) != set(job.member_sha256):
        raise ValueError("input set mismatch")
    path.mkdir(mode=0o700)
    total = 0
    for digest in job.member_sha256:
        source = inputs[digest]
        dest = path / digest
        size = 0
        sha = hashlib.sha256()
        with dest.open("xb") as target:
            while True:
                control.check()
                chunk = source.read(1 << 20)
                if not chunk:
                    break
                size += len(chunk)
                total += len(chunk)
                if size > MAX_MEMBER_BYTES or total > MAX_EXPANDED_BYTES:
                    raise ValueError("staged input exceeds import budget")
                sha.update(chunk)
                target.write(chunk)
        if sha.hexdigest() != digest:
            raise ValueError("input digest mismatch")
        dest.chmod(0o444)
    manifest_path = path / "job.json"
    manifest_path.write_bytes(job.to_json())
    manifest_path.chmod(0o444)
    # Only this subtree is visible in the guest. The host parent remains 0700.
    path.chmod(0o755)


def _create(
    runtime: _Runtime, job: JobManifest, name: str, label: str, inputs: Path
) -> list[str]:
    limits = job.limits
    cores, milli = divmod(limits.cpu_capacity_millicores, 1000)
    return runtime.docker(
        "create",
        "--name",
        name,
        "--label",
        label,
        "--pull=never",
        f"--runtime={_OCI_RUNTIME}",
        "--network=none",
        "--read-only",
        "--user=1000:1000",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--ipc=none",
        "--log-driver=none",
        "--no-healthcheck",
        "--restart=no",
        f"--cpus={cores}.{milli:03}",
        f"--memory={limits.memory_bytes}",
        f"--memory-swap={limits.memory_bytes}",
        f"--pids-limit={limits.max_processes}",
        "--ulimit",
        "nofile=64:64",
        "--mount",
        f"type=bind,src={inputs},dst=/input,readonly",
        "--tmpfs",
        f"/output:rw,noexec,nosuid,nodev,size={limits.guest_storage_bytes},uid=1000,gid=1000,mode=0700",
        "--workdir=/output",
        _image(job),
        "--protocol=1",
    )


def _container_id(reply: bytes) -> str:
    value = reply.strip()
    if not re.fullmatch(rb"[0-9a-f]{64}", value):
        raise _CommandError
    return value.decode("ascii")


def _worker_result(
    runtime: _Runtime, job: JobManifest, container_id: str, control: _Control
) -> StageResult:
    try:
        stream = _command(
            runtime.docker("start", "--attach", container_id),
            control,
            job.limits.output_bytes,
        )
    except _CommandError:
        stream = None

    # A CLI error, including status 137, cannot by itself identify an OOM kill.
    # Ask the daemon for only the three lifecycle fields of this exact container.
    template = (
        '{"Status":{{json .State.Status}},"OOMKilled":{{json .State.OOMKilled}},'
        '"ExitCode":{{json .State.ExitCode}}}'
    )
    try:
        state = decode_strict_json(
            _command(
                runtime.docker(
                    "container", "inspect", "--format", template, container_id
                ),
                control,
                1024,
            )
        )
        status, oom, code = state["Status"], state["OOMKilled"], state["ExitCode"]
        if (
            status != "exited"
            or type(oom) is not bool
            or type(code) is not int
            or not 0 <= code <= 255
        ):
            raise _CommandError
    except (ValueError, KeyError, TypeError, _CommandError, _OutputLimit):
        return StageResult("failed", "worker exit state unconfirmed")
    if oom:
        return StageResult("partial", "worker memory limit reached")
    if code:
        return StageResult("failed", f"worker failed with exit code {code}")
    if stream is None:
        return StageResult("failed", "worker output attachment failed")
    return validate_result(job, stream)


def _recover_id(runtime: _Runtime, name: str, label: str, cleanup: _Control) -> str:
    query = runtime.docker(
        "container",
        "ls",
        "--all",
        "--no-trunc",
        "--filter",
        f"name=^/{name}$",
        "--filter",
        f"label={label}",
        "--format",
        "{{.ID}}",
    )
    while True:
        cleanup.check()
        try:
            reply = _command(query, cleanup, 1024)
        except (OSError, _CommandError):
            # A transient daemon disconnect leaves ownership unresolved.
            reply = b""
        if reply.strip():
            return _container_id(reply)
        # ContainerCreate can outlive a disconnected CLI. Wait for daemon
        # registration within the same bounded cleanup window.
        time.sleep(max(0, min(0.1, cleanup.deadline - time.monotonic())))


def _execute(
    runtime: _Runtime, job: JobManifest, path: Path, control: _Control
) -> StageResult:
    # A fresh service-generated name prevents collisions across retries of a job.
    name = f"appprism-{uuid4().hex}"
    label = f"org.appprism.invocation={uuid4().hex}"
    command = _create(runtime, job, name, label, path)
    control.check()
    container_id = None
    try:
        container_id = _container_id(_command(command, control, 1024))
        result = _worker_result(runtime, job, container_id, control)
    finally:
        cleanup = _Control(time.monotonic() + 5, threading.Event())
        try:
            if container_id is None:
                # A disconnected create may already have reached the daemon.
                # Never remove an unrelated container on a name collision.
                container_id = _recover_id(runtime, name, label, cleanup)
            reply = _command(
                runtime.docker("rm", "--force", "--volumes", container_id),
                cleanup,
                1024,
            )
            if reply.strip() != container_id.encode():
                raise _CommandError
        except (OSError, _CommandError, _OutputLimit) as exc:
            raise _CleanupError(f"container cleanup unconfirmed for {name}") from exc
    control.check()
    return result


class _CleanupError(Exception):
    pass


def supervise(
    job: JobManifest,
    inputs: Mapping[str, BinaryIO],
    *,
    cancel: threading.Event | None = None,
) -> StageResult:
    control = _Control(
        time.monotonic() + min(job.limits.wall_time_seconds, 3600),
        cancel or threading.Event(),
    )
    try:
        control.check()
        runtime = _probe(job, control)
        _admit(job, runtime)
        staging = tempfile.TemporaryDirectory(prefix="job-", dir=runtime.root)
        try:
            path = Path(staging.name) / "input"
            _stage(inputs, job, path, control)
            result = _execute(runtime, job, path, control)
        finally:
            try:
                staging.cleanup()
            except OSError as exc:
                raise _CleanupError(
                    f"staging cleanup unconfirmed for {Path(staging.name).name}"
                ) from exc
        return result
    except _Unavailable as exc:
        return StageResult("unavailable", str(exc))
    except _CleanupError as exc:
        return StageResult("failed", str(exc))
    except _Cancelled:
        return StageResult("cancelled", "job cancelled")
    except TimeoutError:
        return StageResult("partial", "wall time limit reached")
    except _OutputLimit:
        return StageResult("partial", "worker output limit reached")
    except ResultError:
        return StageResult("failed", "invalid worker result")
    except _CommandError:
        return StageResult("failed", "worker runtime command failed")
    except (OSError, ValueError):
        return StageResult("failed", "input verification or staging failed")
