"""macOS 15 Colima/VZ capability smoke test; never runs APK-aware tools."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import time
import uuid
from collections.abc import Sequence
from pathlib import Path

IMAGE = (
    "python:3.13-alpine@sha256:"
    "9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e"
)
PINNED_RUNTIME_VERSIONS = {
    "colima": "0.10.3",
    "lima": "2.3.0",
    "docker": "29.10.1",
}
PROBE_SCRIPT = """\
import json, os, resource, socket
from pathlib import Path

config = json.loads(Path('/input/config.json').read_text())
assert os.geteuid() == 1000, f'unexpected uid: {os.geteuid()}'
assert Path('/input/fixture.txt').read_text() == 'owned fixture\\n'

try:
    Path('/input/should-not-write').write_text('bad')
except OSError:
    pass
else:
    raise AssertionError('read-only input accepted a write')

Path('/job/output.txt').write_text('job output\\n')
try:
    Path('/tmp/rootfs-write').write_text('bad')
except OSError:
    pass
else:
    raise AssertionError('read-only root filesystem accepted a write')

Path('/job/etc-link').symlink_to('/etc/passwd')
try:
    Path('/job/etc-link').write_text('bad')
except OSError:
    pass
else:
    raise AssertionError('symlink escaped into read-only root filesystem')

for path in config['host_sentinels']:
    try:
        Path(path).read_bytes()
    except (FileNotFoundError, PermissionError):
        pass
    else:
        raise AssertionError(f'host sentinel is visible: {path}')

try:
    socket.getaddrinfo('example.com', 443)
except OSError:
    pass
else:
    raise AssertionError('DNS unexpectedly succeeded')
try:
    socket.create_connection(('1.1.1.1', 443), timeout=1)
except OSError:
    pass
else:
    raise AssertionError('direct TCP unexpectedly succeeded')

assert Path('/sys/fs/cgroup/memory.max').read_text().strip() == '536870912'
quota, period = map(int, Path('/sys/fs/cgroup/cpu.max').read_text().split())
assert 0 < quota <= period, f'CPU limit is not at most one CPU: {quota}/{period}'
assert Path('/sys/fs/cgroup/pids.max').read_text().strip() == '64'
assert resource.getrlimit(resource.RLIMIT_FSIZE)[0] == 1048576
assert resource.getrlimit(resource.RLIMIT_NOFILE)[0] == 64
print('read-only input, writable job, host sentinels, egress, and limits: PASS')
"""
TIMEOUT_SCRIPT = """\
import os, time
if os.fork() == 0:
    open('/job/child-started', 'w').close()
    time.sleep(60)
else:
    open('/job/parent-started', 'w').close()
    time.sleep(60)
"""


def build_container_command(
    *,
    name: str,
    image: str,
    input_dir: Path,
    output_dir: Path,
    script: str,
    docker_context: str | None = None,
    extra_env: dict[str, str] | None = None,
    additional_mounts: Sequence[str] = (),
) -> list[str]:
    command = ["docker"]
    if docker_context:
        command.extend(["--context", docker_context])
    command.extend(
        [
            "run",
            "--name",
            name,
            "--network",
            "none",
            "--read-only",
            "--memory=512m",
            "--cpus=1",
            "--pids-limit=64",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=1000:1000",
            "--ulimit",
            "nofile=64:64",
            "--ulimit",
            "fsize=1048576:1048576",
            "--mount",
            f"type=bind,src={input_dir},dst=/input,readonly",
            "--mount",
            f"type=bind,src={output_dir},dst=/job",
        ]
    )
    for mount in additional_mounts:
        command.extend(["--mount", mount])
    for key, value in (extra_env or {}).items():
        command.extend(["--env", f"{key}={value}"])
    command.extend(["--workdir", "/job", image, "python", script])
    return command


def run_named_container(
    command: Sequence[str],
    *,
    name: str,
    timeout_seconds: float,
    docker_context: str | None = None,
    expected_failure_contains: str | None = None,
) -> bool:
    """Run and always force-remove a named container; return whether timed out."""
    timed_out = False
    failure: Exception | None = None
    try:
        result = subprocess.run(
            list(command),
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        if expected_failure_contains:
            output = result.stdout + result.stderr
            if result.returncode == 0 or expected_failure_contains not in output:
                failure = RuntimeError(
                    "container did not fail at the expected negative control"
                )
        elif result.returncode:
            failure = RuntimeError(
                f"container exited {result.returncode}: {result.stderr[-2000:]}"
            )
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        prefix = ["docker"]
        if docker_context:
            prefix.extend(["--context", docker_context])
        subprocess.run(
            [*prefix, "rm", "-f", name],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        remaining = subprocess.run(
            [
                *prefix,
                "ps",
                "-a",
                "--filter",
                f"name=^{name}$",
                "--format",
                "{{.Names}}",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if remaining.returncode or remaining.stdout.strip():
            raise RuntimeError(f"container remains after cleanup: {name}") from failure
    if failure:
        raise failure
    return timed_out


def cleanup_profile(
    *,
    profile: str,
    docker_context: str,
    shared_root: Path,
    sentinel_root: Path,
    start_attempted: bool,
) -> None:
    """Best-effort every cleanup step, then fail if any boundary remains uncertain."""
    errors: list[str] = []
    if start_attempted:
        docker = ["docker", "--context", docker_context]
        colima = ["colima", "--profile", profile]
        try:
            listing = subprocess.run(
                [*docker, "ps", "-aq"],
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            if listing.returncode:
                errors.append(f"docker ps failed: {listing.stderr[-1000:]}")
            else:
                for container_id in listing.stdout.splitlines():
                    try:
                        removed = subprocess.run(
                            [*docker, "rm", "-f", container_id],
                            capture_output=True,
                            text=True,
                            check=False,
                            timeout=30,
                        )
                        if removed.returncode:
                            errors.append(
                                f"docker rm failed for {container_id}: {removed.stderr[-1000:]}"
                            )
                    except (subprocess.TimeoutExpired, OSError) as exc:
                        errors.append(f"docker rm failed for {container_id}: {exc}")
                try:
                    remaining = subprocess.run(
                        [*docker, "ps", "-aq"],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=20,
                    )
                    if remaining.returncode or remaining.stdout.strip():
                        errors.append(
                            "containers remain before Colima VM deletion: "
                            f"{remaining.stdout[-1000:]} {remaining.stderr[-1000:]}"
                        )
                except (subprocess.TimeoutExpired, OSError) as exc:
                    errors.append(f"container postcondition failed: {exc}")
        except (subprocess.TimeoutExpired, OSError) as exc:
            errors.append(f"docker container listing failed: {exc}")

        for action, args in (
            ("stop", [*colima, "stop"]),
            ("delete", [*colima, "delete", "--data", "--force"]),
        ):
            try:
                result = subprocess.run(
                    args,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=120,
                )
                if result.returncode:
                    errors.append(f"Colima {action} failed: {result.stderr[-1000:]}")
            except (subprocess.TimeoutExpired, OSError) as exc:
                errors.append(f"Colima {action} failed: {exc}")
        try:
            profiles = subprocess.run(
                ["colima", "list", "--json"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            if profiles.returncode:
                errors.append(
                    f"Colima profile listing failed: {profiles.stderr[-1000:]}"
                )
            else:
                records = [
                    json.loads(line)
                    for line in profiles.stdout.splitlines()
                    if line.strip()
                ]
                if any(record.get("name") == profile for record in records):
                    errors.append(f"Colima profile remains after deletion: {profile}")
        except (json.JSONDecodeError, subprocess.TimeoutExpired, OSError) as exc:
            errors.append(f"Colima profile postcondition failed: {exc}")

    for path in (shared_root, sentinel_root):
        try:
            shutil.rmtree(path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            errors.append(f"could not remove host fixture directory {path}: {exc}")

    if errors:
        raise RuntimeError("cleanup failed: " + "; ".join(errors))


def _run(command: Sequence[str], *, timeout: float = 120) -> str:
    result = subprocess.run(
        list(command), check=True, capture_output=True, text=True, timeout=timeout
    )
    return result.stdout


def _verify_host() -> None:
    version = platform.mac_ver()[0]
    if platform.machine() != "arm64" or not version.startswith("15."):
        raise RuntimeError(
            f"requires macOS 15 arm64; got macOS {version} {platform.machine()}"
        )
    if not os.environ.get("RUNNER_TEMP"):
        raise RuntimeError("RUNNER_TEMP is required")


def _verify_runtime_versions() -> None:
    outputs = {
        "colima": _run(["colima", "version"]),
        "lima": _run(["limactl", "--version"]),
        "docker": _run(["docker", "--version"]),
    }
    for tool, version in PINNED_RUNTIME_VERSIONS.items():
        if not re.search(rf"(?<![0-9])v?{re.escape(version)}(?![0-9])", outputs[tool]):
            raise RuntimeError(
                f"unsupported {tool} version; expected {version}, got {outputs[tool].strip()}"
            )
    print("pinned Colima/Lima/Docker versions: PASS")


def _verify_mounts(colima_prefix: list[str], shared_root: Path) -> None:
    mounts = _run([*colima_prefix, "ssh", "--", "cat", "/proc/mounts"])
    virtiofs = [line for line in mounts.splitlines() if "virtiofs" in line.split()]
    if len(virtiofs) != 1 or str(shared_root) not in virtiofs[0]:
        raise RuntimeError(
            f"expected only the dedicated virtiofs mount, got: {virtiofs}"
        )


def _docker_prefix(context: str) -> list[str]:
    return ["docker", "--context", context]


def _wait_for_files(paths: Sequence[Path], *, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(path.is_file() for path in paths):
            return
        time.sleep(0.1)
    raise RuntimeError(f"timeout fixture did not create readiness files: {paths}")


def _verify_timeout_tree(
    *,
    context: str,
    image: str,
    input_dir: Path,
    output_dir: Path,
) -> None:
    name = f"appprism-timeout-{uuid.uuid4().hex[:12]}"
    command = build_container_command(
        name=name,
        image=image,
        input_dir=input_dir,
        output_dir=output_dir,
        script="/input/timeout_probe.py",
        docker_context=context,
    )
    # Detached start lets the supervisor prove both forked processes are alive
    # before the outer docker-wait client is timed out and the guest is removed.
    command.insert(command.index("run") + 1, "--detach")
    result = subprocess.run(
        command, check=True, capture_output=True, text=True, timeout=30
    )
    if not result.stdout.strip():
        raise RuntimeError("detached timeout fixture did not return a container ID")
    try:
        _wait_for_files(
            [output_dir / "parent-started", output_dir / "child-started"], timeout=15
        )
        process_table = _run([*_docker_prefix(context), "top", name], timeout=10)
        if sum(1 for line in process_table.splitlines()[1:] if line.strip()) < 2:
            raise RuntimeError(
                "timeout fixture did not have a parent and child process"
            )
        if not run_named_container(
            [*_docker_prefix(context), "wait", name],
            name=name,
            timeout_seconds=1,
            docker_context=context,
        ):
            raise RuntimeError("outer supervisor did not time out the process tree")
    finally:
        prefix = _docker_prefix(context)
        subprocess.run(
            [*prefix, "rm", "-f", name], check=False, capture_output=True, text=True
        )
    remaining = _run([*_docker_prefix(context), "ps", "-a", "--format", "{{.Names}}"])
    if name in remaining.splitlines():
        raise RuntimeError(f"timeout guest remains after cleanup: {name}")


def main() -> int:
    _verify_host()
    _verify_runtime_versions()
    run_id = os.environ.get("GITHUB_RUN_ID", "local")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    profile = f"appprism-isolation-{run_id}-{attempt}"
    context = f"colima-{profile}"
    shared_root = (
        Path(os.environ["RUNNER_TEMP"]) / f"appprism-isolation-{uuid.uuid4().hex}"
    )
    sentinel_root = Path.home() / f".appprism-isolation-{uuid.uuid4().hex}"
    input_dir = shared_root / "input"
    output_dir = shared_root / "output"
    control_input = shared_root / "control-input"
    control_output = shared_root / "control-output"
    control_home = shared_root / "control-home"
    colima_prefix = ["colima", "--profile", profile]
    start_attempted = False
    try:
        input_dir.mkdir(parents=True)
        output_dir.mkdir()
        output_dir.chmod(0o777)
        (input_dir / "fixture.txt").write_text("owned fixture\n")
        (input_dir / "config.json").write_text(
            json.dumps(
                {
                    "host_sentinels": [
                        str(sentinel_root / "home-secret"),
                        str(sentinel_root / ".ssh" / "id_appprism_probe"),
                        str(sentinel_root / ".git" / "credentials"),
                    ]
                }
            )
        )
        (input_dir / "probe.py").write_text(PROBE_SCRIPT)
        (input_dir / "timeout_probe.py").write_text(TIMEOUT_SCRIPT)

        control_input.mkdir()
        control_output.mkdir()
        control_output.chmod(0o777)
        control_home.mkdir()
        shutil.copyfile(input_dir / "fixture.txt", control_input / "fixture.txt")
        shutil.copyfile(input_dir / "probe.py", control_input / "probe.py")
        control_sentinels = [
            ("home-secret", "owned control sentinel\n"),
            (".ssh/id_appprism_probe", "owned control ssh sentinel\n"),
            (".git/credentials", "owned control git sentinel\n"),
        ]
        control_paths = []
        for relative, content in control_sentinels:
            path = control_home / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
            path.chmod(0o444)
            control_paths.append(str(Path("/probe-home") / relative))
        (control_input / "config.json").write_text(
            json.dumps({"host_sentinels": control_paths})
        )

        sentinel_root.mkdir(mode=0o755)
        for path, content in (
            (sentinel_root / "home-secret", "owned sentinel\n"),
            (sentinel_root / ".ssh" / "id_appprism_probe", "owned ssh sentinel\n"),
            (sentinel_root / ".git" / "credentials", "owned git sentinel\n"),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
            path.chmod(0o444)

        start_attempted = True
        _run(
            [
                *colima_prefix,
                "start",
                "--activate=false",
                "--vm-type=vz",
                "--mount-type=virtiofs",
                f"--mount={shared_root}:w",
                "--cpus=2",
                "--memory=4",
                "--disk=20",
            ],
            timeout=600,
        )
        _verify_mounts(colima_prefix, shared_root)
        _run([*_docker_prefix(context), "pull", IMAGE], timeout=300)

        name = f"appprism-probe-{uuid.uuid4().hex[:12]}"
        command = build_container_command(
            name=name,
            image=IMAGE,
            input_dir=input_dir,
            output_dir=output_dir,
            script="/input/probe.py",
            docker_context=context,
        )
        if run_named_container(
            command, name=name, timeout_seconds=60, docker_context=context
        ):
            raise RuntimeError("capability fixture exceeded its 60 second limit")
        if (output_dir / "output.txt").read_text() != "job output\n":
            raise RuntimeError("worker could not write to its output directory")

        control_name = f"appprism-control-{uuid.uuid4().hex[:12]}"
        control_command = build_container_command(
            name=control_name,
            image=IMAGE,
            input_dir=control_input,
            output_dir=control_output,
            script="/input/probe.py",
            docker_context=context,
            additional_mounts=[
                f"type=bind,src={control_home},dst=/probe-home,readonly"
            ],
        )
        if run_named_container(
            control_command,
            name=control_name,
            timeout_seconds=60,
            docker_context=context,
            expected_failure_contains="host sentinel is visible: /probe-home/home-secret",
        ):
            raise RuntimeError("permissive sentinel control exceeded its time limit")

        _verify_timeout_tree(
            context=context,
            image=IMAGE,
            input_dir=input_dir,
            output_dir=output_dir,
        )
        print("Colima/VZ isolation smoke passed on macOS 15 arm64")
        return 0
    finally:
        cleanup_profile(
            profile=profile,
            docker_context=context,
            shared_root=shared_root,
            sentinel_root=sentinel_root,
            start_attempted=start_attempted,
        )


if __name__ == "__main__":
    raise SystemExit(main())
