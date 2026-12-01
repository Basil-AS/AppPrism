import subprocess
from pathlib import Path

import pytest

from scripts.isolation_smoke import (
    IMAGE,
    NETWORK_CLIENT_SCRIPT,
    NETWORK_SERVER_SCRIPT,
    PROBE_SCRIPT,
    _validate_private_container_ip,
    build_container_command,
    build_network_create_command,
    cleanup_profile,
    run_named_container,
)


def test_fixture_image_is_pinned_by_sha256_digest():
    reference, digest = IMAGE.split("@", maxsplit=1)

    assert reference == "python:3.13-alpine"
    assert digest.startswith("sha256:")
    assert len(digest.removeprefix("sha256:")) == 64


def test_runtime_version_drift_fails_closed(monkeypatch):
    from scripts import isolation_smoke

    expected = {
        "colima": "colima version 0.10.3",
        "lima": "limactl version 2.3.0",
        "docker": "Docker version 29.10.0, build fixture",
    }
    monkeypatch.setattr(
        isolation_smoke,
        "_run",
        lambda command: expected[{"limactl": "lima"}.get(command[0], command[0])],
    )
    isolation_smoke._verify_runtime_versions()

    expected["docker"] = "Docker version 30.0.0, build fixture"
    with pytest.raises(RuntimeError, match="unsupported docker version"):
        isolation_smoke._verify_runtime_versions()


def test_container_command_has_least_privilege_mounts_and_limits(tmp_path: Path):
    command = build_container_command(
        name="apprism-probe-123",
        image="python:3.13-alpine@sha256:0123456789abcdef",
        input_dir=tmp_path / "input",
        output_dir=tmp_path / "output",
        script="/input/probe.py",
    )

    assert "--network" in command
    assert command[command.index("--network") + 1] == "none"
    assert "--read-only" in command
    assert "--cap-drop=ALL" in command
    assert "--user=1000:1000" in command
    assert "--memory=512m" in command
    assert "--cpus=1" in command
    assert "--pids-limit=64" in command
    ulimits = [
        command[i + 1] for i, part in enumerate(command[:-1]) if part == "--ulimit"
    ]
    assert "nofile=64:64" in ulimits
    assert "fsize=1048576:1048576" in ulimits
    mounts = [
        command[i + 1] for i, part in enumerate(command[:-1]) if part == "--mount"
    ]
    assert f"type=bind,src={tmp_path / 'input'},dst=/input,readonly" in mounts
    assert f"type=bind,src={tmp_path / 'output'},dst=/job" in mounts


def test_network_controls_use_internal_network_then_network_none(tmp_path: Path):
    network_name = "apprism-owned-network"
    create = build_network_create_command(
        name=network_name, docker_context="colima-apprism"
    )
    positive = build_container_command(
        name="apprism-network-positive",
        image=IMAGE,
        input_dir=tmp_path / "input",
        output_dir=tmp_path / "output",
        script="/input/network_probe.py",
        docker_context="colima-apprism",
        network_mode=network_name,
    )
    negative = build_container_command(
        name="apprism-network-negative",
        image=IMAGE,
        input_dir=tmp_path / "input",
        output_dir=tmp_path / "output",
        script="/input/network_probe.py",
        docker_context="colima-apprism",
    )

    assert create == [
        "docker",
        "--context",
        "colima-apprism",
        "network",
        "create",
        "--internal",
        "--driver",
        "bridge",
        network_name,
    ]
    assert positive[positive.index("--network") + 1] == network_name
    assert negative[negative.index("--network") + 1] == "none"
    assert positive[-2:] == negative[-2:] == ["python", "/input/network_probe.py"]
    assert "-p" not in positive and "--publish" not in positive
    assert "-p" not in negative and "--publish" not in negative


def test_network_control_fixtures_are_owned_and_only_use_private_addresses():
    compile(PROBE_SCRIPT, "isolation_probe.py", "exec")
    compile(NETWORK_CLIENT_SCRIPT, "network_probe.py", "exec")
    compile(NETWORK_SERVER_SCRIPT, "network_server.py", "exec")

    assert "host = config['host']" in NETWORK_CLIENT_SCRIPT
    assert "server_ip = config['server_ip']" in NETWORK_CLIENT_SCRIPT
    assert "AppPrism owned network fixture" in NETWORK_SERVER_SCRIPT
    assert "example.com" not in PROBE_SCRIPT
    assert "1.1.1.1" not in PROBE_SCRIPT
    assert "example.com" not in NETWORK_CLIENT_SCRIPT
    assert "1.1.1.1" not in NETWORK_CLIENT_SCRIPT


@pytest.mark.parametrize("address", ["10.2.3.4", "172.30.0.2", "192.168.10.8"])
def test_internal_server_ip_must_be_rfc1918(address):
    _validate_private_container_ip(address)


@pytest.mark.parametrize("address", ["1.1.1.1", "127.0.0.1", "2001:db8::1", "bad-ip"])
def test_network_control_rejects_non_private_server_ip(address):
    with pytest.raises(RuntimeError, match="IP"):
        _validate_private_container_ip(address)


def test_timeout_force_removes_named_container_and_checks_postcondition(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[0] == "docker" and command[1] == "run":
            raise subprocess.TimeoutExpired(command, timeout=1)
        if command[0:3] == ["docker", "ps", "-a"]:
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("scripts.isolation_smoke.subprocess.run", fake_run)
    timed_out = run_named_container(
        ["docker", "run", "--name", "apprism-probe-123"],
        name="apprism-probe-123",
        timeout_seconds=1,
    )

    assert timed_out is True
    assert calls[1] == ["docker", "rm", "-f", "apprism-probe-123"]
    assert calls[2][:3] == ["docker", "ps", "-a"]


def test_timeout_cleanup_fails_when_container_remains(monkeypatch):
    def fake_run(command, **kwargs):
        if command[0] == "docker" and command[1] == "run":
            raise subprocess.TimeoutExpired(command, timeout=1)
        if command[0:3] == ["docker", "ps", "-a"]:
            return subprocess.CompletedProcess(
                command, 0, stdout="apprism-probe-123\n", stderr=""
            )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("scripts.isolation_smoke.subprocess.run", fake_run)
    with pytest.raises(RuntimeError, match="container remains"):
        run_named_container(
            ["docker", "run", "--name", "apprism-probe-123"],
            name="apprism-probe-123",
            timeout_seconds=1,
        )


def test_expected_negative_control_requires_its_specific_failure(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[0] == "docker" and command[1] == "run":
            return subprocess.CompletedProcess(
                command,
                1,
                stdout="",
                stderr="AssertionError: host sentinel is visible: /probe-home/home-secret",
            )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("scripts.isolation_smoke.subprocess.run", fake_run)
    assert (
        run_named_container(
            ["docker", "run", "--name", "apprism-control-123"],
            name="apprism-control-123",
            timeout_seconds=1,
            expected_failure_contains="host sentinel is visible: /probe-home/home-secret",
        )
        is False
    )

    def wrong_failure(command, **kwargs):
        if command[0] == "docker" and command[1] == "run":
            return subprocess.CompletedProcess(
                command, 1, stdout="", stderr="unexpected fixture error"
            )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("scripts.isolation_smoke.subprocess.run", wrong_failure)
    with pytest.raises(RuntimeError, match="expected negative control"):
        run_named_container(
            ["docker", "run", "--name", "apprism-control-123"],
            name="apprism-control-123",
            timeout_seconds=1,
            expected_failure_contains="host sentinel is visible: /probe-home/home-secret",
        )


def test_only_dedicated_job_directory_may_be_a_virtiofs_mount(tmp_path, monkeypatch):
    from scripts import isolation_smoke

    monkeypatch.setattr(
        isolation_smoke,
        "_run",
        lambda command: f"virtiofs0 {tmp_path} virtiofs rw 0 0\n",
    )
    isolation_smoke._verify_mounts(["colima", "--profile", "test"], tmp_path)

    monkeypatch.setattr(
        isolation_smoke,
        "_run",
        lambda command: (
            f"virtiofs0 {tmp_path} virtiofs rw 0 0\n"
            "virtiofs1 /Users/runner virtiofs rw 0 0\n"
        ),
    )
    with pytest.raises(RuntimeError, match="dedicated virtiofs mount"):
        isolation_smoke._verify_mounts(["colima", "--profile", "test"], tmp_path)


def test_cleanup_still_deletes_vm_and_host_fixtures_after_timeouts(
    tmp_path, monkeypatch
):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[:3] == ["docker", "--context", "colima-profile"] and command[
            3:5
        ] == ["ps", "-aq"]:
            raise subprocess.TimeoutExpired(command, timeout=1)
        if command[:3] == ["colima", "--profile", "profile"] and command[3] in {
            "stop",
            "delete",
        }:
            raise subprocess.TimeoutExpired(command, timeout=1)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("scripts.isolation_smoke.subprocess.run", fake_run)
    shared = tmp_path / "shared"
    sentinel = tmp_path / "sentinel"
    shared.mkdir()
    sentinel.mkdir()

    with pytest.raises(RuntimeError, match="cleanup failed"):
        cleanup_profile(
            profile="profile",
            docker_context="colima-profile",
            shared_root=shared,
            sentinel_root=sentinel,
            start_attempted=True,
        )

    assert [
        "colima",
        "--profile",
        "profile",
        "delete",
        "--data",
        "--force",
    ] in calls
    assert not shared.exists()
    assert not sentinel.exists()


def test_cleanup_fails_if_colima_profile_still_exists(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    sentinel = tmp_path / "sentinel"
    shared.mkdir()
    sentinel.mkdir()

    def fake_run(command, **kwargs):
        if command == ["colima", "list", "--json"]:
            return subprocess.CompletedProcess(
                command,
                0,
                stdout='{"name":"profile","status":"Stopped"}\n',
                stderr="",
            )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("scripts.isolation_smoke.subprocess.run", fake_run)
    with pytest.raises(RuntimeError, match="profile remains after deletion"):
        cleanup_profile(
            profile="profile",
            docker_context="colima-profile",
            shared_root=shared,
            sentinel_root=sentinel,
            start_attempted=True,
        )

    assert not shared.exists()
    assert not sentinel.exists()


def test_run_error_includes_bounded_captured_stderr(monkeypatch):
    from scripts.isolation_smoke import _run

    def fake_run(command, **kwargs):
        raise subprocess.CalledProcessError(
            1, command, output="startup stdout", stderr="VZ startup cause"
        )

    monkeypatch.setattr("scripts.isolation_smoke.subprocess.run", fake_run)
    with pytest.raises(RuntimeError, match="VZ startup cause") as error:
        _run(["colima", "start"])

    assert "exit code 1" in str(error.value)
    assert "startup stdout" in str(error.value)


def test_cleanup_tolerates_missing_docker_context_but_deletes_profile(
    tmp_path, monkeypatch
):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[:3] == ["docker", "--context", "colima-profile"]:
            return subprocess.CompletedProcess(
                command,
                1,
                stdout="",
                stderr='context "colima-profile": context not found',
            )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("scripts.isolation_smoke.subprocess.run", fake_run)
    shared = tmp_path / "shared"
    sentinel = tmp_path / "sentinel"
    shared.mkdir()
    sentinel.mkdir()

    cleanup_profile(
        profile="profile",
        docker_context="colima-profile",
        shared_root=shared,
        sentinel_root=sentinel,
        start_attempted=True,
    )

    assert ["colima", "--profile", "profile", "delete", "--data", "--force"] in calls
    assert ["colima", "list", "--json"] in calls
    assert not shared.exists()
    assert not sentinel.exists()


def test_colima_start_error_includes_hostagent_log_tail(tmp_path, monkeypatch):
    from scripts import isolation_smoke

    log_dir = tmp_path / ".colima" / "_lima" / "colima-profile"
    log_dir.mkdir(parents=True)
    (log_dir / "ha.stderr.log").write_text("VZ hostagent detail\n")
    monkeypatch.setattr(isolation_smoke.Path, "home", lambda: tmp_path)

    diagnostics = isolation_smoke._colima_startup_diagnostics(
        ["colima", "--profile", "profile", "start"]
    )

    assert "VZ hostagent detail" in diagnostics
