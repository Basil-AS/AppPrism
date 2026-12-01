import subprocess
from pathlib import Path

import pytest

from scripts.isolation_smoke import (
    IMAGE,
    build_container_command,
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
        "docker": "Docker version 29.10.1, build fixture",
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
