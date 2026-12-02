import json
import os
import signal
import socket
import subprocess
import sys
import time
from importlib.metadata import version
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import pytest

from appprism import cli
from appprism.worker_supervisor import WorkerReadiness


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "localhost"])
def test_cli_rejects_non_loopback_bind(host):
    result = subprocess.run(
        [sys.executable, "-m", "appprism.cli", "serve", "--host", host, "--port", "0"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert result.returncode == 2, result.stderr
    assert "127.0.0.1" in result.stderr


def test_cli_reports_version():
    result = subprocess.run(
        [sys.executable, "-m", "appprism.cli", "--version"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"AppPrism {version('appprism')}"


@pytest.mark.parametrize("release_opener", [False, True])
def test_open_uses_loopback_and_stops_cleanly(tmp_path, release_opener):
    opened_url = tmp_path / "opened-url"
    script = """
import signal
import sys
import threading
import webbrowser
from pathlib import Path

release_opener = threading.Event()
signal.signal(signal.SIGUSR1, lambda *_: release_opener.set())

def record_browser_url(url):
    opened_url = Path(sys.argv[1])
    pending = opened_url.with_suffix(".pending")
    pending.write_text(url, encoding="utf-8")
    pending.replace(opened_url)
    release_opener.wait()
    opened_url.with_suffix(".released").touch()
    return True

webbrowser.open = record_browser_url
from appprism.cli import main
raise SystemExit(main(["open"]))
"""
    with subprocess.Popen(
        [sys.executable, "-c", script, os.fspath(opened_url)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "APPPRISM_DATA_DIR": os.fspath(tmp_path / "appprism-data")},
    ) as service:
        try:
            url = _wait_for_browser_url(opened_url, service)
            parsed = urlsplit(url)
            assert parsed.scheme == "http"
            assert parsed.hostname == "127.0.0.1"
            assert parsed.port
            assert len(parsed.fragment) == 43
            assert parsed.fragment.isascii()
            released_marker = opened_url.with_suffix(".released")
            with urlopen(f"http://{parsed.netloc}/healthz", timeout=2) as response:
                assert response.status == 200
                assert response.read() == b'{"status":"ok"}'
                assert response.headers["Referrer-Policy"] == "no-referrer"

            exchange_url = f"http://{parsed.netloc}/api/session"
            wrong_origin = Request(
                exchange_url,
                data=b"",
                headers={
                    "Origin": "http://attacker.example",
                    "X-AppPrism-Bootstrap": parsed.fragment,
                },
                method="POST",
            )
            with pytest.raises(HTTPError) as rejected:
                urlopen(wrong_origin, timeout=2)
            assert rejected.value.code == 403

            request = Request(
                exchange_url,
                data=b"",
                headers={
                    "Origin": f"http://{parsed.netloc}",
                    "X-AppPrism-Bootstrap": parsed.fragment,
                },
                method="POST",
            )
            with urlopen(request, timeout=2) as response:
                token = json.loads(response.read())["access_token"]
                assert response.headers["Cache-Control"] == "no-store"

            replay = Request(
                exchange_url,
                data=b"",
                headers={
                    "Origin": f"http://{parsed.netloc}",
                    "X-AppPrism-Bootstrap": parsed.fragment,
                },
                method="POST",
            )
            with pytest.raises(HTTPError) as rejected:
                urlopen(replay, timeout=2)
            assert rejected.value.code == 401

            api_url = f"http://{parsed.netloc}/api/private"
            with pytest.raises(HTTPError) as rejected:
                urlopen(api_url, timeout=2)
            assert rejected.value.code == 401
            authenticated = Request(
                api_url,
                headers={
                    "Origin": f"http://{parsed.netloc}",
                    "Authorization": f"Bearer {token}",
                },
            )
            with pytest.raises(HTTPError) as rejected:
                urlopen(authenticated, timeout=2)
            assert rejected.value.code == 404
            assert not released_marker.exists()

            if release_opener:
                service.send_signal(signal.SIGUSR1)
                deadline = time.monotonic() + 2
                while not released_marker.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert released_marker.exists()

            service.send_signal(signal.SIGINT)
            _, stderr = service.communicate(timeout=5)
            assert service.returncode == 0, stderr
            assert parsed.fragment not in stderr
            assert token not in stderr
            with pytest.raises(OSError):
                socket.create_connection(("127.0.0.1", parsed.port), timeout=1)
        finally:
            if service.poll() is None:
                service.kill()
                service.communicate(timeout=5)


def test_browser_open_failure_does_not_log_bootstrap_secret(tmp_path):
    opened_url = tmp_path / "opened-url"
    script = """
import sys
import webbrowser
from pathlib import Path

def fail_to_open(url):
    Path(sys.argv[1]).write_text(url, encoding="utf-8")
    return False

webbrowser.open = fail_to_open
from appprism.cli import main
raise SystemExit(main(["open"]))
"""
    result = subprocess.run(
        [sys.executable, "-c", script, os.fspath(opened_url)],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
        env={**os.environ, "APPPRISM_DATA_DIR": os.fspath(tmp_path / "appprism-data")},
    )

    assert result.returncode == 1, result.stderr
    secret = urlsplit(opened_url.read_text(encoding="utf-8")).fragment
    assert len(secret) == 43
    assert secret not in result.stderr
    assert "rerun `appprism open`" in result.stderr


@pytest.mark.parametrize(
    "ui_ready,worker_ready", [(True, True), (False, True), (True, False)]
)
def test_doctor_reports_readiness_and_fails_for_missing_prerequisites(
    monkeypatch, tmp_path, capsys, ui_ready, worker_ready
):
    if ui_ready:
        (tmp_path / "index.html").write_text("<html></html>")
    monkeypatch.setattr(cli, "_web_root", lambda: tmp_path)
    monkeypatch.setattr(
        cli,
        "worker_readiness",
        lambda: WorkerReadiness(worker_ready, "fixture worker diagnostic"),
    )
    monkeypatch.setattr(
        cli.socket, "socket", lambda *a, **k: pytest.fail("opened port")
    )
    code = cli.main(["doctor", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert code == (0 if ui_ready and worker_ready else 1)
    assert report["status"] == ("ready" if code == 0 else "unavailable")
    assert report["checks"]["browser_ui"]["available"] is ui_ready
    assert report["checks"]["analysis_worker"] == {
        "available": worker_ready,
        "reason": "fixture worker diagnostic",
    }
    if not ui_ready:
        assert "npm --prefix web run build" in report["checks"]["browser_ui"]["reason"]


@pytest.fixture
def setup_environment(monkeypatch, tmp_path):
    pin = SimpleNamespace(
        host_version="27.2.1", image_sha256="e" * 64, image_id="sha256:" + "e" * 64
    )
    monkeypatch.setattr(cli, "validated_worker", lambda: pin)
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setattr(cli.os, "uname", lambda: SimpleNamespace(machine="arm64"))
    monkeypatch.setattr(cli.platform, "mac_ver", lambda: ("27.2.1", (), ""))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(cli, "files", lambda package: tmp_path)
    (tmp_path / "worker-image.tar").write_bytes(b"owned fixture, not an image")
    original_is_file = Path.is_file
    monkeypatch.setattr(
        Path,
        "is_file",
        lambda path: path.parent == Path("/opt/homebrew/bin") or original_is_file(path),
    )
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        if argv[-1] == "version":
            stdout = "colima version 0.10.3\n"
        elif argv[-1] == "--version":
            stdout = (
                "limactl version 2.3.0\n"
                if argv[0].endswith("limactl")
                else "Docker version 29.10.1, build fixture\n"
            )
        elif "inspect" in argv:
            stdout = pin.image_id + "\n"
        else:
            stdout = ""
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    monkeypatch.setattr(cli.subprocess, "run", run)
    return calls


def test_setup_checks_packaged_image_before_provisioning(
    setup_environment, tmp_path, capsys
):
    (tmp_path / "worker-image.tar").unlink()
    assert cli.main(["setup-worker"]) == 1
    assert "worker image is missing" in capsys.readouterr().err
    assert not setup_environment
    assert not (tmp_path / ".appprism-worker").exists()


@pytest.mark.parametrize("ready", [True, False])
def test_setup_verifies_runtime_and_ignores_environment_overrides(
    setup_environment, monkeypatch, tmp_path, capsys, ready
):
    monkeypatch.setenv("COLIMA_HOME", "/unrelated-colima")
    monkeypatch.setenv("LIMA_HOME", "/unrelated-lima")
    monkeypatch.setenv("DOCKER_CONTEXT", "unrelated-context")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.invalid:8080")
    checks = []

    def readiness():
        checks.append(True)
        return WorkerReadiness(ready, "unexpected VM shares")

    monkeypatch.setattr(cli, "worker_readiness", readiness)
    assert cli.main(["setup-worker"]) == (0 if ready else 1)
    assert checks == [True]
    output = capsys.readouterr()
    if ready:
        assert "worker verified" in output.out
    else:
        assert "unexpected VM shares" in output.err
        assert not output.out
    for argv, kwargs in setup_environment:
        assert kwargs["env"]["HOME"] == str(tmp_path)
        assert "COLIMA_HOME" not in kwargs["env"]
        assert "DOCKER_CONTEXT" not in kwargs["env"]
        assert kwargs["env"]["DOCKER_CONFIG"] == "/var/empty"
        assert kwargs["env"]["HTTPS_PROXY"] == "http://proxy.example.invalid:8080"
        if argv[0].endswith("limactl"):
            assert kwargs["env"]["LIMA_HOME"] == str(tmp_path / ".colima" / "_lima")
        else:
            assert "LIMA_HOME" not in kwargs["env"]


def _wait_for_browser_url(path: Path, service: subprocess.Popen[str]) -> str:
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if path.exists():
            return path.read_text(encoding="utf-8")
        if service.poll() is not None:
            _, stderr = service.communicate()
            pytest.fail(f"AppPrism exited before opening its browser: {stderr}")
        time.sleep(0.02)
    pytest.fail("AppPrism did not open its browser")
