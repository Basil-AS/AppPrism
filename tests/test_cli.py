import json
import os
import signal
import socket
import subprocess
import sys
import time
import zipfile
from importlib.metadata import version
from pathlib import Path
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
                body = json.loads(response.read())
                assert body["status"] == "ok"
                assert body["version"] == version("appprism")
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
    assert report["status"] == ("ready" if code == 0 else "degraded")
    assert report["checks"]["browser_ui"]["available"] is ui_ready
    assert report["checks"]["analysis_worker"]["available"] is worker_ready
    assert report["checks"]["analysis_worker"]["reason"] == "fixture worker diagnostic"
    assert report["checks"]["knowledge_base"]["rule_count"] >= 200
    if not ui_ready:
        assert "npm --prefix web run build" in report["checks"]["browser_ui"]["reason"]


def test_setup_worker_builds_cross_platform_image(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "_repo_root_if_checkout", lambda: tmp_path)
    monkeypatch.setattr(
        cli.shutil,
        "which",
        lambda name: "/usr/bin/docker" if name == "docker" else None,
    )
    seen = []

    def fake_run(argv, **kwargs):
        seen.append((argv, kwargs["cwd"]))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    monkeypatch.setattr(
        cli,
        "worker_readiness",
        lambda **kwargs: WorkerReadiness(
            True,
            "ready",
            backend="docker",
            isolation_level="container",
            image_id="sha256:" + "a" * 64,
        ),
    )
    assert (
        cli.main(
            ["setup-worker", "--backend", "docker", "--image", "appprism/worker:test"]
        )
        == 0
    )
    assert seen == [
        (
            [
                "docker",
                "build",
                "-t",
                "appprism/worker:test",
                "-f",
                "workers/Dockerfile",
                ".",
            ],
            tmp_path,
        )
    ]
    assert "Worker ready: docker (container)" in capsys.readouterr().out


def test_setup_worker_errors_when_no_container_cli(monkeypatch, capsys):
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    assert cli.main(["setup-worker"]) == 1
    assert "neither Docker nor Podman" in capsys.readouterr().err


def test_cli_import_list_analyze_export_diff_gc(tmp_path, capsys):
    data_dir = str(tmp_path / "catalog")
    apk1 = tmp_path / "one.apk"
    apk2 = tmp_path / "two.apk"
    with zipfile.ZipFile(apk1, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"stub")
        zf.writestr("assets/a.txt", b"https://app.adjust.com/v1")
    with zipfile.ZipFile(apk2, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"stub")
        zf.writestr(
            "assets/a.txt", b"https://app.adjust.com/v1 https://api.mixpanel.com/track"
        )

    assert cli.main(["import", str(apk1), "--data-dir", data_dir]) == 0
    imp_out = json.loads(capsys.readouterr().out)
    assert len(imp_out["imported"]) == 1

    assert cli.main(["list", "--json", "--data-dir", data_dir]) == 0
    lst_out = json.loads(capsys.readouterr().out)
    assert len(lst_out["items"]) == 1

    assert (
        cli.main(
            [
                "analyze",
                str(apk1),
                "--format",
                "json",
                "--backend",
                "process",
                "--data-dir",
                data_dir,
            ]
        )
        == 0
    )
    run1 = json.loads(capsys.readouterr().out)
    run1_id = run1["run_id"]

    assert (
        cli.main(
            [
                "analyze",
                str(apk2),
                "--format",
                "json",
                "--backend",
                "process",
                "--data-dir",
                data_dir,
            ]
        )
        == 0
    )
    run2 = json.loads(capsys.readouterr().out)
    run2_id = run2["run_id"]

    assert (
        cli.main(["diff", run1_id, run2_id, "--format", "json", "--data-dir", data_dir])
        == 0
    )
    diff_out = json.loads(capsys.readouterr().out)
    assert "api.mixpanel.com" in diff_out["domains"]["added"]

    sarif_path = tmp_path / "out.sarif.json"
    assert (
        cli.main(
            [
                "export",
                run2_id,
                "--format",
                "sarif",
                "--output",
                str(sarif_path),
                "--data-dir",
                data_dir,
            ]
        )
        == 0
    )
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"

    assert cli.main(["gc", "--data-dir", data_dir]) == 0
    gc_out = json.loads(capsys.readouterr().out)
    assert "removed_blobs" in gc_out


def _wait_for_browser_url(path: Path, service: subprocess.Popen[str]) -> str:
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if path.exists():
            return path.read_text(encoding="utf-8")
        if service.poll() is not None:
            stdout, stderr = service.communicate(timeout=2)
            raise AssertionError(
                f"service exited early: {service.returncode}\nstdout: {stdout}\nstderr: {stderr}"
            )
        time.sleep(0.05)
    raise AssertionError("browser opener was not called")
