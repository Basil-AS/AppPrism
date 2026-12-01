import os
import signal
import socket
import subprocess
import sys
import time
from importlib.metadata import version
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen

import pytest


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
    ) as service:
        try:
            url = _wait_for_browser_url(opened_url, service)
            parsed = urlsplit(url)
            assert parsed.scheme == "http"
            assert parsed.hostname == "127.0.0.1"
            assert parsed.port
            released_marker = opened_url.with_suffix(".released")
            with urlopen(f"http://{parsed.netloc}/healthz", timeout=2) as response:
                assert response.status == 200
                assert response.read() == b'{"status":"ok"}'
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
            with pytest.raises(OSError):
                socket.create_connection(("127.0.0.1", parsed.port), timeout=1)
        finally:
            if service.poll() is None:
                service.kill()
                service.communicate(timeout=5)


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
