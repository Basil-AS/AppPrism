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


def test_open_uses_loopback_and_stops_cleanly(tmp_path):
    opened_url = tmp_path / "opened-url"
    script = """
import sys
import webbrowser
from pathlib import Path

def record_browser_url(url):
    opened_url = Path(sys.argv[1])
    pending = opened_url.with_suffix(".pending")
    pending.write_text(url, encoding="utf-8")
    pending.replace(opened_url)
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
            with urlopen(f"http://{parsed.netloc}/healthz", timeout=5) as response:
                assert response.status == 200
                assert response.read() == b'{"status":"ok"}'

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
