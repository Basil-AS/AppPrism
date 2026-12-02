import shutil
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGED_NOTICE = "appprism/web/THIRD-PARTY-NOTICES.txt"


@pytest.fixture
def checkout(tmp_path):
    for name in ("pyproject.toml", "README.md", "LICENSE", "hatch_build.py"):
        source = ROOT / name
        if source.is_file():
            shutil.copyfile(source, tmp_path / name)
    package = tmp_path / "src" / "appprism"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    return tmp_path


def build_wheel(checkout, *, editable=False):
    method = "build_editable" if editable else "build_wheel"
    return subprocess.run(
        [
            sys.executable,
            "-c",
            f"from hatchling.build import {method}; {method}('out')",
        ],
        cwd=checkout,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )


@pytest.mark.parametrize("notice", [None, "", " \n"])
def test_wheel_refuses_browser_assets_without_notice(checkout, notice):
    bundle = checkout / "web" / "dist"
    bundle.mkdir(parents=True)
    (bundle / "index.html").write_text("<html>AppPrism</html>", encoding="utf-8")
    if notice is not None:
        (bundle / "THIRD-PARTY-NOTICES.txt").write_text(notice, encoding="utf-8")

    result = build_wheel(checkout)

    assert result.returncode != 0
    assert "THIRD-PARTY-NOTICES.txt" in result.stderr
    assert not list((checkout / "out").glob("*.whl"))


def test_wheel_includes_browser_bundle_with_notice(checkout):
    bundle = checkout / "web" / "dist"
    bundle.mkdir(parents=True)
    (bundle / "index.html").write_text("<html>AppPrism</html>", encoding="utf-8")
    notice = "Dependency license text\n"
    (bundle / "THIRD-PARTY-NOTICES.txt").write_text(notice, encoding="utf-8")

    result = build_wheel(checkout)

    assert result.returncode == 0, result.stderr
    with ZipFile(next((checkout / "out").glob("*.whl"))) as wheel:
        assert wheel.read(PACKAGED_NOTICE) == notice.encode()
        assert wheel.read("appprism/web/index.html") == b"<html>AppPrism</html>"


def test_source_only_wheel_builds_without_browser_assets(checkout):
    result = build_wheel(checkout)

    assert result.returncode == 0, result.stderr
    with ZipFile(next((checkout / "out").glob("*.whl"))) as wheel:
        assert not any(name.startswith("appprism/web/") for name in wheel.namelist())


def test_wheel_includes_worker_bundle_when_release_assets_are_present(checkout):
    package = checkout / "src" / "appprism"
    runtime = b'{"schema_version":1}'
    image = b"worker image fixture"
    (package / "worker-runtime.json").write_bytes(runtime)
    (package / "worker-image.tar").write_bytes(image)

    result = build_wheel(checkout)

    assert result.returncode == 0, result.stderr
    with ZipFile(next((checkout / "out").glob("*.whl"))) as wheel:
        assert wheel.read("appprism/worker-runtime.json") == runtime
        assert wheel.read("appprism/worker-image.tar") == image


def test_editable_build_does_not_package_local_browser_assets(checkout):
    bundle = checkout / "web" / "dist"
    bundle.mkdir(parents=True)
    (bundle / "index.html").write_text("<html>AppPrism</html>", encoding="utf-8")

    result = build_wheel(checkout, editable=True)

    assert result.returncode == 0, result.stderr
    with ZipFile(next((checkout / "out").glob("*.whl"))) as wheel:
        assert not any(name.startswith("appprism/web/") for name in wheel.namelist())
