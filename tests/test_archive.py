import stat
import zipfile
from pathlib import Path

import pytest

from appprism.errors import ArtifactImportError
from appprism.importer import Catalog


def build_zip(path: Path, entries):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for info, payload in entries:
            archive.writestr(info, payload)


@pytest.mark.parametrize(
    "name",
    [
        "../escape.apk",
        "/absolute.apk",
        "C:/drive.apk",
        "dir\\backslash.apk",
        "dir/../escape.apk",
    ],
)
def test_rejects_unsafe_member_paths(tmp_path, name):
    path = tmp_path / "unsafe.apk"
    build_zip(path, [(name, b"payload")])

    with pytest.raises(ArtifactImportError):
        Catalog(tmp_path / "data").import_artifact(path)


def test_rejects_duplicate_zip_member_names(tmp_path):
    path = tmp_path / "duplicate.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("same", b"one")
        with pytest.warns(UserWarning, match="Duplicate name"):
            archive.writestr("same", b"two")

    with pytest.raises(ArtifactImportError, match="duplicate"):
        Catalog(tmp_path / "data").import_artifact(path)


def test_standalone_apk_accepts_case_distinct_resource_paths(tmp_path):
    path = tmp_path / "case-distinct.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"binary or textual manifest")
        archive.writestr("res/A1.xml", b"upper resource")
        archive.writestr("res/a1.xml", b"lower resource")

    result = Catalog(tmp_path / "data").import_artifact(path)

    assert result.container_kind == "apk"
    assert result.size == path.stat().st_size


def test_rejects_symbolic_link_members(tmp_path):
    path = tmp_path / "link.apk"
    info = zipfile.ZipInfo("link.apk")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    build_zip(path, [(info, b"target")])

    with pytest.raises(ArtifactImportError, match="symbolic link"):
        Catalog(tmp_path / "data").import_artifact(path)


def test_rejects_expansion_ratio_before_storing_members(tmp_path):
    path = tmp_path / "bomb.apks"
    payload = b"A" * (2 * 1024 * 1024)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("toc.json", b"{}")
        archive.writestr("splits/base.apk", payload)

    catalog = Catalog(tmp_path / "data")
    with pytest.raises(ArtifactImportError, match="compression ratio"):
        catalog.import_artifact(path)
    assert catalog.blob_count() == 0


def test_rejects_excessive_member_count_before_import(tmp_path, monkeypatch):
    import appprism.archive as archive_module

    path = tmp_path / "many.apks"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("toc.json", b"{}")
        archive.writestr("splits/base.apk", b"base")
        archive.writestr("splits/config.apk", b"config")
    monkeypatch.setattr(archive_module, "MAX_ARCHIVE_MEMBERS", 2)

    catalog = Catalog(tmp_path / "data")
    with pytest.raises(ArtifactImportError, match="too many"):
        catalog.import_artifact(path)
    assert catalog.blob_count() == 0


def test_rejects_declared_archive_expansion_limit(tmp_path, monkeypatch):
    import appprism.archive as archive_module

    path = tmp_path / "expanded.apks"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("toc.json", b"{}")
        archive.writestr("splits/base.apk", b"123456789")
    monkeypatch.setattr(archive_module, "MAX_EXPANDED_BYTES", 8)

    with pytest.raises(ArtifactImportError, match="expansion"):
        Catalog(tmp_path / "data").import_artifact(path)


def test_rejects_encrypted_zip_entries(tmp_path):
    path = tmp_path / "encrypted.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("member", b"payload")
    contents = bytearray(path.read_bytes())
    local = contents.index(b"PK\x03\x04")
    central = contents.index(b"PK\x01\x02")
    contents[local + 6] |= 1
    contents[central + 8] |= 1
    path.write_bytes(contents)

    with pytest.raises(ArtifactImportError, match="encrypted"):
        Catalog(tmp_path / "data").import_artifact(path)


def test_bad_member_crc_does_not_create_catalog_blobs_or_staging_files(tmp_path):
    path = tmp_path / "corrupt.apks"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("toc.json", b"{}")
        archive.writestr("splits/base.apk", b"payload")
    contents = bytearray(path.read_bytes())
    central = contents.index(b"PK\x01\x02", contents.index(b"PK\x01\x02") + 1)
    contents[central + 16] ^= 0x80
    path.write_bytes(contents)
    catalog = Catalog(tmp_path / "data")

    with pytest.raises(ArtifactImportError):
        catalog.import_artifact(path)
    assert catalog.blob_count() == 0
    assert list(catalog.staging_root.iterdir()) == []


def test_rejects_malformed_zip_without_creating_catalog_records(tmp_path):
    path = tmp_path / "broken.apk"
    path.write_bytes(b"not a ZIP file")
    catalog = Catalog(tmp_path / "data")

    with pytest.raises(ArtifactImportError):
        catalog.import_artifact(path)
    assert catalog.blob_count() == 0


def test_standalone_apk_without_root_manifest_is_rejected(tmp_path):
    path = tmp_path / "not-an-apk.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("assets/data.bin", b"not an APK")

    with pytest.raises(ArtifactImportError, match="AndroidManifest.xml"):
        Catalog(tmp_path / "data").import_artifact(path)
