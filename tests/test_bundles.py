import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from appprism.errors import ArtifactImportError
from appprism.importer import Catalog


def write_zip(path: Path, entries: dict[str, bytes]) -> bytes:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, value in entries.items():
            archive.writestr(name, value)
    return path.read_bytes()


def test_sai_apks_is_recognized_separately_from_bundletool(tmp_path):
    path = tmp_path / "sai.apks"
    write_zip(path, {"meta.sai_v2.json": b"{}", "splits/base.apk": b"base"})

    result = Catalog(tmp_path / "data").import_artifact(path)

    assert result.container_kind == "sai_apks"
    assert result.members[0].role == "apk_candidate"


def test_rejects_apks_with_conflicting_dialects(tmp_path):
    path = tmp_path / "conflict.apks"
    write_zip(path, {"toc.pb": b"toc", "meta.sai_v1.json": b"{}", "base.apk": b"base"})

    with pytest.raises(ArtifactImportError, match="conflicting"):
        Catalog(tmp_path / "data").import_artifact(path)


def test_rejects_apks_without_known_metadata_dialect(tmp_path):
    path = tmp_path / "unknown.apks"
    write_zip(path, {"base.apk": b"base"})

    with pytest.raises(ArtifactImportError, match="unsupported APKS"):
        Catalog(tmp_path / "data").import_artifact(path)


def test_bundletool_apks_can_contain_different_variants_without_global_split_guesses(
    tmp_path,
):
    path = tmp_path / "variants.apks"
    write_zip(
        path,
        {
            "toc.pb": b"opaque bundletool proto",
            "splits/variant-1/base-master.apk": b"one base",
            "splits/variant-2/base-master.apk": b"another base",
        },
    )

    result = Catalog(tmp_path / "data").import_artifact(path)

    assert result.container_kind == "bundletool_apks"
    assert len(result.members) == 2
    assert all(member.role == "apk_candidate" for member in result.members)
    assert result.package_identity is None


def test_xapk_single_apk_and_obb_are_inventory_only(tmp_path):
    path = tmp_path / "single.xapk"
    manifest = json.dumps(
        {"xapk_version": 1, "package_name": "com.example.synthetic"}
    ).encode()
    original = write_zip(
        path,
        {
            "manifest.json": manifest,
            "base.apk": b"synthetic APK bytes",
            "Android/obb/com.example.synthetic/main.1.obb": b"opaque OBB bytes",
        },
    )

    result = Catalog(tmp_path / "data").import_artifact(path)

    assert result.container_kind == "xapk"
    assert result.sha256 == hashlib.sha256(original).hexdigest()
    assert result.package_identity is None
    assert {member.role for member in result.members} == {
        "apk_candidate",
        "opaque_sidecar",
    }
    obb = next(member for member in result.members if member.path.endswith(".obb"))
    assert obb.sha256 == hashlib.sha256(b"opaque OBB bytes").hexdigest()


def test_xapk_split_list_must_match_archive_apks(tmp_path):
    path = tmp_path / "split.xapk"
    manifest = json.dumps(
        {
            "xapk_version": 2,
            "split_apks": [
                {"file": "splits/base.apk", "id": "base"},
                {"file": "splits/feature.apk", "id": "feature"},
            ],
        }
    ).encode()
    write_zip(
        path,
        {
            "manifest.json": manifest,
            "splits/base.apk": b"base",
            "splits/feature.apk": b"feature",
        },
    )

    result = Catalog(tmp_path / "data").import_artifact(path)

    assert result.container_kind == "xapk"
    assert [member.path for member in result.members] == [
        "splits/base.apk",
        "splits/feature.apk",
    ]


def test_xapk_split_list_cannot_name_missing_member(tmp_path):
    path = tmp_path / "missing.xapk"
    manifest = json.dumps(
        {
            "xapk_version": 2,
            "split_apks": [
                {"file": "splits/base.apk", "id": "base"},
                {"file": "splits/missing.apk", "id": "missing"},
            ],
        }
    ).encode()
    write_zip(path, {"manifest.json": manifest, "splits/base.apk": b"base"})

    with pytest.raises(ArtifactImportError, match="split_apks"):
        Catalog(tmp_path / "data").import_artifact(path)


def test_xapk_v2_string_split_entries_are_rejected(tmp_path):
    path = tmp_path / "string-splits.xapk"
    manifest = json.dumps({"xapk_version": 2, "split_apks": ["base.apk"]}).encode()
    write_zip(path, {"manifest.json": manifest, "base.apk": b"base"})

    with pytest.raises(ArtifactImportError, match="object form"):
        Catalog(tmp_path / "data").import_artifact(path)


def test_xapk_duplicate_manifest_keys_are_rejected(tmp_path):
    path = tmp_path / "duplicate-key.xapk"
    manifest = (
        b'{"xapk_version":1,"xapk_version":2,"split_apks":'
        b'[{"file":"base.apk","id":"base"}]}'
    )
    write_zip(path, {"manifest.json": manifest, "base.apk": b"base"})

    with pytest.raises(ArtifactImportError, match="duplicate JSON key"):
        Catalog(tmp_path / "data").import_artifact(path)


def test_apkm_requires_base_and_retains_opaque_sidecars(tmp_path):
    path = tmp_path / "package.apkm"
    write_zip(
        path,
        {
            "base.apk": b"base",
            "split_config.arm64.apk": b"split",
            "base.apk.idsig": b"signature sidecar",
            "main.1.obb": b"opaque OBB",
        },
    )

    result = Catalog(tmp_path / "data").import_artifact(path)

    assert result.container_kind == "apkm"
    assert {member.role for member in result.members} == {
        "apk_candidate",
        "opaque_sidecar",
    }


def test_apkm_without_unambiguous_base_is_rejected(tmp_path):
    path = tmp_path / "not-base.apkm"
    write_zip(path, {"feature.apk": b"feature"})

    with pytest.raises(ArtifactImportError, match="base APK"):
        Catalog(tmp_path / "data").import_artifact(path)
