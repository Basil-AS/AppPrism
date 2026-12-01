import hashlib
import sqlite3
import stat
import threading
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import pytest

import appprism.importer as importer_module
from appprism.importer import Catalog, SourceRecord


def write_zip(path: Path, entries: dict[str, bytes]) -> bytes:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, value in entries.items():
            archive.writestr(name, value)
    return path.read_bytes()


def test_standalone_apk_is_stored_byte_exactly(tmp_path):
    source_path = tmp_path / "sample.apk"
    original = write_zip(
        source_path,
        {
            "AndroidManifest.xml": b"synthetic binary manifest placeholder",
            "META-INF/sample": b"owned synthetic APK",
        },
    )

    catalog = Catalog(tmp_path / "data")
    result = catalog.import_artifact(source_path)

    assert result.container_kind == "apk"
    assert result.sha256 == hashlib.sha256(original).hexdigest()
    assert result.size == len(original)
    assert catalog.read_blob(result.sha256) == original
    get_artifact = getattr(catalog, "get_artifact", None)
    assert callable(get_artifact), "the catalog cannot restore persisted artifacts"
    artifact = get_artifact(result.sha256)
    assert artifact is not None
    assert (artifact.sha256, artifact.size) == (result.sha256, result.size)
    assert result.members == ()


def test_repeated_import_deduplicates_bytes_and_keeps_each_provenance_event(tmp_path):
    source_path = tmp_path / "sample.apk"
    original = write_zip(
        source_path,
        {"AndroidManifest.xml": b"synthetic", "base": b"same bytes"},
    )
    catalog = Catalog(tmp_path / "data")

    first = catalog.import_artifact(
        source_path, SourceRecord(source="manual", reference="local-one")
    )
    second = catalog.import_artifact(
        source_path, SourceRecord(source="manual", reference="local-two")
    )

    assert first.sha256 == second.sha256 == hashlib.sha256(original).hexdigest()
    assert first.provenance_id != second.provenance_id
    assert catalog.blob_count() == 1
    events = catalog.provenance_for(first.sha256)
    assert [event.reference for event in events] == ["local-one", "local-two"]


def test_source_reference_rejects_urls_and_query_tokens_before_import(tmp_path):
    source_path = tmp_path / "sample.apk"
    write_zip(
        source_path,
        {"AndroidManifest.xml": b"synthetic", "META-INF/sample": b"owned"},
    )
    catalog = Catalog(tmp_path / "data")

    with pytest.raises(ValueError, match="identifier"):
        catalog.import_artifact(
            source_path,
            SourceRecord(
                source="manual",
                reference="https://example.test/download?token=secret",
            ),
        )

    assert catalog.blob_count() == 0


def test_source_label_cannot_store_a_url_or_control_characters(tmp_path):
    source_path = tmp_path / "sample.apk"
    write_zip(
        source_path,
        {"AndroidManifest.xml": b"synthetic", "META-INF/sample": b"owned"},
    )
    catalog = Catalog(tmp_path / "data")

    with pytest.raises(ValueError, match="source label"):
        catalog.import_artifact(source_path, SourceRecord(source="https://source.test"))

    assert catalog.blob_count() == 0


def test_rollback_after_blob_install_leaves_only_recoverable_orphans(
    tmp_path, monkeypatch
):
    source_path = tmp_path / "sample.apk"
    write_zip(
        source_path,
        {"AndroidManifest.xml": b"synthetic", "META-INF/sample": b"owned"},
    )
    data_dir = tmp_path / "data"
    catalog = Catalog(data_dir)
    actual_transaction = importer_module.transaction

    @contextmanager
    def fail_before_commit(path):
        with actual_transaction(path) as connection:
            yield connection
            raise sqlite3.OperationalError("injected transaction failure")

    monkeypatch.setattr(importer_module, "transaction", fail_before_commit)
    with pytest.raises(ValueError, match="commit import metadata"):
        catalog.import_artifact(source_path)
    assert catalog.blob_count() == 0
    assert list((data_dir / "blobs" / "sha256").glob("*/*"))

    monkeypatch.setattr(importer_module, "transaction", actual_transaction)
    reopened = Catalog(data_dir)
    assert reopened.blob_count() == 0
    assert list((data_dir / "blobs" / "sha256").glob("*/*")) == []


def test_recovery_keeps_committed_blobs_and_removes_unreferenced_blobs(tmp_path):
    source_path = tmp_path / "sample.apk"
    original = write_zip(
        source_path,
        {"AndroidManifest.xml": b"synthetic", "META-INF/sample": b"owned"},
    )
    data_dir = tmp_path / "data"
    catalog = Catalog(data_dir)
    result = catalog.import_artifact(source_path)
    orphan = b"orphan from interrupted import"
    orphan_digest = hashlib.sha256(orphan).hexdigest()
    orphan_path = data_dir / "blobs" / "sha256" / orphan_digest[:2] / orphan_digest
    orphan_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    orphan_path.write_bytes(orphan)

    reopened = Catalog(data_dir)

    assert reopened.get_artifact(result.sha256) is not None
    assert reopened.blob_path(result.sha256).read_bytes() == original
    assert not orphan_path.exists()


def test_concurrent_imports_and_recovery_share_write_lock(tmp_path, monkeypatch):
    source_path = tmp_path / "sample.apk"
    write_zip(
        source_path,
        {"AndroidManifest.xml": b"synthetic", "META-INF/sample": b"owned"},
    )
    data_dir = tmp_path / "data"
    catalogs = [Catalog(data_dir), Catalog(data_dir)]
    observer = Catalog(data_dir)
    actual_transaction = importer_module.transaction
    first_holds_lock = threading.Event()
    release_first = threading.Event()
    second_attempting_lock = threading.Event()
    sweeper_attempting_lock = threading.Event()

    @contextmanager
    def observed_transaction(path):
        thread_name = threading.current_thread().name
        if thread_name == "first-import":
            with actual_transaction(path) as connection:
                first_holds_lock.set()
                assert release_first.wait(timeout=5)
                yield connection
            return
        if thread_name == "second-import":
            second_attempting_lock.set()
        elif thread_name == "sweeper":
            sweeper_attempting_lock.set()
        with actual_transaction(path) as connection:
            yield connection

    monkeypatch.setattr(importer_module, "transaction", observed_transaction)

    def import_once(index: int):
        threading.current_thread().name = (
            "first-import" if index == 0 else "second-import"
        )
        return catalogs[index].import_artifact(
            source_path,
            SourceRecord(source="manual", reference=f"concurrent-{index}"),
        )

    def recover():
        threading.current_thread().name = "sweeper"
        observer._recover_unreferenced_blobs()

    with ThreadPoolExecutor(max_workers=3) as pool:
        first = pool.submit(import_once, 0)
        assert first_holds_lock.wait(timeout=5)
        assert list((data_dir / "blobs" / "sha256").glob("*/*")) == []
        second = pool.submit(import_once, 1)
        sweep = pool.submit(recover)
        assert second_attempting_lock.wait(timeout=5)
        assert sweeper_attempting_lock.wait(timeout=5)
        assert not second.done()
        assert not sweep.done()
        release_first.set()
        results = [first.result(timeout=5), second.result(timeout=5)]
        sweep.result(timeout=5)

    catalog = Catalog(data_dir)
    assert results[0].sha256 == results[1].sha256
    assert catalog.blob_count() == 1
    assert {event.reference for event in catalog.provenance_for(results[0].sha256)} == {
        "concurrent-0",
        "concurrent-1",
    }


def test_apks_import_preserves_outer_and_candidate_member_bytes(tmp_path):
    path = tmp_path / "bundle.apks"
    toc = b"synthetic toc"
    base = b"synthetic base apk bytes"
    config = b"synthetic config apk bytes"
    original = write_zip(
        path,
        {
            "toc.pb": toc,
            "splits/base-master.apk": base,
            "splits/base-arm64.apk": config,
        },
    )

    result = Catalog(tmp_path / "data").import_artifact(path)

    assert result.container_kind == "bundletool_apks"
    assert result.sha256 == hashlib.sha256(original).hexdigest()
    assert result.package_identity is None
    assert {member.path: member.sha256 for member in result.members} == {
        "splits/base-master.apk": hashlib.sha256(base).hexdigest(),
        "splits/base-arm64.apk": hashlib.sha256(config).hexdigest(),
    }
    catalog = Catalog(tmp_path / "data")
    assert catalog.read_blob(result.sha256) == original
    members_for = getattr(catalog, "members_for", None)
    assert callable(members_for), "the catalog cannot restore persisted members"
    assert members_for(result.sha256, result.container_kind) == result.members
    for member in result.members:
        assert (
            catalog.read_blob(member.sha256)
            == {"splits/base-master.apk": base, "splits/base-arm64.apk": config}[
                member.path
            ]
        )


def test_apk_member_names_are_metadata_not_package_identity(tmp_path):
    path = tmp_path / "bundle.apks"
    write_zip(path, {"toc.json": b"{}", "variants/arm64/base-master.apk": b"fake APK"})

    result = Catalog(tmp_path / "data").import_artifact(path)

    assert result.package_identity is None
    assert result.members[0].role == "apk_candidate"


def test_catalog_tightens_existing_data_directories_and_database_permissions(tmp_path):
    data_dir = tmp_path / "existing"
    for path in (
        data_dir,
        data_dir / "blobs",
        data_dir / "blobs" / "sha256",
        data_dir / ".staging",
    ):
        path.mkdir(mode=0o755, parents=True, exist_ok=True)
        path.chmod(0o755)

    catalog = Catalog(data_dir)

    for path in (
        data_dir,
        data_dir / "blobs",
        data_dir / "blobs" / "sha256",
        data_dir / ".staging",
    ):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert stat.S_IMODE(catalog.database_path.stat().st_mode) == 0o600
    catalog.database_path.chmod(0o644)
    reopened = Catalog(data_dir)
    assert stat.S_IMODE(reopened.database_path.stat().st_mode) == 0o600


def test_imported_blob_and_new_shard_are_private(tmp_path):
    source_path = tmp_path / "sample.apk"
    write_zip(
        source_path,
        {"AndroidManifest.xml": b"synthetic", "META-INF/sample": b"owned"},
    )
    catalog = Catalog(tmp_path / "private-data")

    result = catalog.import_artifact(source_path)
    blob = catalog.blob_path(result.sha256)

    assert stat.S_IMODE(blob.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(blob.stat().st_mode) == 0o600
    blob.chmod(0o644)
    catalog.import_artifact(source_path)
    assert stat.S_IMODE(blob.stat().st_mode) == 0o600
