"""SQLite metadata for immutable, content-addressed local blobs."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS blobs (
    sha256 TEXT PRIMARY KEY CHECK(length(sha256) = 64),
    size INTEGER NOT NULL CHECK(size >= 0),
    relative_path TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS provenance_events (
    id TEXT PRIMARY KEY,
    blob_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
    source TEXT NOT NULL,
    reference TEXT,
    container_kind TEXT NOT NULL,
    imported_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS provenance_by_blob
    ON provenance_events(blob_sha256, imported_at, id);
CREATE TABLE IF NOT EXISTS artifact_members (
    parent_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
    container_kind TEXT NOT NULL,
    member_path TEXT NOT NULL,
    member_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
    size INTEGER NOT NULL CHECK(size >= 0),
    role TEXT NOT NULL CHECK(role IN ('apk_candidate', 'opaque_sidecar')),
    PRIMARY KEY(parent_sha256, container_kind, member_path)
);
"""


_BUILD_SCHEMA = """
CREATE TABLE IF NOT EXISTS applications (
    package_name TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS apk_members (
    sha256 TEXT PRIMARY KEY REFERENCES blobs(sha256)
);
CREATE TABLE IF NOT EXISTS apk_manifest_observations (
    id TEXT PRIMARY KEY,
    member_sha256 TEXT NOT NULL REFERENCES apk_members(sha256),
    parser_key TEXT NOT NULL,
    package_name TEXT REFERENCES applications(package_name),
    long_version_code TEXT,
    metadata TEXT NOT NULL CHECK(json_valid(metadata)),
    UNIQUE(member_sha256, parser_key)
);
CREATE INDEX IF NOT EXISTS apk_manifests_by_package_version
    ON apk_manifest_observations(package_name, long_version_code);
CREATE TABLE IF NOT EXISTS apk_signature_observations (
    id TEXT PRIMARY KEY,
    member_sha256 TEXT NOT NULL REFERENCES apk_members(sha256),
    result TEXT NOT NULL CHECK(json_valid(result))
);
CREATE TABLE IF NOT EXISTS build_snapshots (
    id TEXT PRIMARY KEY,
    manifest_version INTEGER NOT NULL CHECK(manifest_version >= 1)
);
CREATE TABLE IF NOT EXISTS build_snapshot_members (
    snapshot_id TEXT NOT NULL REFERENCES build_snapshots(id),
    member_sha256 TEXT NOT NULL REFERENCES apk_members(sha256),
    PRIMARY KEY (snapshot_id, member_sha256)
);
CREATE TABLE IF NOT EXISTS build_resolutions (
    id TEXT PRIMARY KEY,
    snapshot_id TEXT NOT NULL REFERENCES build_snapshots(id),
    version INTEGER NOT NULL CHECK(version >= 1),
    selection TEXT NOT NULL CHECK(json_valid(selection))
);
CREATE INDEX IF NOT EXISTS build_resolutions_by_snapshot
    ON build_resolutions(snapshot_id, id);
CREATE TABLE IF NOT EXISTS build_resolution_members (
    resolution_id TEXT NOT NULL REFERENCES build_resolutions(id),
    member_sha256 TEXT NOT NULL REFERENCES apk_members(sha256),
    manifest_observation_id TEXT NOT NULL REFERENCES apk_manifest_observations(id),
    signature_observation_id TEXT NOT NULL REFERENCES apk_signature_observations(id),
    evidence TEXT NOT NULL CHECK(json_valid(evidence)),
    PRIMARY KEY (resolution_id, member_sha256)
);
CREATE INDEX IF NOT EXISTS build_resolution_members_by_manifest
    ON build_resolution_members(manifest_observation_id);
"""


_SCHEMA_VERSION = 2
_SIGNATURE_OBSERVATION_INDEX = """
CREATE INDEX IF NOT EXISTS apk_signatures_by_member
    ON apk_signature_observations(member_sha256)
"""


def initialize(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with transaction(path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if not 0 <= version <= _SCHEMA_VERSION:
            raise ValueError(f"unsupported catalog schema version {version}")
        if version == 0:
            for statement in (SCHEMA + _BUILD_SCHEMA).split(";"):
                if statement.strip():
                    connection.execute(statement)
        elif version == 1:
            columns = tuple(
                row["name"]
                for row in connection.execute("PRAGMA table_info(apk_members)")
            )
            if columns != ("sha256",):
                raise ValueError(
                    "unsupported pre-release build catalog layout; "
                    "open this catalog with the revision that created it"
                )

        if version < _SCHEMA_VERSION:
            connection.execute(_SIGNATURE_OBSERVATION_INDEX)
            connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")


@contextmanager
def transaction(path: Path) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(path, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        connection.execute("BEGIN IMMEDIATE")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def query(path: Path, sql: str, parameters: tuple = ()) -> list[sqlite3.Row]:
    connection = sqlite3.connect(path, timeout=30)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return list(connection.execute(sql, parameters))
    finally:
        connection.close()
