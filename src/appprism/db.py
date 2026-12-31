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


_ANALYSIS_SCHEMA = """
CREATE TABLE IF NOT EXISTS analysis_runs (
    id TEXT PRIMARY KEY,
    artifact_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
    parent_run_id TEXT REFERENCES analysis_runs(id),
    config_sha256 TEXT NOT NULL,
    extractor_name TEXT NOT NULL,
    extractor_version TEXT NOT NULL,
    knowledge_version TEXT NOT NULL,
    knowledge_sha256 TEXT NOT NULL,
    isolation_backend TEXT NOT NULL,
    isolation_level TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('completed', 'partial', 'failed')),
    package_name TEXT,
    version_name TEXT,
    version_code TEXT,
    signature_state TEXT,
    finding_count INTEGER NOT NULL CHECK(finding_count >= 0),
    category_counts TEXT NOT NULL CHECK(json_valid(category_counts)),
    created_at TEXT NOT NULL,
    document TEXT NOT NULL CHECK(json_valid(document))
);
CREATE INDEX IF NOT EXISTS analysis_runs_by_artifact
    ON analysis_runs(artifact_sha256, created_at DESC, id);
CREATE TABLE IF NOT EXISTS analysis_observations (
    run_id TEXT PRIMARY KEY REFERENCES analysis_runs(id) ON DELETE CASCADE,
    payload_gzip BLOB NOT NULL,
    payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256) = 64),
    byte_size INTEGER NOT NULL CHECK(byte_size >= 0)
);
CREATE TABLE IF NOT EXISTS analysis_jobs (
    id TEXT PRIMARY KEY,
    artifact_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
    idempotency_key TEXT UNIQUE,
    status TEXT NOT NULL CHECK(
        status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled', 'unavailable')
    ),
    run_id TEXT REFERENCES analysis_runs(id),
    reason TEXT,
    require_container INTEGER NOT NULL DEFAULT 0 CHECK(require_container IN (0, 1)),
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS analysis_jobs_by_status
    ON analysis_jobs(status, created_at ASC);
"""


_SCHEMA_VERSION = 3
_SIGNATURE_OBSERVATION_INDEX = """
CREATE INDEX IF NOT EXISTS apk_signatures_by_member
    ON apk_signature_observations(member_sha256)
"""


def _connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 30000")
    return connection


def _execute_ddl(connection: sqlite3.Connection, sql: str) -> None:
    """Run semicolon-delimited DDL statements inside the caller's transaction."""
    buffer = ""
    for line in sql.splitlines():
        buffer += line + "\n"
        if sqlite3.complete_statement(buffer):
            statement = buffer.strip()
            buffer = ""
            if statement:
                connection.execute(statement)
    if buffer.strip():
        connection.execute(buffer.strip())


def initialize(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = _connect(path)
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if not 0 <= version <= _SCHEMA_VERSION:
            raise ValueError(f"unsupported catalog schema version {version}")
        if version == 1:
            columns = tuple(
                row["name"]
                for row in connection.execute("PRAGMA table_info(apk_members)")
            )
            if columns != ("sha256",):
                raise ValueError(
                    "unsupported pre-release build catalog layout; "
                    "open this catalog with the revision that created it"
                )
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA synchronous = NORMAL")
        connection.execute("BEGIN IMMEDIATE")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            _execute_ddl(connection, SCHEMA + _BUILD_SCHEMA + _ANALYSIS_SCHEMA)
        elif version == 1:
            connection.execute(_SIGNATURE_OBSERVATION_INDEX)
            _execute_ddl(connection, _ANALYSIS_SCHEMA)
        elif version == 2:
            _execute_ddl(connection, _ANALYSIS_SCHEMA)

        if version < _SCHEMA_VERSION:
            connection.execute(_SIGNATURE_OBSERVATION_INDEX)
            connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
        connection.commit()
    except Exception:
        if connection.in_transaction:
            connection.rollback()
        raise
    finally:
        connection.close()


@contextmanager
def transaction(path: Path) -> Iterator[sqlite3.Connection]:
    connection = _connect(path)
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
    connection = _connect(path)
    try:
        return list(connection.execute(sql, parameters))
    finally:
        connection.close()


@contextmanager
def read_snapshot(path: Path) -> Iterator[sqlite3.Connection]:
    """Open a consistent read transaction spanning multiple SELECT queries."""
    connection = _connect(path)
    try:
        connection.execute("BEGIN")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
