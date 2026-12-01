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


def initialize(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=30)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(SCHEMA)
    finally:
        connection.close()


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
