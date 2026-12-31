"""Private local catalog and exact-byte artifact import."""

import hashlib
import os
import re
import sqlite3
import stat
import tempfile
import zipfile
import zlib
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from uuid import uuid4
from zipfile import ZipInfo

from appprism.archive import (
    MAX_CONTAINER_BYTES,
    MAX_EXPANDED_BYTES,
    MAX_MEMBER_BYTES,
    MAX_MEMBER_COMPRESSION_RATIO,
    checked_zip,
)
from appprism.bundles import BundleInventory, inspect_container
from appprism.db import initialize, query, transaction
from appprism.errors import ArtifactImportError
from appprism.models import (
    Artifact,
    ArtifactMember,
    ArtifactSummary,
    ContainerKind,
    ImportResult,
    ProvenanceEvent,
    SourceRecord,
)

CHUNK_SIZE = 1024 * 1024
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def _validate_source(source: SourceRecord) -> None:
    if (
        not isinstance(source.source, str)
        or not source.source.strip()
        or len(source.source) > 80
        or "://" in source.source
        or "?" in source.source
        or "#" in source.source
        or any(ord(char) < 32 or ord(char) == 127 for char in source.source)
    ):
        raise ArtifactImportError("source label must contain 1 to 80 characters")
    if source.reference is not None and (
        not isinstance(source.reference, str)
        or len(source.reference) > 256
        or "://" in source.reference
        or "?" in source.reference
        or "#" in source.reference
        or any(ord(char) < 32 or ord(char) == 127 for char in source.reference)
    ):
        raise ArtifactImportError(
            "source reference must be a non-secret identifier, not a URL or token"
        )


def _digest_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK_SIZE):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _write_stream(
    stream, destination: Path, limit: int, total: list[int] | None = None
) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with destination.open("xb") as output:
        while chunk := stream.read(CHUNK_SIZE):
            size += len(chunk)
            if size > limit:
                raise ArtifactImportError(
                    "artifact member exceeds the configured byte limit"
                )
            if total is not None:
                total[0] += len(chunk)
                if total[0] > MAX_EXPANDED_BYTES:
                    raise ArtifactImportError(
                        "archive expansion exceeds the configured byte limit"
                    )
            output.write(chunk)
            digest.update(chunk)
        output.flush()
        os.fsync(output.fileno())
    return digest.hexdigest(), size


def _stage_member(
    archive, info: ZipInfo, staging: Path, total: list[int]
) -> tuple[Path, str, int]:
    if info.file_size > MAX_MEMBER_BYTES:
        raise ArtifactImportError("archive member exceeds the configured byte limit")
    if info.compress_size == 0 and info.file_size:
        raise ArtifactImportError("archive member has an invalid compression size")
    if (
        info.compress_size
        and info.file_size / info.compress_size > MAX_MEMBER_COMPRESSION_RATIO
    ):
        raise ArtifactImportError("archive member exceeds the compression ratio limit")
    target = staging / f"member-{uuid4().hex}"
    try:
        with archive.open(info, "r") as stream:
            digest, size = _write_stream(stream, target, MAX_MEMBER_BYTES, total)
    except ArtifactImportError:
        target.unlink(missing_ok=True)
        raise
    except (
        OSError,
        EOFError,
        ValueError,
        NotImplementedError,
        zipfile.BadZipFile,
        zlib.error,
    ) as exc:
        target.unlink(missing_ok=True)
        raise ArtifactImportError(
            f"cannot read archive member {info.filename}: {exc}"
        ) from exc
    if size != info.file_size:
        target.unlink(missing_ok=True)
        raise ArtifactImportError(f"archive member size mismatch: {info.filename}")
    return target, digest, size


def _stage_outer(path: Path, staging: Path) -> tuple[Path, str, int]:
    if path.is_symlink() or not path.is_file():
        raise ArtifactImportError("input must be a regular file, not a symbolic link")
    try:
        if path.stat().st_size > MAX_CONTAINER_BYTES:
            raise ArtifactImportError("container exceeds the configured byte limit")
        target = staging / f"outer-{uuid4().hex}"
        with path.open("rb") as source:
            digest, size = _write_stream(source, target, MAX_CONTAINER_BYTES)
        return target, digest, size
    except ArtifactImportError:
        raise
    except OSError as exc:
        raise ArtifactImportError(f"cannot read input file: {exc}") from exc


class Catalog:
    """Content-addressed store rooted in one private AppPrism data directory."""

    def __init__(self, data_dir: Path):
        requested_data_dir = Path(data_dir).expanduser()
        if requested_data_dir.is_symlink():
            raise ArtifactImportError("data directory must not be a symbolic link")
        self.data_dir = requested_data_dir.resolve()
        self._secure_directory(self.data_dir)
        self.blob_root = self.data_dir / "blobs" / "sha256"
        self.staging_root = self.data_dir / ".staging"
        self._secure_directory(self.data_dir / "blobs")
        self._secure_directory(self.blob_root)
        self._secure_directory(self.staging_root)
        self.database_path = self.data_dir / "catalog.sqlite3"
        if self.database_path.is_symlink():
            raise ArtifactImportError("catalog database must not be a symbolic link")
        initialize(self.database_path)
        self.database_path.chmod(0o600)
        self._recover_unreferenced_blobs()
        self._cleanup_stale_staging()

    @staticmethod
    def _secure_directory(path: Path) -> None:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.is_symlink() or not path.is_dir():
            raise ArtifactImportError(
                "private data directories must be real directories"
            )
        path.chmod(0o700)

    @staticmethod
    def _fsync_directory(path: Path) -> None:
        descriptor = os.open(path, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @staticmethod
    def _is_os_metadata(name: str) -> bool:
        return name == ".DS_Store" or name.startswith("._")

    def _cleanup_stale_staging(self) -> None:
        import shutil

        for entry in list(self.staging_root.iterdir()):
            if entry.is_symlink():
                entry.unlink(missing_ok=True)
            elif entry.name.startswith(("import-", "upload-", "fdroid-")):
                if entry.is_dir():
                    shutil.rmtree(entry, ignore_errors=True)
                else:
                    entry.unlink(missing_ok=True)

    def _recover_unreferenced_blobs(self) -> None:
        """Sweep only while holding SQLite's write lock, shared with importers."""
        with transaction(self.database_path) as connection:
            rows = connection.execute(
                "SELECT sha256, size, relative_path FROM blobs"
            ).fetchall()
            references = {row["sha256"]: row for row in rows}

            for digest, row in references.items():
                if not _DIGEST_RE.fullmatch(digest):
                    raise ArtifactImportError("catalog contains an invalid blob digest")
                expected_relative = PurePosixPath(
                    "blobs", "sha256", digest[:2], digest
                ).as_posix()
                if row["relative_path"] != expected_relative:
                    raise ArtifactImportError(
                        "catalog blob path is not content-addressed"
                    )
                path = self._blob_path(digest)
                if path.is_symlink() or not path.is_file():
                    raise ArtifactImportError(
                        "catalog references a missing or unsafe blob"
                    )
                metadata = path.lstat()
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_nlink != 1
                    or metadata.st_size != row["size"]
                ):
                    raise ArtifactImportError(
                        "catalog blob metadata does not match its file"
                    )
                path.chmod(0o600)

            for shard in list(self.blob_root.iterdir()):
                if self._is_os_metadata(shard.name) and not shard.is_symlink():
                    continue
                if shard.is_symlink() or not shard.is_dir():
                    raise ArtifactImportError("blob shard must be a regular directory")
                shard.chmod(0o700)
                changed = False
                for path in list(shard.iterdir()):
                    if self._is_os_metadata(path.name) and not path.is_symlink():
                        continue
                    if path.is_symlink():
                        if path.name in references:
                            raise ArtifactImportError(
                                "catalog references a symbolic link instead of a blob"
                            )
                        path.unlink()
                        changed = True
                        continue
                    if path.is_dir() or not path.is_file():
                        raise ArtifactImportError(
                            "blob shard contains an unsupported entry"
                        )
                    row = references.get(path.name)
                    if row is None or shard.name != path.name[:2]:
                        path.unlink()
                        changed = True
                        continue
                    path.chmod(0o600)
                if changed:
                    self._fsync_directory(shard)
                if not any(shard.iterdir()):
                    shard.rmdir()
            if any(self.blob_root.iterdir()):
                self._fsync_directory(self.blob_root)

    def import_artifact(
        self, path: Path, source: SourceRecord | None = None
    ) -> ImportResult:
        source = source or SourceRecord()
        _validate_source(source)
        path = Path(path).expanduser()
        staged: dict[str, tuple[Path, int]] = {}
        members: list[ArtifactMember] = []
        with tempfile.TemporaryDirectory(
            prefix="import-", dir=self.staging_root
        ) as tmp:
            staging = Path(tmp)
            outer_path, outer_digest, outer_size = _stage_outer(path, staging)
            staged[outer_digest] = (outer_path, outer_size)
            try:
                with checked_zip(outer_path) as (archive, infos):
                    inventory: BundleInventory = inspect_container(
                        archive, infos, path.suffix
                    )
                    total_expanded = [0]
                    for info, role in inventory.members:
                        member_path, digest, size = _stage_member(
                            archive, info, staging, total_expanded
                        )
                        if digest in staged:
                            member_path.unlink(missing_ok=True)
                        else:
                            staged[digest] = (member_path, size)
                        members.append(
                            ArtifactMember(info.filename, digest, size, role)
                        )
            except ArtifactImportError:
                raise
            except OSError as exc:
                raise ArtifactImportError(f"cannot inspect container: {exc}") from exc

            existing_checks: dict[str, tuple[str, int]] = {}
            for digest in staged:
                target = self._blob_path(digest)
                if target.exists() and not target.is_symlink():
                    file_stat = target.lstat()
                    if stat.S_ISREG(file_stat.st_mode) and file_stat.st_nlink == 1:
                        existing_checks[digest] = _digest_file(target)

            event_id = str(uuid4())
            imported_at = datetime.now(UTC).isoformat(timespec="microseconds")
            sync_directories: set[Path] = set()
            try:
                with transaction(self.database_path) as connection:
                    for digest, (_, size) in staged.items():
                        relative_path = PurePosixPath(
                            "blobs", "sha256", digest[:2], digest
                        ).as_posix()
                        row = connection.execute(
                            "SELECT size, relative_path FROM blobs WHERE sha256 = ?",
                            (digest,),
                        ).fetchone()
                        if row is not None and (
                            row["size"] != size or row["relative_path"] != relative_path
                        ):
                            raise ArtifactImportError(
                                "catalog blob metadata conflicts with imported bytes"
                            )

                        target = self._blob_path(digest)
                        shard_existed = target.parent.exists()
                        self._secure_directory(target.parent)
                        if target.is_symlink():
                            raise ArtifactImportError(
                                "content-addressed blob path must not be a symbolic link"
                            )
                        if target.exists():
                            file_stat = target.lstat()
                            if (
                                not stat.S_ISREG(file_stat.st_mode)
                                or file_stat.st_nlink != 1
                            ):
                                raise ArtifactImportError(
                                    "content-addressed blob must be a regular private file"
                                )
                            existing_digest, existing_size = existing_checks.get(
                                digest, _digest_file(target)
                            )
                            if existing_digest == digest and existing_size == size:
                                target.chmod(0o600)
                            else:
                                os.replace(staged[digest][0], target)
                                target.chmod(0o600)
                                sync_directories.add(target.parent)
                        else:
                            os.replace(staged[digest][0], target)
                            target.chmod(0o600)
                            sync_directories.add(target.parent)
                        if not shard_existed:
                            sync_directories.add(self.blob_root)

                        connection.execute(
                            "INSERT OR IGNORE INTO blobs(sha256, size, relative_path) VALUES (?, ?, ?)",
                            (digest, size, relative_path),
                        )
                    connection.execute(
                        "INSERT INTO provenance_events(id, blob_sha256, source, reference, container_kind, imported_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            event_id,
                            outer_digest,
                            source.source.strip(),
                            source.reference,
                            inventory.container_kind,
                            imported_at,
                        ),
                    )
                    for member in members:
                        connection.execute(
                            "INSERT OR IGNORE INTO artifact_members(parent_sha256, container_kind, member_path, member_sha256, size, role) VALUES (?, ?, ?, ?, ?, ?)",
                            (
                                outer_digest,
                                inventory.container_kind,
                                member.path,
                                member.sha256,
                                member.size,
                                member.role,
                            ),
                        )
                        row = connection.execute(
                            "SELECT member_sha256, size, role FROM artifact_members WHERE parent_sha256 = ? AND container_kind = ? AND member_path = ?",
                            (outer_digest, inventory.container_kind, member.path),
                        ).fetchone()
                        if row is None or (
                            row["member_sha256"],
                            row["size"],
                            row["role"],
                        ) != (member.sha256, member.size, member.role):
                            raise ArtifactImportError(
                                "catalog member metadata conflicts with imported bytes"
                            )
                    for directory in sync_directories:
                        self._fsync_directory(directory)
            except (sqlite3.Error, OSError) as exc:
                raise ArtifactImportError(
                    f"could not commit import metadata: {exc}"
                ) from exc

        return ImportResult(
            sha256=outer_digest,
            size=outer_size,
            container_kind=inventory.container_kind,
            provenance_id=event_id,
            members=tuple(members),
        )

    def _blob_path(self, digest: str) -> Path:
        if not _DIGEST_RE.fullmatch(digest):
            raise ValueError("digest must be a lowercase SHA-256 hex string")
        relative = PurePosixPath("blobs", "sha256", digest[:2], digest)
        return self.data_dir.joinpath(*relative.parts)

    def create_staging_file(self, suffix: str) -> tuple[int, Path]:
        """Allocate a mode-0600 temporary file inside the private staging directory."""
        self._secure_directory(self.staging_root)
        fd, name = tempfile.mkstemp(
            prefix="upload-", suffix=suffix, dir=self.staging_root
        )
        os.fchmod(fd, 0o600)
        return fd, Path(name)

    def create_staging_dir(
        self, prefix: str = "fdroid-"
    ) -> tempfile.TemporaryDirectory:
        """Allocate a mode-0700 temporary directory inside private staging."""
        self._secure_directory(self.staging_root)
        return tempfile.TemporaryDirectory(prefix=prefix, dir=self.staging_root)

    def delete_artifact(self, digest: str) -> bool:
        """Remove a top-level artifact's provenance and unlink now-unreferenced blobs."""
        if not _DIGEST_RE.fullmatch(digest):
            return False
        with transaction(self.database_path) as connection:
            exists = connection.execute(
                "SELECT 1 FROM provenance_events WHERE blob_sha256 = ? LIMIT 1",
                (digest,),
            ).fetchone()
            if exists is None:
                return False
            connection.execute(
                "DELETE FROM provenance_events WHERE blob_sha256 = ?", (digest,)
            )
            in_container = connection.execute(
                "SELECT 1 FROM artifact_members WHERE member_sha256 = ? LIMIT 1",
                (digest,),
            ).fetchone()
            if in_container is None:
                connection.execute(
                    "DELETE FROM artifact_members WHERE parent_sha256 = ?", (digest,)
                )
            connection.execute(
                "DELETE FROM analysis_jobs WHERE artifact_sha256 = ?", (digest,)
            )
            connection.execute(
                "UPDATE analysis_runs SET parent_run_id = NULL WHERE artifact_sha256 = ?",
                (digest,),
            )
            connection.execute(
                "DELETE FROM analysis_runs WHERE artifact_sha256 = ?", (digest,)
            )
        self.gc_orphan_blobs()
        return True

    def gc_orphan_blobs(self) -> int:
        """Delete blobs no longer referenced by provenance, containers, runs, or builds."""
        removed = 0
        with transaction(self.database_path) as connection:
            orphans = connection.execute(
                """SELECT b.sha256 FROM blobs b
                   WHERE NOT EXISTS (SELECT 1 FROM provenance_events p WHERE p.blob_sha256 = b.sha256)
                     AND NOT EXISTS (SELECT 1 FROM artifact_members m WHERE m.member_sha256 = b.sha256 OR m.parent_sha256 = b.sha256)
                     AND NOT EXISTS (SELECT 1 FROM analysis_runs r WHERE r.artifact_sha256 = b.sha256)
                     AND NOT EXISTS (SELECT 1 FROM analysis_jobs j WHERE j.artifact_sha256 = b.sha256)
                     AND NOT EXISTS (SELECT 1 FROM apk_members a WHERE a.sha256 = b.sha256)"""
            ).fetchall()
            for row in orphans:
                digest = row["sha256"]
                connection.execute("DELETE FROM blobs WHERE sha256 = ?", (digest,))
                path = self._blob_path(digest)
                if path.exists() and not path.is_symlink():
                    path.unlink(missing_ok=True)
                    removed += 1
                    if path.parent.exists() and not any(path.parent.iterdir()):
                        path.parent.rmdir()
        return removed

    def get_artifact(self, digest: str) -> Artifact | None:
        if not _DIGEST_RE.fullmatch(digest):
            raise ValueError("digest must be a lowercase SHA-256 hex string")
        rows = query(
            self.database_path,
            "SELECT sha256, size FROM blobs WHERE sha256 = ?",
            (digest,),
        )
        if not rows:
            return None
        return Artifact(sha256=rows[0]["sha256"], size=rows[0]["size"])

    def artifact_summary(self, digest: str) -> ArtifactSummary | None:
        if not _DIGEST_RE.fullmatch(digest):
            return None
        rows = query(
            self.database_path,
            """SELECT b.sha256, b.size,
                    (SELECT p.container_kind FROM provenance_events p
                     WHERE p.blob_sha256 = b.sha256
                     ORDER BY p.imported_at DESC, p.rowid DESC LIMIT 1) AS container_kind,
                    (SELECT MAX(p.imported_at) FROM provenance_events p
                     WHERE p.blob_sha256 = b.sha256) AS imported_at,
                    (SELECT COUNT(*) FROM provenance_events p
                     WHERE p.blob_sha256 = b.sha256) AS provenance_count
               FROM blobs b WHERE b.sha256 = ?
                 AND EXISTS (SELECT 1 FROM provenance_events p
                             WHERE p.blob_sha256 = b.sha256)""",
            (digest,),
        )
        return ArtifactSummary(**dict(rows[0])) if rows else None

    def list_artifact_summaries(self) -> tuple[ArtifactSummary, ...]:
        rows = query(
            self.database_path,
            """SELECT b.sha256, b.size,
                    (SELECT p.container_kind FROM provenance_events p
                     WHERE p.blob_sha256 = b.sha256
                     ORDER BY p.imported_at DESC, p.rowid DESC LIMIT 1) AS container_kind,
                    (SELECT MAX(p.imported_at) FROM provenance_events p
                     WHERE p.blob_sha256 = b.sha256) AS imported_at,
                    (SELECT COUNT(*) FROM provenance_events p
                     WHERE p.blob_sha256 = b.sha256) AS provenance_count
               FROM blobs b
               WHERE EXISTS (SELECT 1 FROM provenance_events p
                             WHERE p.blob_sha256 = b.sha256)
               ORDER BY imported_at DESC, b.sha256""",
        )
        return tuple(ArtifactSummary(**dict(row)) for row in rows)

    def members_for(
        self, digest: str, container_kind: ContainerKind
    ) -> tuple[ArtifactMember, ...]:
        if not _DIGEST_RE.fullmatch(digest):
            raise ValueError("digest must be a lowercase SHA-256 hex string")
        rows = query(
            self.database_path,
            "SELECT member_path, member_sha256, size, role FROM artifact_members WHERE parent_sha256 = ? AND container_kind = ? ORDER BY member_path",
            (digest, container_kind),
        )
        return tuple(
            ArtifactMember(
                path=row["member_path"],
                sha256=row["member_sha256"],
                size=row["size"],
                role=row["role"],
            )
            for row in rows
        )

    def blob_path(self, digest: str) -> Path:
        """Return a stored blob's local path without loading large APKs into memory."""
        if self.get_artifact(digest) is None:
            raise KeyError(digest)
        path = self._blob_path(digest)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError("catalog blob is not a regular file")
            finally:
                os.close(fd)
        except OSError as exc:
            raise OSError("catalog blob is missing or not a regular file") from exc
        return path

    def read_blob(self, digest: str) -> bytes:
        path = self.blob_path(digest)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            data = stream.read()
        if hashlib.sha256(data).hexdigest() != digest:
            raise OSError("content-addressed blob failed its SHA-256 check")
        return data

    def blob_count(self) -> int:
        rows = query(self.database_path, "SELECT COUNT(*) AS count FROM blobs")
        return int(rows[0]["count"])

    def provenance_for(self, digest: str) -> tuple[ProvenanceEvent, ...]:
        if not _DIGEST_RE.fullmatch(digest):
            raise ValueError("digest must be a lowercase SHA-256 hex string")
        rows = query(
            self.database_path,
            "SELECT id, source, reference, container_kind, imported_at FROM provenance_events WHERE blob_sha256 = ? ORDER BY rowid",
            (digest,),
        )
        return tuple(ProvenanceEvent(**dict(row)) for row in rows)

    def latest_provenance(self, digest: str) -> ProvenanceEvent | None:
        if not _DIGEST_RE.fullmatch(digest):
            return None
        rows = query(
            self.database_path,
            """SELECT id, source, reference, container_kind, imported_at
               FROM provenance_events
               WHERE blob_sha256 = ?
               ORDER BY imported_at DESC, rowid DESC
               LIMIT 1""",
            (digest,),
        )
        return ProvenanceEvent(**dict(rows[0])) if rows else None
