"""Transactional storage for build candidates and their immutable inputs."""

import json
import sqlite3
from dataclasses import asdict
from pathlib import Path

from appprism.builds import BuildCandidate
from appprism.db import initialize, query, transaction
from appprism.models import (
    APKMember,
    APKOrigin,
    APKVariant,
    BuildResolution,
    BuildSnapshot,
    DeviceProfile,
    ResolutionContext,
    SignatureVerification,
    TOCMembership,
)


def _json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class BuildStore:
    """Store parsed metadata against blobs already present in the exact-byte catalog."""

    def __init__(self, database_path: Path):
        self.database_path = database_path
        initialize(database_path)

    def save(self, candidate: BuildCandidate) -> BuildResolution:
        """Append a considered selection, or return the existing record on retry."""
        snapshot = candidate.snapshot
        resolution = candidate.resolution
        if resolution.identity == "conflicting":
            raise ValueError("conflicting APK identities in selected membership")
        selection = _json(asdict(resolution))

        with transaction(self.database_path) as connection:
            for member in candidate.members:
                self._save_member(connection, member)
            self._save_snapshot(connection, snapshot)
            connection.execute(
                """INSERT INTO build_resolutions (id, snapshot_id, version, selection)
                   VALUES (?, ?, ?, ?) ON CONFLICT(id) DO NOTHING""",
                (resolution.id, snapshot.id, resolution.version, selection),
            )
            row = connection.execute(
                "SELECT snapshot_id, version, selection FROM build_resolutions WHERE id = ?",
                (resolution.id,),
            ).fetchone()
            if tuple(row) != (snapshot.id, resolution.version, selection):
                raise ValueError("conflicting build resolution data")
        return resolution

    @staticmethod
    def _save_member(connection: sqlite3.Connection, member: APKMember) -> None:
        if (
            connection.execute(
                "SELECT 1 FROM blobs WHERE sha256 = ?", (member.sha256,)
            ).fetchone()
            is None
        ):
            raise ValueError("APK member must reference archived bytes")
        for origin in member.origins:
            BuildStore._check_origin(connection, member.sha256, origin)

        metadata = asdict(member)
        del metadata["origins"]
        del metadata["toc_memberships"]
        serialized = _json(metadata)
        if member.package_name is not None:
            connection.execute(
                "INSERT INTO applications (package_name) VALUES (?) ON CONFLICT DO NOTHING",
                (member.package_name,),
            )
        connection.execute(
            """INSERT INTO apk_members (sha256, package_name, metadata)
               VALUES (?, ?, ?) ON CONFLICT(sha256) DO NOTHING""",
            (member.sha256, member.package_name, serialized),
        )
        stored = connection.execute(
            "SELECT package_name, metadata FROM apk_members WHERE sha256 = ?",
            (member.sha256,),
        ).fetchone()
        if tuple(stored) != (member.package_name, serialized):
            raise ValueError("conflicting metadata for the same APK SHA-256")

    @staticmethod
    def _check_origin(
        connection: sqlite3.Connection, member_sha256: str, origin: APKOrigin
    ) -> None:
        if origin.member_path is None:
            row = connection.execute(
                """SELECT 1 FROM provenance_events
                   WHERE id = ? AND blob_sha256 = ? AND container_kind = 'apk'""",
                (origin.provenance_id, member_sha256),
            ).fetchone()
        else:
            row = connection.execute(
                """SELECT 1 FROM provenance_events AS event
                   JOIN artifact_members AS member
                     ON member.parent_sha256 = event.blob_sha256
                    AND member.container_kind = event.container_kind
                   WHERE event.id = ?
                     AND member.member_path = ?
                     AND member.member_sha256 = ?
                     AND member.role = 'apk_candidate'""",
                (origin.provenance_id, origin.member_path, member_sha256),
            ).fetchone()
        if row is None:
            raise ValueError("APK origin does not reference these archived bytes")

    @staticmethod
    def _save_snapshot(connection: sqlite3.Connection, snapshot: BuildSnapshot) -> None:
        inserted = connection.execute(
            """INSERT INTO build_snapshots (id, manifest_version) VALUES (?, ?)
               ON CONFLICT(id) DO NOTHING""",
            (snapshot.id, snapshot.manifest_version),
        )
        if inserted.rowcount:
            connection.executemany(
                "INSERT INTO build_snapshot_members (snapshot_id, member_sha256) VALUES (?, ?)",
                ((snapshot.id, sha256) for sha256 in snapshot.member_sha256s),
            )
        else:
            version = connection.execute(
                "SELECT manifest_version FROM build_snapshots WHERE id = ?",
                (snapshot.id,),
            ).fetchone()[0]
            hashes = tuple(
                row[0]
                for row in connection.execute(
                    """SELECT member_sha256 FROM build_snapshot_members
                       WHERE snapshot_id = ? ORDER BY member_sha256""",
                    (snapshot.id,),
                )
            )
            if (version, hashes) != (
                snapshot.manifest_version,
                snapshot.member_sha256s,
            ):
                raise ValueError("conflicting build snapshot data")

    def get_snapshot(self, snapshot_id: str) -> BuildSnapshot | None:
        rows = query(
            self.database_path,
            """SELECT snapshot.manifest_version, member.member_sha256
               FROM build_snapshots AS snapshot
               LEFT JOIN build_snapshot_members AS member ON member.snapshot_id = snapshot.id
               WHERE snapshot.id = ? ORDER BY member.member_sha256""",
            (snapshot_id,),
        )
        if not rows:
            return None
        snapshot = BuildSnapshot(
            tuple(row["member_sha256"] for row in rows), rows[0]["manifest_version"]
        )
        if snapshot.id != snapshot_id:
            raise ValueError("build snapshot failed its identity check")
        return snapshot

    def get_candidate(self, resolution_id: str) -> BuildCandidate | None:
        rows = query(
            self.database_path,
            "SELECT snapshot_id, version, selection FROM build_resolutions WHERE id = ?",
            (resolution_id,),
        )
        if not rows:
            return None
        row = rows[0]
        if row["version"] != 1:
            raise ValueError("unsupported build resolution version")
        snapshot = self.get_snapshot(row["snapshot_id"])
        if snapshot is None:
            raise ValueError("build resolution references a missing snapshot")

        selection = json.loads(row["selection"])
        evidence = {item["sha256"]: item for item in selection["member_evidence"]}
        context_data = selection["context"]
        if context_data["profile"] is not None:
            context_data["profile"] = DeviceProfile(**context_data["profile"])
        members = query(
            self.database_path,
            """SELECT member.sha256, member.package_name, member.metadata
               FROM build_snapshot_members AS selected
               JOIN apk_members AS member ON member.sha256 = selected.member_sha256
               WHERE selected.snapshot_id = ? ORDER BY member.sha256""",
            (snapshot.id,),
        )
        candidate = BuildCandidate(
            tuple(
                _read_member(member, evidence[member["sha256"]]) for member in members
            ),
            context=ResolutionContext(**context_data),
            toc_sha256=selection["toc_sha256"],
            variant_id=selection["variant_id"],
            conflicts=selection["conflicts"],
            competing_member_sha256s=selection["competing_member_sha256s"],
        )
        resolution = candidate.resolution
        if (
            candidate.snapshot != snapshot
            or resolution.id != resolution_id
            or _json(asdict(resolution)) != row["selection"]
            or resolution.identity == "conflicting"
        ):
            raise ValueError("build resolution failed its identity check")
        return candidate


def _read_member(row: sqlite3.Row, evidence: dict) -> APKMember:
    metadata = json.loads(row["metadata"])
    if (
        metadata["sha256"] != row["sha256"]
        or metadata["package_name"] != row["package_name"]
    ):
        raise ValueError("archived APK member failed its identity check")
    metadata["signature"] = SignatureVerification(**metadata["signature"])
    if metadata["variant"] is not None:
        metadata["variant"] = APKVariant(**metadata["variant"])
    return APKMember(
        **metadata,
        origins=tuple(APKOrigin(**origin) for origin in evidence["origins"]),
        toc_memberships=tuple(
            TOCMembership(**membership) for membership in evidence["toc_memberships"]
        ),
    )
