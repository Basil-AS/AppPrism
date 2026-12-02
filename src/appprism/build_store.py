"""Transactional storage for build candidates and their immutable inputs."""

import json
import sqlite3
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict
from pathlib import Path

from appprism.builds import BuildCandidate, resolve_candidates
from appprism.db import initialize, query, transaction
from appprism.models import (
    BUILD_RESOLUTION_VERSION,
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


_RESOLVED_MEMBERS = """
    SELECT DISTINCT manifest.metadata, signature.result, selected.evidence, selected.member_sha256,
           manifest.id AS manifest_id, signature.id AS signature_id
    FROM build_resolution_members AS selected
    JOIN apk_manifest_observations AS manifest
      ON manifest.id = selected.manifest_observation_id
     AND manifest.member_sha256 = selected.member_sha256
    JOIN apk_signature_observations AS signature
      ON signature.id = selected.signature_observation_id
     AND signature.member_sha256 = selected.member_sha256
"""


class BuildStore:
    """Store parsed metadata against blobs already present in the exact-byte catalog."""

    def __init__(self, database_path: Path):
        self.database_path = database_path
        initialize(database_path)

    def save(self, candidate: BuildCandidate) -> BuildResolution:
        """Append a considered selection, or return the existing record on retry."""
        snapshot = candidate.snapshot
        resolution = candidate.resolution
        selection = _json(asdict(resolution))
        resolution_id = resolution.id

        with transaction(self.database_path) as connection:
            for member in candidate.members:
                self._save_member(connection, member)
            self._save_snapshot(connection, snapshot)
            inserted = connection.execute(
                """INSERT INTO build_resolutions (id, snapshot_id, version, selection)
                   VALUES (?, ?, ?, ?) ON CONFLICT(id) DO NOTHING""",
                (resolution_id, snapshot.id, resolution.version, selection),
            )
            if inserted.rowcount:
                connection.executemany(
                    """INSERT INTO build_resolution_members
                       (resolution_id, member_sha256, manifest_observation_id,
                        signature_observation_id, evidence) VALUES (?, ?, ?, ?, ?)""",
                    (
                        (
                            resolution_id,
                            evidence.sha256,
                            evidence.manifest_observation_id,
                            evidence.signature_observation_id,
                            _json(asdict(evidence)),
                        )
                        for evidence in resolution.member_evidence
                    ),
                )
            else:
                row = connection.execute(
                    "SELECT snapshot_id, version, selection FROM build_resolutions WHERE id = ?",
                    (resolution_id,),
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

        connection.execute(
            "INSERT INTO apk_members (sha256) VALUES (?) ON CONFLICT DO NOTHING",
            (member.sha256,),
        )
        if member.package_name is not None:
            connection.execute(
                "INSERT INTO applications (package_name) VALUES (?) ON CONFLICT DO NOTHING",
                (member.package_name,),
            )
        BuildStore._save_manifest(connection, member)
        result = _json(asdict(member.signature))
        signature_id = member.signature_observation_id
        connection.execute(
            """INSERT INTO apk_signature_observations (id, member_sha256, result)
               VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING""",
            (signature_id, member.sha256, result),
        )
        stored = connection.execute(
            "SELECT member_sha256, result FROM apk_signature_observations WHERE id = ?",
            (signature_id,),
        ).fetchone()
        if tuple(stored) != (member.sha256, result):
            raise ValueError("conflicting signature verification observation")

    @staticmethod
    def _save_manifest(connection: sqlite3.Connection, member: APKMember) -> None:
        manifest_id = member.manifest_observation_id
        parser_key = _json((member.parser_name, member.parser_version))
        metadata = _json(member.manifest_observation())
        version = (
            str(member.long_version_code)
            if member.long_version_code is not None
            else None
        )
        connection.execute(
            """INSERT INTO apk_manifest_observations
                   (id, member_sha256, parser_key, package_name, long_version_code, metadata)
               VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(member_sha256, parser_key) DO NOTHING""",
            (
                manifest_id,
                member.sha256,
                parser_key,
                member.package_name,
                version,
                metadata,
            ),
        )
        stored = connection.execute(
            """SELECT id, package_name, long_version_code, metadata FROM apk_manifest_observations
               WHERE member_sha256 = ? AND parser_key = ?""",
            (member.sha256, parser_key),
        ).fetchone()
        if tuple(stored) != (manifest_id, member.package_name, version, metadata):
            raise ValueError(
                "conflicting metadata for the same APK SHA-256 and parser version"
            )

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

    def reconcile(
        self, new_members: Iterable[APKMember], context: ResolutionContext | None = None
    ) -> tuple[BuildCandidate, ...]:
        """Resolve new observations with archived candidates for their package and version."""
        pending: dict[str, list[APKMember]] = defaultdict(list)
        identities = set()
        for member in new_members:
            pending[member.sha256].append(member)
            if (
                member.package_name is not None
                and member.long_version_code is not None
                and member.signature.state == "valid"
            ):
                identities.add((member.package_name, str(member.long_version_code)))

        archived = []
        for sha256, observations in pending.items():
            for row in query(
                self.database_path,
                _RESOLVED_MEMBERS + " WHERE manifest.member_sha256 = ?",
                (sha256,),
            ):
                old = _read_member(row)
                observations = [
                    member.with_evidence_from(old) for member in observations
                ]
            pending[sha256] = observations
        for identity in sorted(identities):
            rows = query(
                self.database_path,
                _RESOLVED_MEMBERS
                + " WHERE manifest.package_name = ? AND manifest.long_version_code = ?",
                identity,
            )
            archived.extend(
                _read_member(row) for row in rows if row["member_sha256"] not in pending
            )
        members = [
            member for observations in pending.values() for member in observations
        ]
        members.extend(archived)
        return (
            resolve_candidates(members)
            if context is None
            else resolve_candidates(members, context)
        )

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
        if row["version"] != BUILD_RESOLUTION_VERSION:
            raise ValueError("unsupported build resolution version")
        snapshot = self.get_snapshot(row["snapshot_id"])
        if snapshot is None:
            raise ValueError("build resolution references a missing snapshot")

        selection = json.loads(row["selection"])
        context_data = selection["context"]
        if context_data["profile"] is not None:
            context_data["profile"] = DeviceProfile(**context_data["profile"])
        members = query(
            self.database_path,
            _RESOLVED_MEMBERS
            + " WHERE selected.resolution_id = ? ORDER BY selected.member_sha256",
            (resolution_id,),
        )
        candidate = BuildCandidate(
            tuple(map(_read_member, members)),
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
        ):
            raise ValueError("build resolution failed its identity check")
        return candidate


def _read_member(row: sqlite3.Row) -> APKMember:
    evidence = json.loads(row["evidence"])
    metadata = json.loads(row["metadata"])
    if metadata["variant"] is not None:
        metadata["variant"] = APKVariant(**metadata["variant"])
    member = APKMember(
        **metadata,
        signature=SignatureVerification(**json.loads(row["result"])),
        origins=tuple(APKOrigin(**origin) for origin in evidence["origins"]),
        toc_memberships=tuple(
            TOCMembership(**membership) for membership in evidence["toc_memberships"]
        ),
        standalone=evidence["standalone"],
    )
    if (
        member.sha256 != row["member_sha256"]
        or member.sha256 != evidence["sha256"]
        or member.manifest_observation_id != row["manifest_id"]
        or member.manifest_observation_id != evidence["manifest_observation_id"]
        or member.signature_observation_id != row["signature_id"]
        or member.signature_observation_id != evidence["signature_observation_id"]
    ):
        raise ValueError("archived APK member failed its identity check")
    return member
