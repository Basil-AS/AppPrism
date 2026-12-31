"""Transactional storage for build candidates and their immutable inputs."""

import json
import sqlite3
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import asdict, replace
from pathlib import Path

from appprism.builds import BuildCandidate, resolve_candidates
from appprism.db import initialize, query, read_snapshot, transaction
from appprism.models import (
    BUILD_RESOLUTION_VERSION,
    APKMember,
    APKOrigin,
    APKVariant,
    BuildResolution,
    BuildSnapshot,
    DeviceProfile,
    ResolutionContext,
    SignatureConflict,
    SignatureVerification,
    TOCMembership,
)


def _json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


_RESOLVED_MEMBERS = """
    SELECT DISTINCT manifest.metadata, signature.result, selected.evidence, selected.member_sha256,
           manifest.id AS manifest_id, signature.id AS signature_id,
           manifest.rowid AS manifest_order, signature.rowid AS signature_order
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
        with transaction(self.database_path) as connection:
            for member in candidate.members:
                self._save_member(connection, member)
            resolution = _with_signature_conflicts(connection, candidate).resolution
            selection = _json(resolution.payload())
            resolution_id = resolution.id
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
        self,
        new_members: Iterable[APKMember],
        context: ResolutionContext | None = None,
        *,
        manifest_observation_ids: Mapping[str, str] | None = None,
    ) -> tuple[BuildCandidate, ...]:
        """Resolve new observations and the latest archived manifests, or pin exact manifest IDs."""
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

        requested = dict(manifest_observation_ids or {})
        with read_snapshot(self.database_path) as connection:
            hashes = set(pending)
            for identity in sorted(identities):
                hashes.update(
                    row["member_sha256"]
                    for row in connection.execute(
                        """SELECT member_sha256 FROM apk_manifest_observations
                           WHERE package_name = ? AND long_version_code = ?""",
                        identity,
                    )
                )

            members = []
            for sha256 in sorted(hashes):
                history = [
                    (_read_member(row), row)
                    for row in connection.execute(
                        _RESOLVED_MEMBERS + " WHERE manifest.member_sha256 = ?",
                        (sha256,),
                    )
                ]
                preferred_id = requested.pop(sha256, None)
                if sha256 in pending:
                    preferred = pending[sha256]
                    if preferred_id is not None and any(
                        member.manifest_observation_id != preferred_id
                        for member in preferred
                    ):
                        raise ValueError(
                            "requested manifest observation conflicts with supplied member"
                        )
                else:
                    member = _select_archived_observation(history, preferred_id)
                    if (
                        member.package_name,
                        str(member.long_version_code),
                    ) not in identities:
                        if preferred_id is not None:
                            raise ValueError(
                                "requested manifest observation does not match package and version"
                            )
                        continue
                    preferred = [member]
                for previous, _ in history:
                    preferred = [
                        member.with_evidence_from(previous) for member in preferred
                    ]
                members.extend(preferred)

            if requested:
                raise ValueError(
                    "requested manifest observation was not found in reconciliation scope"
                )
            candidates = (
                resolve_candidates(members)
                if context is None
                else resolve_candidates(members, context)
            )
            return tuple(
                _with_signature_conflicts(connection, candidate)
                for candidate in candidates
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
        with read_snapshot(self.database_path) as connection:
            rows = connection.execute(
                "SELECT snapshot_id, version, selection FROM build_resolutions WHERE id = ?",
                (resolution_id,),
            ).fetchall()
            if not rows:
                return None
            row = rows[0]
            if row["version"] != BUILD_RESOLUTION_VERSION:
                raise ValueError("unsupported build resolution version")
            snap_rows = connection.execute(
                """SELECT snapshot.manifest_version, member.member_sha256
                   FROM build_snapshots AS snapshot
                   LEFT JOIN build_snapshot_members AS member ON member.snapshot_id = snapshot.id
                   WHERE snapshot.id = ? ORDER BY member.member_sha256""",
                (row["snapshot_id"],),
            ).fetchall()
            if not snap_rows:
                raise ValueError("build resolution references a missing snapshot")
            snapshot = BuildSnapshot(
                tuple(item["member_sha256"] for item in snap_rows),
                snap_rows[0]["manifest_version"],
            )
            if snapshot.id != row["snapshot_id"]:
                raise ValueError("build snapshot failed its identity check")
            members = connection.execute(
                _RESOLVED_MEMBERS
                + " WHERE selected.resolution_id = ? ORDER BY selected.member_sha256",
                (resolution_id,),
            ).fetchall()

        selection = json.loads(row["selection"])
        context_data = selection["context"]
        if context_data["profile"] is not None:
            context_data["profile"] = DeviceProfile(**context_data["profile"])
        candidate = BuildCandidate(
            tuple(map(_read_member, members)),
            context=ResolutionContext(**context_data),
            toc_sha256=selection["toc_sha256"],
            variant_id=selection["variant_id"],
            conflicts=selection["conflicts"],
            competing_member_sha256s=selection["competing_member_sha256s"],
            signature_conflicts=tuple(
                SignatureConflict(**conflict)
                for conflict in selection.get("signature_conflicts", ())
            ),
        )
        resolution = candidate.resolution
        if (
            candidate.snapshot != snapshot
            or resolution.id != resolution_id
            or _json(resolution.payload()) != row["selection"]
        ):
            raise ValueError("build resolution failed its identity check")
        return candidate

    def list_builds(self, limit: int = 100) -> list[dict]:
        """Return persisted build resolutions ordered deterministically."""
        safe_limit = max(1, min(int(limit), 500))
        with read_snapshot(self.database_path) as connection:
            rows = connection.execute(
                """SELECT r.id, r.snapshot_id, r.version, r.selection,
                          COUNT(m.member_sha256) AS member_count,
                          MIN(man.package_name) AS package_name,
                          MIN(man.long_version_code) AS long_version_code
                   FROM build_resolutions AS r
                   LEFT JOIN build_resolution_members AS m ON m.resolution_id = r.id
                   LEFT JOIN apk_manifest_observations AS man
                     ON man.id = m.manifest_observation_id
                   GROUP BY r.id
                   ORDER BY r.rowid DESC
                   LIMIT ?""",
                (safe_limit,),
            ).fetchall()
        items: list[dict] = []
        for row in rows:
            selection = json.loads(row["selection"])
            items.append(
                {
                    "id": row["id"],
                    "snapshot_id": row["snapshot_id"],
                    "version": row["version"],
                    "member_count": int(row["member_count"] or 0),
                    "package_name": row["package_name"],
                    "long_version_code": row["long_version_code"],
                    "variant_id": selection.get("variant_id"),
                    "toc_sha256": selection.get("toc_sha256"),
                    "conflicts": list(selection.get("conflicts", ())),
                    "signature_conflicts": list(
                        selection.get("signature_conflicts", ())
                    ),
                }
            )
        return items


def _select_archived_observation(
    history: list[tuple[APKMember, sqlite3.Row]], requested_id: str | None
) -> APKMember:
    manifests = [
        (member, row)
        for member, row in history
        if requested_id is None or row["manifest_id"] == requested_id
    ]
    if not manifests:
        raise ValueError("requested manifest observation was not found for this APK")
    selected, _ = max(manifests, key=lambda entry: entry[1]["manifest_order"])
    # A missing result adds evidence but cannot override a recorded definitive result.
    signature_source, _ = max(
        history,
        key=lambda entry: (
            entry[0].signature.state != "unavailable",
            entry[1]["signature_order"],
        ),
    )
    return replace(selected, signature=signature_source.signature)


def _with_signature_conflicts(
    connection: sqlite3.Connection, candidate: BuildCandidate
) -> BuildCandidate:
    conflicts = []
    for member in candidate.members:
        attempts = defaultdict(set)
        observations = [(member.signature_observation_id, member.signature)]
        for observation_id, result in connection.execute(
            "SELECT id, result FROM apk_signature_observations WHERE member_sha256 = ?",
            (member.sha256,),
        ):
            signature = SignatureVerification(**json.loads(result))
            if signature.observation_id(member.sha256) != observation_id:
                raise ValueError(
                    "archived signature observation failed its identity check"
                )
            observations.append((observation_id, signature))
        for observation_id, signature in observations:
            if signature.attempt_key is not None and signature.state != "unavailable":
                attempts[signature.attempt_key].add(
                    (observation_id, signature.state, signature.current_signer_sha256s)
                )
        for results in attempts.values():
            if len({(state, signers) for _, state, signers in results}) > 1:
                conflicts.append(
                    SignatureConflict(
                        member.sha256, tuple(result[0] for result in results)
                    )
                )
    return replace(candidate, signature_conflicts=tuple(conflicts))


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
