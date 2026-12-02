import hashlib
import sqlite3
from dataclasses import replace
from itertools import permutations

import pytest

from appprism.build_store import BuildStore
from appprism.builds import resolve_candidates
from appprism.db import SCHEMA
from appprism.importer import Catalog
from appprism.models import (
    APKMember,
    APKOrigin,
    APKVariant,
    BuildSnapshot,
    DeviceProfile,
    ResolutionContext,
    SignatureVerification,
    TOCMembership,
)


def digest(label):
    return hashlib.sha256(label.encode()).hexdigest()


SIGNER = SignatureVerification("valid", (digest("signer"),))
ARM = ResolutionContext(profile=DeviceProfile(abis=("arm64-v8a",)))


def apk(label, *, split_name=None, role="base", **changes):
    defaults = {
        "package_name": "example.synthetic",
        "long_version_code": (3 << 32) + 42,
        "signature": SIGNER,
        "variant": APKVariant(),
        "uses_splits": (),
        "required_split_types": (),
        "split_types": (),
    }
    return APKMember(
        digest(label), role=role, split_name=split_name, **(defaults | changes)
    )


def seed_blob(catalog, member, label):
    content = label.encode()
    assert hashlib.sha256(content).hexdigest() == member.sha256
    shard = catalog.blob_root / member.sha256[:2]
    shard.mkdir(exist_ok=True)
    artifact = shard / member.sha256
    artifact.write_bytes(content)
    with sqlite3.connect(catalog.database_path) as connection:
        connection.execute(
            "INSERT INTO blobs VALUES (?, ?, ?)",
            (member.sha256, len(content), str(artifact.relative_to(catalog.data_dir))),
        )


def seed_origin(catalog, member, origin):
    with sqlite3.connect(catalog.database_path) as connection:
        connection.execute(
            "INSERT INTO provenance_events VALUES (?, ?, ?, ?, ?, ?)",
            (
                origin.provenance_id,
                member.sha256,
                "synthetic",
                None,
                "apk",
                "2026-01-01",
            ),
        )


def test_order_independent_snapshot_and_resolution_keep_all_origins():
    o1, o2 = APKOrigin("event-1"), APKOrigin("event-2")
    base = apk("base", origins=(o1,))
    same_base = replace(base, origins=(o2, o1))
    feature = apk("feature", role="feature", split_name="feature", has_dex=True)
    config = apk(
        "config",
        role="config",
        split_name="config.arm64",
        config_for_split="feature",
        has_dex=False,
        variant=APKVariant(abis=("arm64-v8a",)),
    )
    members = (base, feature, config, same_base)
    expected = resolve_candidates(members, ARM)
    assert len(expected) == 1
    assert all(
        resolve_candidates(order, ARM) == expected for order in permutations(members)
    )
    candidate = expected[0]
    assert candidate.snapshot.member_sha256s == tuple(
        sorted((base.sha256, feature.sha256, config.sha256))
    )
    assert next(
        item for item in candidate.members if item.sha256 == base.sha256
    ).origins == (o1, o2)
    assert feature in candidate.members and config in candidate.members
    assert candidate.resolution.base == "present"
    assert candidate.resolution.identity == "consistent"
    assert candidate.resolution.dependencies == "satisfied"
    assert candidate.resolution.variant == "selected"
    assert candidate.resolution.signatures == ("valid",)
    assert candidate.resolution.completeness == "unknown"
    assert candidate.resolution.installability == "unknown"

    other_context = replace(
        ARM, expected_member_sha256s=candidate.snapshot.member_sha256s
    )
    complete = resolve_candidates(members, other_context)[0]
    assert complete.snapshot == candidate.snapshot
    assert complete.resolution.id != candidate.resolution.id
    assert complete.resolution.completeness == "complete"
    assert complete.resolution.installability == "installable"
    assert BuildSnapshot(candidate.snapshot.member_sha256s[::-1]) == candidate.snapshot


def test_same_package_different_full_version_codes_and_signers_stay_separate():
    base = apk("base")
    earlier = apk("earlier", long_version_code=42)
    foreign = apk(
        "foreign",
        role="feature",
        split_name="feature",
        signature=SignatureVerification(
            "valid", (digest("different signer"),), rotation_lineage=(digest("signer"),)
        ),
    )
    candidates = resolve_candidates((foreign, earlier, base))
    assert {candidate.snapshot.member_sha256s for candidate in candidates} == {
        (base.sha256,),
        (earlier.sha256,),
        (foreign.sha256,),
    }


@pytest.mark.parametrize("state", ["invalid", "unsigned", "unavailable"])
def test_unverified_signatures_stay_separate_regardless_of_extracted_certificates(
    state,
):
    base = apk("base")
    feature = apk(
        "feature",
        role="feature",
        split_name="feature",
        signature=SignatureVerification(
            state, certificate_sha256s=SIGNER.current_signer_sha256s
        ),
    )
    candidates = resolve_candidates((base, feature))
    unresolved = next(
        candidate.resolution
        for candidate in candidates
        if candidate.members == (feature,)
    )
    assert unresolved.signatures == (state,)
    assert unresolved.identity == "unknown"
    assert unresolved.installability == "blocked"


def test_required_dependencies_and_split_types_remain_explicit():
    base = apk("base", required_split_types=("feature", "abi"))
    feature = apk(
        "feature",
        role="feature",
        split_name="feature",
        uses_splits=("absent",),
        split_types=("feature",),
    )
    abi = apk(
        "abi",
        role="config",
        split_name="config.arm64",
        config_for_split="",
        split_types=("abi",),
    )
    candidate = resolve_candidates((base, abi, feature))[0]
    assert candidate.resolution.dependencies == "missing"
    assert candidate.resolution.missing_splits == ("absent",)
    assert not candidate.resolution.missing_split_types
    candidate = resolve_candidates((base, replace(feature, uses_splits=())))[0]
    assert candidate.resolution.missing_split_types == ("abi",)
    candidate = resolve_candidates(
        (base, replace(feature, uses_splits=(), split_types=None))
    )[0]
    assert candidate.resolution.dependencies == "unknown"


def test_multiple_base_and_split_candidates_stay_visible_without_selection():
    base_a, base_b = apk("base-a"), apk("base-b")
    feature_a = apk("feature-a", role="feature", split_name="feature")
    feature_b = apk("feature-b", role="feature", split_name="feature")
    members = (base_a, base_b, feature_a, feature_b)
    context = ResolutionContext(
        expected_member_sha256s=(base_a.sha256, feature_a.sha256)
    )
    candidates = resolve_candidates(members, context)
    assert {item.sha256 for candidate in candidates for item in candidate.members} == {
        item.sha256 for item in members
    }
    assert all(
        len(candidate.snapshot.member_sha256s) < len(members)
        and candidate.resolution.conflicts == ("base", "split")
        and candidate.resolution.installability == "blocked"
        for candidate in candidates
    )


def test_variants_stay_separate_until_selected_through_their_verified_context():
    toc = digest("toc")
    base = apk("base", toc_memberships=(TOCMembership(toc),))
    arm = apk(
        "arm",
        role="config",
        split_name="config.arm64",
        config_for_split="",
        variant=APKVariant(abis=("arm64-v8a",)),
        toc_memberships=(TOCMembership(toc, ("arm",)),),
    )
    x86 = apk(
        "x86",
        role="config",
        split_name="config.x86",
        config_for_split="",
        variant=APKVariant(abis=("x86",)),
        toc_memberships=(TOCMembership(toc, ("x86",)),),
    )
    candidates = resolve_candidates((base, arm, x86))
    assert len(candidates) == 2
    assert {candidate.resolution.variant_id for candidate in candidates} == {
        "arm",
        "x86",
    }
    assert all(candidate.resolution.variant == "ambiguous" for candidate in candidates)
    assert all(len(candidate.members) == 2 for candidate in candidates)

    context = replace(
        ARM,
        toc_sha256=toc,
        variant_id="arm",
        expected_member_sha256s=(base.sha256, arm.sha256),
    )
    candidates = resolve_candidates((x86, arm, base), context)
    by_variant = {
        candidate.resolution.variant_id: candidate.resolution
        for candidate in candidates
    }
    assert by_variant["arm"].variant == "selected"
    assert by_variant["arm"].installability == "installable"
    assert by_variant["x86"].variant == "incompatible"

    unscoped = tuple(replace(member, toc_memberships=()) for member in (base, arm, x86))
    candidates = resolve_candidates(unscoped)
    assert all(
        {arm.sha256, x86.sha256} - set(candidate.snapshot.member_sha256s)
        for candidate in candidates
    )
    assert all(candidate.resolution.variant == "ambiguous" for candidate in candidates)


def test_late_base_appends_snapshot_and_old_resolution_is_immutable(tmp_path):
    catalog = Catalog(tmp_path)
    store = BuildStore(catalog.database_path)
    origin1, origin2 = APKOrigin("feature-origin-1"), APKOrigin("feature-origin-2")
    split = apk("split", role="feature", split_name="feature", origins=(origin1,))
    seed_blob(catalog, split, "split")
    seed_origin(catalog, split, origin1)
    first = resolve_candidates((split,))[0]
    assert first.resolution.base == "missing"
    assert first.resolution.completeness == "unknown"
    assert first.resolution.installability == "blocked"
    store.save(first)

    base = apk("base")
    seed_blob(catalog, base, "base")
    seed_origin(catalog, split, origin2)
    with_late_origin = replace(split, origins=(origin1, origin2))
    second = resolve_candidates((base, with_late_origin))[0]
    assert second.resolution.base == "present"
    assert second.resolution.installability == "unknown"
    store.save(second)
    store.save(second)

    reopened = BuildStore(Catalog(tmp_path).database_path)
    assert reopened.get_snapshot(first.snapshot.id) == first.snapshot
    assert reopened.get_snapshot(second.snapshot.id) == second.snapshot
    assert reopened.get_candidate(first.resolution.id) == first
    assert reopened.get_candidate(second.resolution.id) == second
    assert first.snapshot.id != second.snapshot.id
    newer_first = resolve_candidates((with_late_origin,))[0]
    store.save(newer_first)
    assert newer_first.snapshot == first.snapshot
    assert newer_first.resolution.id != first.resolution.id
    assert reopened.get_candidate(first.resolution.id) == first
    assert reopened.get_candidate(newer_first.resolution.id) == newer_first


def test_migration_preserves_existing_catalog_and_rejects_malformed_writes(tmp_path):
    path = tmp_path / "catalog.sqlite3"
    base = apk("base")
    with sqlite3.connect(path) as connection:
        connection.executescript(SCHEMA)
    relative = f"blobs/sha256/{base.sha256[:2]}/{base.sha256}"
    artifact = tmp_path / relative
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"base")
    with sqlite3.connect(path) as connection:
        connection.execute(
            "INSERT INTO blobs VALUES (?, ?, ?)", (base.sha256, 4, relative)
        )

    catalog = Catalog(tmp_path)
    assert catalog.read_blob(base.sha256) == b"base"
    store = BuildStore(path)
    original = resolve_candidates((base,))[0]
    store.save(original)
    contradictory = replace(base, long_version_code=1337)
    with pytest.raises(ValueError, match="conflicting"):
        resolve_candidates((base, contradictory))
    with pytest.raises(ValueError, match="conflicting"):
        store.save(resolve_candidates((contradictory,))[0])
    with pytest.raises(ValueError, match="archived"):
        store.save(resolve_candidates((apk("not-archived"),))[0])
    with pytest.raises(ValueError, match="origin"):
        store.save(
            resolve_candidates((replace(base, origins=(APKOrigin("unknown"),)),))[0]
        )
    with pytest.raises(ValueError):
        replace(base, sha256="fake")
    with pytest.raises(ValueError):
        replace(base, split_name="fake")
    with pytest.raises(ValueError):
        SignatureVerification("valid")
    assert store.get_candidate(original.resolution.id) == original


def test_conflicting_targeting_inside_reported_toc_variant_stays_unresolved():
    toc = digest("toc")
    base = apk("base", toc_memberships=(TOCMembership(toc),))
    arm = apk(
        "arm",
        role="config",
        split_name="config.arm64",
        config_for_split="",
        variant=APKVariant(abis=("arm64-v8a",)),
        toc_memberships=(TOCMembership(toc, ("same",)),),
    )
    x86 = apk(
        "x86",
        role="config",
        split_name="config.x86",
        config_for_split="",
        variant=APKVariant(abis=("x86",)),
        toc_memberships=(TOCMembership(toc, ("same",)),),
    )
    candidates = resolve_candidates((base, arm, x86))
    assert {candidate.snapshot.member_sha256s for candidate in candidates} == {
        tuple(sorted((base.sha256, arm.sha256))),
        tuple(sorted((base.sha256, x86.sha256))),
    }
    assert all(candidate.resolution.variant == "ambiguous" for candidate in candidates)


def test_partial_targeting_metadata_remains_unknown():
    base = apk("base", variant=APKVariant(abis=None))
    context = ResolutionContext(expected_member_sha256s=(base.sha256,))
    resolution = resolve_candidates((base,), context)[0].resolution
    assert resolution.completeness == "complete"
    assert resolution.variant == "ambiguous"
    assert resolution.installability == "unknown"


def test_device_must_share_an_abi_with_all_selected_members():
    base = apk("base", variant=APKVariant(abis=("arm64-v8a", "x86")))
    feature = apk(
        "feature",
        role="feature",
        split_name="feature",
        variant=APKVariant(abis=("x86", "x86_64")),
    )
    context = ResolutionContext(
        profile=DeviceProfile(abis=("arm64-v8a", "x86_64")),
        expected_member_sha256s=(base.sha256, feature.sha256),
    )
    resolution = resolve_candidates((base, feature), context)[0].resolution
    assert resolution.variant == "incompatible"
    assert resolution.installability == "blocked"


def test_container_origin_requires_an_exact_apk_member_path(tmp_path):
    catalog = Catalog(tmp_path)
    store = BuildStore(catalog.database_path)
    container, base = apk("container"), apk("base")
    seed_blob(catalog, container, "container")
    seed_blob(catalog, base, "base")
    with sqlite3.connect(catalog.database_path) as connection:
        connection.execute(
            "INSERT INTO provenance_events VALUES (?, ?, ?, ?, ?, ?)",
            (
                "container-event",
                container.sha256,
                "synthetic",
                None,
                "sai_apks",
                "2026-01-01",
            ),
        )
        connection.executemany(
            "INSERT INTO artifact_members VALUES (?, ?, ?, ?, ?, ?)",
            [
                (container.sha256, "sai_apks", path, base.sha256, 4, role)
                for path, role in (
                    ("x.apk", "apk_candidate"),
                    ("sidecar", "opaque_sidecar"),
                )
            ],
        )
    for path in (None, "other.apk", "sidecar"):
        with pytest.raises(ValueError, match="origin"):
            store.save(
                resolve_candidates(
                    (replace(base, origins=(APKOrigin("container-event", path),)),)
                )[0]
            )
    candidate = resolve_candidates(
        (replace(base, origins=(APKOrigin("container-event", "x.apk"),)),)
    )[0]
    resolution = store.save(candidate)
    assert store.get_candidate(resolution.id) == candidate


def test_same_archived_bytes_can_be_reused_in_distinct_verified_tocs(tmp_path):
    catalog = Catalog(tmp_path)
    store = BuildStore(catalog.database_path)
    first = apk(
        "base", toc_memberships=(TOCMembership(digest("first toc"), ("default",)),)
    )
    second = replace(
        first, toc_memberships=(TOCMembership(digest("second toc"), ("default",)),)
    )
    seed_blob(catalog, first, "base")
    original = resolve_candidates((first,))[0]
    store.save(original)
    candidates = resolve_candidates((first, second))
    assert len(candidates) == 2
    assert {candidate.snapshot for candidate in candidates} == {original.snapshot}
    assert {candidate.resolution.toc_sha256 for candidate in candidates} == {
        first.toc_memberships[0].toc_sha256,
        second.toc_memberships[0].toc_sha256,
    }
    for candidate in candidates:
        assert store.get_candidate(store.save(candidate).id) == candidate
    assert store.get_candidate(original.resolution.id) == original
