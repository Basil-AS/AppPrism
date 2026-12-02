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


def test_standalone_and_toc_evidence_for_same_base_keep_expected_selection():
    toc = digest("toc")
    base = apk("base")
    scoped_base = replace(apk("base"), toc_memberships=(TOCMembership(toc),))
    feature = apk("feature", role="feature", split_name="feature")
    context = ResolutionContext(expected_member_sha256s=(base.sha256, feature.sha256))

    candidates = resolve_candidates((base, scoped_base, feature), context)
    matches = [
        candidate
        for candidate in candidates
        if candidate.snapshot.member_sha256s
        == tuple(sorted((base.sha256, feature.sha256)))
    ]
    assert len(matches) == 1
    assert matches[0].toc_sha256 is None
    assert matches[0].resolution.installability == "installable"
    assert (
        matches[0].resolution.member_evidence[0].toc_memberships
        or matches[0].resolution.member_evidence[1].toc_memberships
    )


def test_trusted_toc_expected_hashes_can_pin_a_late_standalone_base():
    toc = digest("toc")
    base = apk("base")
    feature = apk(
        "feature",
        role="feature",
        split_name="feature",
        toc_memberships=(TOCMembership(toc, ("default",)),),
    )
    context = ResolutionContext(
        toc_sha256=toc,
        variant_id="default",
        expected_member_sha256s=(base.sha256, feature.sha256),
    )
    candidates = resolve_candidates((feature, base), context)
    complete = next(
        candidate
        for candidate in candidates
        if candidate.resolution.completeness == "complete"
    )
    assert complete.toc_sha256 == toc
    assert complete.resolution.installability == "installable"
    assert not next(
        item for item in complete.members if item.sha256 == base.sha256
    ).toc_memberships


def test_device_filter_precedes_pruning_within_toc_variant():
    toc = digest("toc")
    membership = (TOCMembership(toc, ("device",)),)
    base = apk("base", toc_memberships=membership)
    feature = apk(
        "feature",
        role="feature",
        split_name="feature",
        variant=APKVariant(abis=("arm64-v8a",)),
        toc_memberships=membership,
    )
    arm = apk(
        "arm",
        role="config",
        split_name="config.arm64",
        config_for_split="feature",
        variant=APKVariant(abis=("arm64-v8a",)),
        toc_memberships=membership,
    )
    x86 = apk(
        "x86",
        role="config",
        split_name="config.x86",
        config_for_split="",
        variant=APKVariant(abis=("x86",)),
        toc_memberships=membership,
    )
    context = replace(
        ARM,
        toc_sha256=toc,
        variant_id="device",
        expected_member_sha256s=(base.sha256, feature.sha256, arm.sha256),
    )

    candidates = resolve_candidates((base, feature, arm, x86), context)
    complete = next(
        candidate
        for candidate in candidates
        if candidate.resolution.completeness == "complete"
    )
    assert complete.resolution.installability == "installable"
    assert any(x86 in candidate.members for candidate in candidates)


def test_config_targeting_another_config_keeps_dependency_unsatisfied():
    base = apk("base")
    first = apk("first", role="config", split_name="config.first", config_for_split="")
    second = apk(
        "second",
        role="config",
        split_name="config.second",
        config_for_split="config.first",
    )
    members = (base, first, second)
    context = ResolutionContext(
        expected_member_sha256s=tuple(item.sha256 for item in members)
    )

    resolution = resolve_candidates(members, context)[0].resolution
    assert resolution.dependencies == "missing"
    assert resolution.missing_splits == ("config.first",)
    assert resolution.installability == "blocked"


def test_signed_candidates_preserve_competing_foreign_signer_hashes():
    base = apk("base")
    feature = apk(
        "feature",
        role="feature",
        split_name="feature",
        signature=SignatureVerification("valid", (digest("different signer"),)),
    )
    candidates = resolve_candidates((base, feature))
    assert len(candidates) == 2
    for candidate in candidates:
        assert candidate.resolution.conflicts == ("signer",)
        assert set(candidate.resolution.competing_member_sha256s) == {
            base.sha256,
            feature.sha256,
        } - set(candidate.snapshot.member_sha256s)


@pytest.mark.parametrize("state", ["unavailable", "invalid", "unsigned"])
def test_direct_candidate_cannot_build_unverified_multi_member_selection(state):
    from appprism.builds import BuildCandidate

    base = apk("base")
    feature = apk(
        "feature",
        role="feature",
        split_name="feature",
        signature=SignatureVerification(state),
    )
    with pytest.raises(ValueError, match="verified"):
        BuildCandidate((base, feature))
    assert BuildCandidate((feature,)).resolution.signatures == (state,)


def test_reconcile_new_base_with_previously_saved_split_after_reopen(tmp_path):
    catalog = Catalog(tmp_path)
    split = apk("split", role="feature", split_name="feature")
    seed_blob(catalog, split, "split")
    first = resolve_candidates((split,))[0]
    BuildStore(catalog.database_path).save(first)
    base = apk("base")
    seed_blob(catalog, base, "base")
    reopened = BuildStore(Catalog(tmp_path).database_path)

    (assembled,) = reopened.reconcile((base,))
    assert set(assembled.members) == {base, split}
    reopened.save(assembled)
    assert assembled.snapshot.id != first.snapshot.id
    assert reopened.get_candidate(first.resolution.id) == first
    assert reopened.get_candidate(assembled.resolution.id) == assembled


def test_retry_signature_verification_for_same_bytes_retains_both_attempts(tmp_path):
    catalog = Catalog(tmp_path)
    store = BuildStore(catalog.database_path)
    first_attempt = SignatureVerification(
        "unavailable",
        verifier_name="synthetic verifier",
        verifier_version="1",
        provenance_id="first-job",
    )
    unavailable = apk("base", signature=first_attempt)
    seed_blob(catalog, unavailable, "base")
    first = resolve_candidates((unavailable,))[0]
    store.save(first)
    second_attempt = replace(
        SIGNER,
        verifier_name="synthetic verifier",
        verifier_version="2",
        provenance_id="second-job",
    )
    verified = replace(unavailable, signature=second_attempt)
    second = resolve_candidates((verified,))[0]
    store.save(second)

    assert second.snapshot == first.snapshot
    assert second.resolution.id != first.resolution.id
    assert first.resolution.member_evidence[0].signature_observation_id != (
        second.resolution.member_evidence[0].signature_observation_id
    )
    with sqlite3.connect(catalog.database_path) as connection:
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM apk_signature_observations"
            ).fetchone()[0]
            == 2
        )
    reopened = BuildStore(catalog.database_path)
    assert reopened.get_candidate(first.resolution.id) == first
    assert reopened.get_candidate(second.resolution.id) == second


def test_future_catalog_schema_is_rejected_without_writes(tmp_path):
    path = tmp_path / "catalog.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.executescript(
            "PRAGMA user_version = 999; CREATE TABLE future_data (value TEXT);"
        )
    prior = path.read_bytes()
    with pytest.raises(ValueError, match="unsupported catalog schema"):
        BuildStore(path)
    assert path.read_bytes() == prior


def test_explicit_parser_revisions_can_observe_same_archived_member(tmp_path):
    catalog = Catalog(tmp_path)
    store = BuildStore(catalog.database_path)
    base = apk("base", parser_name="synthetic manifest parser", parser_version="1")
    improved = replace(base, role=None, parser_version="2")
    seed_blob(catalog, base, "base")
    first = resolve_candidates((base,))[0]
    second = resolve_candidates((improved,))[0]

    store.save(first)
    store.save(second)
    assert first.snapshot == second.snapshot
    assert first.resolution.id != second.resolution.id
    assert store.get_candidate(first.resolution.id) == first
    assert store.get_candidate(second.resolution.id) == second


def test_profile_can_choose_toc_variant_when_all_other_specific_members_disagree():
    toc = digest("toc")
    base = apk("base", toc_memberships=(TOCMembership(toc),))
    arm = apk(
        "arm",
        role="config",
        config_for_split="",
        split_name="config.arm64",
        variant=APKVariant(abis=("arm64-v8a",)),
        toc_memberships=(TOCMembership(toc, ("arm",)),),
    )
    x86 = replace(
        arm,
        sha256=digest("x86"),
        split_name="config.x86",
        variant=APKVariant(abis=("x86",)),
        toc_memberships=(TOCMembership(toc, ("x86",)),),
    )

    candidates = resolve_candidates((base, arm, x86), ARM)
    assert {
        candidate.resolution.variant_id: candidate.resolution.variant
        for candidate in candidates
    } == {
        "arm": "selected",
        "x86": "incompatible",
    }


def test_reconcile_uses_explicit_manifest_revision_for_the_same_bytes(tmp_path):
    catalog = Catalog(tmp_path)
    store = BuildStore(catalog.database_path)
    original = apk("base", parser_name="synthetic manifest parser", parser_version="1")
    improved = replace(original, role=None, parser_version="2")
    seed_blob(catalog, original, "base")
    first = resolve_candidates((original,))[0]
    store.save(first)

    (second,) = store.reconcile((improved,))
    store.save(second)
    assert second.members == (improved,)
    assert second.snapshot == first.snapshot
    assert store.get_candidate(first.resolution.id) == first


def test_original_build_layout_is_rejected_at_open_without_altering_saved_records(
    tmp_path,
):
    path = tmp_path / "catalog.sqlite3"
    base = apk("base")
    snapshot = BuildSnapshot((base.sha256,))
    with sqlite3.connect(path) as connection:
        connection.executescript(
            SCHEMA
            + """
            PRAGMA user_version = 1;
            CREATE TABLE applications (package_name TEXT PRIMARY KEY);
            CREATE TABLE apk_members (
                sha256 TEXT PRIMARY KEY REFERENCES blobs(sha256),
                package_name TEXT REFERENCES applications(package_name),
                metadata TEXT NOT NULL CHECK(json_valid(metadata))
            );
            CREATE TABLE build_snapshots (id TEXT PRIMARY KEY, manifest_version INTEGER NOT NULL);
            CREATE TABLE build_snapshot_members (
                snapshot_id TEXT NOT NULL REFERENCES build_snapshots(id),
                member_sha256 TEXT NOT NULL REFERENCES apk_members(sha256),
                PRIMARY KEY (snapshot_id, member_sha256)
            );
            CREATE TABLE build_resolutions (
                id TEXT PRIMARY KEY, snapshot_id TEXT NOT NULL REFERENCES build_snapshots(id),
                version INTEGER NOT NULL, selection TEXT NOT NULL CHECK(json_valid(selection))
            );
            CREATE INDEX build_resolutions_by_snapshot ON build_resolutions(snapshot_id, id);
            """
        )
        connection.execute(
            "INSERT INTO blobs VALUES (?, ?, ?)", (base.sha256, 4, "base")
        )
        connection.execute("INSERT INTO applications VALUES (?)", (base.package_name,))
        connection.execute(
            "INSERT INTO apk_members VALUES (?, ?, '{}')",
            (base.sha256, base.package_name),
        )
        connection.execute("INSERT INTO build_snapshots VALUES (?, 1)", (snapshot.id,))
        connection.execute(
            "INSERT INTO build_snapshot_members VALUES (?, ?)",
            (snapshot.id, base.sha256),
        )
        connection.execute(
            "INSERT INTO build_resolutions VALUES ('legacy', ?, 1, '{}')",
            (snapshot.id,),
        )
    before = path.read_bytes()

    with pytest.raises(
        ValueError, match="unsupported pre-release build catalog layout"
    ):
        BuildStore(path)
    with pytest.raises(
        ValueError, match="unsupported pre-release build catalog layout"
    ):
        Catalog(tmp_path)

    assert path.read_bytes() == before
    with sqlite3.connect(path) as connection:
        assert connection.execute(
            "SELECT id, snapshot_id, version FROM build_resolutions"
        ).fetchone() == ("legacy", snapshot.id, 1)


def test_current_layout_at_version_one_upgrades_and_preserves_saved_resolution(
    tmp_path,
):
    catalog = Catalog(tmp_path)
    store = BuildStore(catalog.database_path)
    base = apk("base")
    seed_blob(catalog, base, "base")
    initial = resolve_candidates((base,))[0]
    resolution = store.save(initial)
    with sqlite3.connect(catalog.database_path) as connection:
        connection.execute("DROP INDEX apk_signatures_by_member")
        connection.execute("PRAGMA user_version = 1")

    reopened = BuildStore(catalog.database_path)
    assert reopened.get_snapshot(initial.snapshot.id) == initial.snapshot
    assert reopened.get_candidate(resolution.id) == initial
    assert reopened.save(initial) == resolution
    with sqlite3.connect(catalog.database_path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2


def test_reconcile_archived_split_pins_the_selected_parser_observation(tmp_path):
    catalog = Catalog(tmp_path)
    store = BuildStore(catalog.database_path)
    first = apk(
        "split",
        role="feature",
        split_name="feature",
        has_dex=None,
        parser_name="synthetic manifest parser",
        parser_version="1",
    )
    second = replace(first, has_dex=True, parser_version="2")
    seed_blob(catalog, first, "split")
    base = apk("base")
    seed_blob(catalog, base, "base")
    revisions = (resolve_candidates((first,))[0], resolve_candidates((second,))[0])
    for candidate in revisions:
        store.save(candidate)
    reopened = BuildStore(catalog.database_path)

    (latest,) = reopened.reconcile((base,))
    assert second in latest.members
    (pinned,) = reopened.reconcile(
        (base,),
        manifest_observation_ids={first.sha256: first.manifest_observation_id},
    )
    assert first in pinned.members
    assert latest.snapshot == pinned.snapshot
    assert latest.resolution.id != pinned.resolution.id
    assert reopened.get_candidate(reopened.save(latest).id) == latest
    assert reopened.get_candidate(reopened.save(pinned).id) == pinned
    for candidate in revisions:
        assert reopened.get_candidate(candidate.resolution.id) == candidate


def test_contradictory_signature_result_saved_later_is_blocked_and_pins_both_observations(
    tmp_path,
):
    catalog = Catalog(tmp_path)
    store = BuildStore(catalog.database_path)
    attempt = {
        "verifier_name": "synthetic verifier",
        "verifier_version": "1",
        "provenance_id": "job",
    }
    invalid = apk("base", signature=SignatureVerification("invalid", **attempt))
    verified = replace(invalid, signature=replace(SIGNER, **attempt))
    seed_blob(catalog, invalid, "base")
    first = resolve_candidates((invalid,))[0]
    store.save(first)
    context = ResolutionContext(expected_member_sha256s=(invalid.sha256,))
    reopened = BuildStore(catalog.database_path)

    (preview,) = reopened.reconcile((verified,), context)
    assert preview.resolution.installability == "blocked"
    assert preview.resolution.conflicts == ("signature",)
    second = reopened.save(resolve_candidates((verified,), context)[0])
    assert second == preview.resolution
    assert {
        invalid.signature_observation_id,
        verified.signature_observation_id,
    } == set(second.signature_conflicts[0].observation_ids)
    assert reopened.get_candidate(second.id) == preview
    assert reopened.get_candidate(first.resolution.id) == first
    feature = apk("feature", role="feature", split_name="feature")
    seed_blob(catalog, feature, "feature")
    (assembled,) = reopened.reconcile(
        (feature,),
        ResolutionContext(expected_member_sha256s=(verified.sha256, feature.sha256)),
    )
    assert assembled.resolution.installability == "blocked"
    assert assembled.resolution.signature_conflicts == second.signature_conflicts
    with sqlite3.connect(catalog.database_path) as connection:
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM apk_signature_observations"
            ).fetchone()[0]
            == 2
        )
