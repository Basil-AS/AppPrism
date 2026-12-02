"""Resolve already parsed APK metadata into immutable build candidates."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace
from graphlib import CycleError, TopologicalSorter

from appprism.models import (
    APKMember,
    BasePresence,
    BuildMemberEvidence,
    BuildResolution,
    BuildSnapshot,
    Completeness,
    DependencyStatus,
    DeviceProfile,
    GroupingConflict,
    IdentityStatus,
    Installability,
    ResolutionContext,
    TOCMembership,
    VariantStatus,
    validate_sha256,
)

_DEFAULT_CONTEXT = ResolutionContext()


def _members_by_hash(members: Iterable[APKMember]) -> tuple[APKMember, ...]:
    by_hash: dict[str, APKMember] = {}
    for member in members:
        if not isinstance(member, APKMember):
            raise TypeError("expected parsed APK member metadata")
        existing = by_hash.get(member.sha256)
        if existing is not None:
            if (
                replace(
                    existing,
                    origins=member.origins,
                    toc_memberships=member.toc_memberships,
                )
                != member
            ):
                raise ValueError("conflicting metadata for the same APK SHA-256")
            member = replace(
                member,
                origins=existing.origins + member.origins,
                toc_memberships=existing.toc_memberships + member.toc_memberships,
            )
        by_hash[member.sha256] = member
    return tuple(by_hash[sha256] for sha256 in sorted(by_hash))


@dataclass(frozen=True, slots=True)
class BuildCandidate:
    """A concrete snapshot and the context in which it was considered."""

    members: tuple[APKMember, ...]
    context: ResolutionContext = _DEFAULT_CONTEXT
    toc_sha256: str | None = None
    variant_id: str | None = None
    conflicts: tuple[GroupingConflict, ...] = ()
    competing_member_sha256s: tuple[str, ...] = ()

    def __post_init__(self):
        members = _members_by_hash(self.members)
        if not members:
            raise ValueError("a candidate must contain at least one member")
        if not isinstance(self.context, ResolutionContext):
            raise TypeError("invalid resolution context")
        if self.toc_sha256 is not None:
            validate_sha256(self.toc_sha256)
        if self.variant_id is not None and (
            self.toc_sha256 is None
            or not isinstance(self.variant_id, str)
            or not self.variant_id.strip()
            or any(ord(char) < 32 or ord(char) == 127 for char in self.variant_id)
        ):
            raise ValueError("invalid candidate TOC variant")
        if any(
            conflict not in ("base", "split", "variant") for conflict in self.conflicts
        ):
            raise ValueError("invalid grouping conflict")
        for digest in self.competing_member_sha256s:
            validate_sha256(digest)
        competing = tuple(sorted(set(self.competing_member_sha256s)))
        if set(competing).intersection(member.sha256 for member in members):
            raise ValueError("a selected member cannot be a competing alternative")
        if any(len(group) > 1 for group in _slots(members).values()):
            raise ValueError("conflicting base or split members in a snapshot")
        if any(
            not _belongs_to_variant(member, self.toc_sha256, self.variant_id)
            for member in members
        ) or _incompatible_dimensions(members):
            raise ValueError("conflicting variant metadata in a snapshot")
        object.__setattr__(self, "members", members)
        object.__setattr__(self, "conflicts", tuple(sorted(set(self.conflicts))))
        object.__setattr__(self, "competing_member_sha256s", competing)

    @property
    def snapshot(self) -> BuildSnapshot:
        return BuildSnapshot(tuple(member.sha256 for member in self.members))

    @property
    def resolution(self) -> BuildResolution:
        snapshot = self.snapshot
        base = _base_presence(self.members)
        identity = _identity_status(self.members)
        signatures = tuple(sorted({member.signature.state for member in self.members}))
        dependencies, missing_splits, missing_types = _dependencies(self.members, base)
        variant = _variant_status(self)
        completeness = _completeness(snapshot, self.context)
        installability: Installability = "unknown"
        if (
            base == "missing"
            or identity == "conflicting"
            or {"invalid", "unsigned"}.intersection(signatures)
            or dependencies in ("missing", "cyclic")
            or variant == "incompatible"
            or completeness in ("partial", "conflicting")
            or {"base", "split"}.intersection(self.conflicts)
        ):
            installability = "blocked"
        elif (
            base == "present"
            and identity == "consistent"
            and signatures == ("valid",)
            and dependencies == "satisfied"
            and variant == "selected"
            and completeness == "complete"
        ):
            installability = "installable"

        return BuildResolution(
            snapshot_id=snapshot.id,
            context=self.context,
            toc_sha256=self.toc_sha256,
            variant_id=self.variant_id,
            base=base,
            identity=identity,
            signatures=signatures,
            dependencies=dependencies,
            variant=variant,
            completeness=completeness,
            installability=installability,
            missing_splits=missing_splits,
            missing_split_types=missing_types,
            conflicts=self.conflicts,
            competing_member_sha256s=self.competing_member_sha256s,
            member_evidence=tuple(
                BuildMemberEvidence(
                    member.sha256, member.origins, member.toc_memberships
                )
                for member in self.members
            ),
        )


def _belongs_to_variant(
    member: APKMember, toc_sha256: str | None, variant_id: str | None
) -> bool:
    if toc_sha256 is None:
        return not member.toc_memberships
    return any(
        item.toc_sha256 == toc_sha256
        and (not item.variant_ids or variant_id in item.variant_ids)
        for item in member.toc_memberships
    )


def _verified_identity(member: APKMember) -> tuple[str, int, tuple[str, ...]] | None:
    if (
        member.package_name is None
        or member.long_version_code is None
        or member.signature.state != "valid"
    ):
        return None
    return (
        member.package_name,
        member.long_version_code,
        member.signature.current_signer_sha256s,
    )


def _identity_status(members: tuple[APKMember, ...]) -> IdentityStatus:
    for values in (
        {member.package_name for member in members} - {None},
        {member.long_version_code for member in members} - {None},
        {
            member.signature.current_signer_sha256s
            for member in members
            if member.signature.state == "valid"
        },
    ):
        if len(values) > 1:
            return "conflicting"
    return "consistent" if all(map(_verified_identity, members)) else "unknown"


def _base_presence(members: tuple[APKMember, ...]) -> BasePresence:
    if any(member.role == "base" for member in members):
        return "present"
    return "unknown" if any(member.role is None for member in members) else "missing"


def _dependencies(
    members: tuple[APKMember, ...], base: BasePresence
) -> tuple[DependencyStatus, tuple[str, ...], tuple[str, ...]]:
    graph: dict[str, set[str]] = {}
    required_names: set[str] = set()
    required_types: set[str] = set()
    provided_types: set[str] = set()
    unknown = base == "unknown"
    for member in members:
        dependencies = set(member.uses_splits or ())
        if member.role == "config" and member.config_for_split:
            dependencies.add(member.config_for_split)
        if member.split_name is not None:
            graph[member.split_name] = dependencies
        required_names.update(dependencies)
        required_types.update(member.required_split_types or ())
        provided_types.update(member.split_types or ())
        unknown |= (
            member.role is None
            or member.uses_splits is None
            or member.required_split_types is None
            or (member.role == "config" and member.config_for_split is None)
        )

    missing_names = required_names - graph.keys()
    missing_types = required_types - provided_types
    if missing_names and any(
        member.role is None and member.split_name is None for member in members
    ):
        unknown = True
        missing_names.clear()
    if missing_types and any(member.split_types is None for member in members):
        unknown = True
        missing_types.clear()
    if base == "missing" or missing_names or missing_types:
        return "missing", tuple(sorted(missing_names)), tuple(sorted(missing_types))
    try:
        TopologicalSorter(graph).prepare()
    except CycleError:
        return "cyclic", (), ()
    return ("unknown" if unknown else "satisfied"), (), ()


def _profile_match(member: APKMember, profile: DeviceProfile | None) -> bool | None:
    variant = member.variant
    if variant is None:
        return None
    profile = profile or DeviceProfile()
    checks = []
    for allowed, actual in (
        (variant.abis, profile.abis),
        (
            variant.densities,
            (profile.density,) if profile.density is not None else None,
        ),
        (variant.locales, profile.locales),
    ):
        if allowed is None or (allowed and actual is None):
            checks.append(None)
        elif allowed:
            checks.append(bool(set(allowed).intersection(actual)))
    if variant.min_sdk is not None or variant.max_sdk is not None:
        checks.append(
            None
            if profile.sdk is None
            else (variant.min_sdk is None or profile.sdk >= variant.min_sdk)
            and (variant.max_sdk is None or profile.sdk <= variant.max_sdk)
        )
    if False in checks:
        return False
    return None if None in checks else True


def _incompatible_dimensions(members: tuple[APKMember, ...]) -> set[str]:
    variants = [member.variant for member in members if member.variant is not None]
    conflicts = set()
    for field in ("abis", "densities"):
        targets = [
            set(values) for variant in variants if (values := getattr(variant, field))
        ]
        if targets and not set.intersection(*targets):
            conflicts.add(field)
    minimums = [variant.min_sdk for variant in variants if variant.min_sdk is not None]
    maximums = [variant.max_sdk for variant in variants if variant.max_sdk is not None]
    if minimums and maximums and max(minimums) > min(maximums):
        conflicts.add("sdk")
    return conflicts


def _compatible_device_abis(
    members: tuple[APKMember, ...], profile: DeviceProfile | None
) -> bool:
    if profile is None or profile.abis is None:
        return True
    targets = [
        set(member.variant.abis)
        for member in members
        if member.variant and member.variant.abis
    ]
    return not targets or bool(set(profile.abis).intersection(*targets))


def _variant_status(candidate: BuildCandidate) -> VariantStatus:
    context = candidate.context
    if context.toc_sha256 is not None and context.toc_sha256 != candidate.toc_sha256:
        return "incompatible"
    if context.variant_id is not None and context.variant_id != candidate.variant_id:
        return "incompatible"
    targeting = {
        _profile_match(member, context.profile) for member in candidate.members
    }
    if False in targeting or not _compatible_device_abis(
        candidate.members, context.profile
    ):
        return "incompatible"
    if None in targeting or "variant" in candidate.conflicts:
        return "ambiguous"
    return "selected"


def _completeness(snapshot: BuildSnapshot, context: ResolutionContext) -> Completeness:
    if context.expected_member_sha256s is None:
        return "unknown"
    expected, selected = (
        set(context.expected_member_sha256s),
        set(snapshot.member_sha256s),
    )
    if selected - expected:
        return "conflicting"
    return "partial" if expected - selected else "complete"


def _slots(members: tuple[APKMember, ...]) -> dict[tuple[str, str], list[APKMember]]:
    slots = defaultdict(list)
    for member in members:
        if member.role == "base":
            slots["base", ""].append(member)
        elif member.split_name is not None:
            slots["split", member.split_name].append(member)
    return slots


def _slot_candidates(
    members: tuple[APKMember, ...],
    context: ResolutionContext,
    toc_sha256: str | None,
    variant_id: str | None,
    conflicts: tuple[GroupingConflict, ...],
    competing: set[str],
) -> Iterable[BuildCandidate]:
    collisions = {
        slot: group for slot, group in _slots(members).items() if len(group) > 1
    }
    if not collisions:
        yield BuildCandidate(
            members, context, toc_sha256, variant_id, conflicts, tuple(competing)
        )
        return

    alternatives = {member for group in collisions.values() for member in group}
    common = tuple(member for member in members if member not in alternatives)
    # Preview every alternative without choosing or multiplying incompatible combinations.
    conflicts = (*conflicts, *(kind for kind, _ in collisions))
    for member in sorted(alternatives, key=lambda member: member.sha256):
        omitted = competing | {
            other.sha256 for other in alternatives if other != member
        }
        yield BuildCandidate(
            (*common, member),
            context,
            toc_sha256,
            variant_id,
            conflicts,
            tuple(omitted),
        )


def _unscoped_variants(
    members: tuple[APKMember, ...], context: ResolutionContext
) -> Iterable[tuple[tuple[APKMember, ...], tuple[GroupingConflict, ...]]]:
    eligible = []
    for member in members:
        if _profile_match(member, context.profile) is False:
            yield (member,), ()
        else:
            eligible.append(member)
    if eligible:
        yield from _targeting_alternatives(tuple(eligible))


def _targeting_alternatives(
    members: tuple[APKMember, ...],
) -> Iterable[tuple[tuple[APKMember, ...], tuple[GroupingConflict, ...]]]:
    dimensions = _incompatible_dimensions(members)
    if not dimensions:
        yield members, ()
        return

    def constrained(member):
        variant = member.variant
        return variant is not None and (
            ("abis" in dimensions and variant.abis)
            or ("densities" in dimensions and variant.densities)
            or (
                "sdk" in dimensions
                and (variant.min_sdk is not None or variant.max_sdk is not None)
            )
        )

    common = tuple(member for member in members if not constrained(member))
    for member in members:
        if constrained(member):
            yield (*common, member), ("variant",)


def _variant_candidates(
    members: tuple[APKMember, ...], context: ResolutionContext
) -> Iterable[BuildCandidate]:
    unscoped = []
    by_toc: dict[str, list[tuple[APKMember, TOCMembership]]] = defaultdict(list)
    for member in members:
        if not member.toc_memberships:
            unscoped.append(member)
        for membership in member.toc_memberships:
            by_toc[membership.toc_sha256].append((member, membership))

    buckets = [
        (group, None, None, conflicts)
        for group, conflicts in _unscoped_variants(tuple(unscoped), context)
    ]
    for toc_sha256, scoped in by_toc.items():
        ids = sorted(
            {
                variant_id
                for _, membership in scoped
                for variant_id in membership.variant_ids
            }
        )
        if not ids:
            ids = [context.variant_id if context.toc_sha256 == toc_sha256 else None]
        for variant_id in ids:
            group = tuple(
                member
                for member, membership in scoped
                if not membership.variant_ids or variant_id in membership.variant_ids
            )
            buckets.extend(
                (selection, toc_sha256, variant_id, conflicts)
                for selection, conflicts in _targeting_alternatives(group)
            )

    known_incompatible = [
        (context.toc_sha256 is not None and context.toc_sha256 != toc_sha256)
        or (context.variant_id is not None and context.variant_id != variant_id)
        or any(_profile_match(member, context.profile) is False for member in group)
        or not _compatible_device_abis(group, context.profile)
        for group, toc_sha256, variant_id, _ in buckets
    ]
    multiple_choices = known_incompatible.count(False) > 1
    all_hashes = {member.sha256 for member in members}
    for (group, toc_sha256, variant_id, conflicts), incompatible in zip(
        buckets, known_incompatible, strict=True
    ):
        if multiple_choices and not incompatible:
            conflicts = (*conflicts, "variant")
        group_hashes = {member.sha256 for member in group}
        yield from _slot_candidates(
            group, context, toc_sha256, variant_id, conflicts, all_hashes - group_hashes
        )


def resolve_candidates(
    members: Iterable[APKMember], context: ResolutionContext = _DEFAULT_CONTEXT
) -> tuple[BuildCandidate, ...]:
    """Preview groups without joining different or unverified identities."""
    if not isinstance(context, ResolutionContext):
        raise TypeError("invalid resolution context")
    by_identity = defaultdict(list)
    for member in _members_by_hash(members):
        by_identity[_verified_identity(member) or member.sha256].append(member)
    candidates = (
        candidate
        for group in by_identity.values()
        for candidate in _variant_candidates(tuple(group), context)
    )
    return tuple(
        sorted(
            candidates,
            key=lambda candidate: (
                candidate.snapshot.member_sha256s,
                candidate.toc_sha256 or "",
                candidate.variant_id or "",
            ),
        )
    )
