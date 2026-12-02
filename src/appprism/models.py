"""Small immutable records used by the local artifact catalog."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, replace
from typing import Literal

ContainerKind = Literal["apk", "bundletool_apks", "sai_apks", "xapk", "apkm"]
MemberRole = Literal["apk_candidate", "opaque_sidecar"]


@dataclass(frozen=True, slots=True)
class SourceRecord:
    """User supplied provenance label; `reference` is an identifier, not a URL/token."""

    source: str = "local"
    reference: str | None = None


@dataclass(frozen=True, slots=True)
class ArtifactMember:
    path: str
    sha256: str
    size: int
    role: MemberRole


@dataclass(frozen=True, slots=True)
class ProvenanceEvent:
    id: str
    source: str
    reference: str | None
    container_kind: ContainerKind
    imported_at: str


@dataclass(frozen=True, slots=True)
class Artifact:
    sha256: str
    size: int


@dataclass(frozen=True, slots=True)
class ArtifactSummary:
    sha256: str
    size: int
    container_kind: ContainerKind
    imported_at: str
    provenance_count: int


@dataclass(frozen=True, slots=True)
class ImportResult:
    sha256: str
    size: int
    container_kind: ContainerKind
    provenance_id: str
    members: tuple[ArtifactMember, ...]
    package_identity: None = None


SignatureState = Literal["valid", "invalid", "unsigned", "unavailable"]
APKRole = Literal["base", "feature", "config"]
BasePresence = Literal["present", "missing", "unknown"]
IdentityStatus = Literal["consistent", "conflicting", "unknown"]
DependencyStatus = Literal["satisfied", "missing", "unknown", "cyclic"]
VariantStatus = Literal["selected", "ambiguous", "incompatible"]
Completeness = Literal["complete", "partial", "conflicting", "unknown"]
Installability = Literal["installable", "blocked", "unknown"]
GroupingConflict = Literal["base", "signature", "signer", "split", "variant"]
BUILD_RESOLUTION_VERSION = 2

_SHA256 = re.compile(r"[0-9a-f]{64}")


def validate_sha256(value: str) -> None:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError("expected a lowercase SHA-256 digest")


def _text(value: str) -> None:
    if (
        not isinstance(value, str)
        or not value.strip()
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise ValueError("expected non-empty text without control characters")


def _positive_int(value: int) -> None:
    if type(value) is not int or value < 1:
        raise ValueError("expected a positive integer")


def _values(values, validate, *, ordered=False):
    if not isinstance(values, (tuple, list)):
        raise TypeError("expected a sequence of values")
    for value in values:
        validate(value)
    return tuple(dict.fromkeys(values)) if ordered else tuple(sorted(set(values)))


def _normalize(record, field, validate, *, ordered=False):
    values = getattr(record, field)
    if values is not None:
        object.__setattr__(record, field, _values(values, validate, ordered=ordered))


def _tool_identity(name: str | None, version: str | None) -> None:
    if (name is None) != (version is None):
        raise ValueError("tool name and version must be specified together")
    if name is not None:
        _text(name)
        _text(version)


@dataclass(frozen=True, slots=True)
class APKOrigin:
    """An import event and, for containers, its exact member path."""

    provenance_id: str
    member_path: str | None = None

    def __post_init__(self):
        _text(self.provenance_id)
        if self.member_path is not None:
            _text(self.member_path)


@dataclass(frozen=True, slots=True)
class SignatureVerification:
    """Current signers and rotation lineage are verified claims. Extracted certificates are hints."""

    state: SignatureState = "unavailable"
    current_signer_sha256s: tuple[str, ...] = ()
    certificate_sha256s: tuple[str, ...] = ()
    schemes: tuple[str, ...] = ()
    rotation_lineage: tuple[str, ...] = ()
    diagnostics: tuple[str, ...] = ()
    verifier_name: str | None = None
    verifier_version: str | None = None
    provenance_id: str | None = None

    def __post_init__(self):
        _tool_identity(self.verifier_name, self.verifier_version)
        if self.provenance_id is not None:
            _text(self.provenance_id)
        if self.state not in ("valid", "invalid", "unsigned", "unavailable"):
            raise ValueError("unknown signature verification state")
        for field in (
            "current_signer_sha256s",
            "certificate_sha256s",
            "rotation_lineage",
        ):
            values = _values(
                getattr(self, field),
                validate_sha256,
                ordered=field == "rotation_lineage",
            )
            object.__setattr__(self, field, values)
        for field in ("schemes", "diagnostics"):
            object.__setattr__(self, field, _values(getattr(self, field), _text))
        if (self.state == "valid") != bool(self.current_signer_sha256s):
            raise ValueError(
                "verified current signers are required only for valid signatures"
            )
        if self.rotation_lineage and self.state != "valid":
            raise ValueError("rotation lineage requires valid signature verification")

    @property
    def attempt_key(self) -> tuple[str, str, str] | None:
        if (
            self.verifier_name is None
            or self.verifier_version is None
            or self.provenance_id is None
        ):
            return None
        return self.verifier_name, self.verifier_version, self.provenance_id

    def observation_id(self, member_sha256: str) -> str:
        return versioned_id(
            "apk-signature-observation", 1, (member_sha256, asdict(self))
        )


@dataclass(frozen=True, slots=True)
class TOCMembership:
    """An established member relationship to one TOC. Empty IDs mean shared membership."""

    toc_sha256: str
    variant_ids: tuple[str, ...] = ()

    def __post_init__(self):
        validate_sha256(self.toc_sha256)
        object.__setattr__(self, "variant_ids", _values(self.variant_ids, _text))


def _normalize_toc_memberships(memberships) -> tuple[TOCMembership, ...]:
    if not isinstance(memberships, (tuple, list)):
        raise TypeError("invalid TOC memberships")
    by_toc: dict[str, set[str]] = {}
    for membership in memberships:
        if not isinstance(membership, TOCMembership):
            raise TypeError("invalid TOC membership")
        ids = by_toc.setdefault(membership.toc_sha256, set(membership.variant_ids))
        if bool(ids) != bool(membership.variant_ids):
            raise ValueError("conflicting TOC membership for the same APK")
        ids.update(membership.variant_ids)
    return tuple(TOCMembership(toc, tuple(ids)) for toc, ids in sorted(by_toc.items()))


@dataclass(frozen=True, slots=True)
class APKVariant:
    """Explicit targeting constraints for an APK member.

    An empty constraint permits any value. None preserves an unknown constraint.
    """

    abis: tuple[str, ...] | None = ()
    densities: tuple[int, ...] | None = ()
    locales: tuple[str, ...] | None = ()
    min_sdk: int | None = None
    max_sdk: int | None = None

    def __post_init__(self):
        for field, validator in (
            ("abis", _text),
            ("densities", _positive_int),
            ("locales", _text),
        ):
            _normalize(self, field, validator)
        for sdk in (self.min_sdk, self.max_sdk):
            if sdk is not None:
                _positive_int(sdk)
        if (
            self.min_sdk is not None
            and self.max_sdk is not None
            and self.min_sdk > self.max_sdk
        ):
            raise ValueError("invalid SDK interval")


@dataclass(frozen=True, slots=True)
class APKMember:
    """Parsed metadata for exact archived bytes. None represents unknown metadata."""

    sha256: str
    package_name: str | None = None
    long_version_code: int | None = None
    version_name: str | None = None
    role: APKRole | None = None
    split_name: str | None = None
    uses_splits: tuple[str, ...] | None = None
    config_for_split: str | None = None  # An empty string explicitly targets the base.
    required_split_types: tuple[str, ...] | None = None
    split_types: tuple[str, ...] | None = None
    has_dex: bool | None = None
    variant: APKVariant | None = None
    signature: SignatureVerification = SignatureVerification()
    origins: tuple[APKOrigin, ...] = ()
    toc_memberships: tuple[TOCMembership, ...] = ()
    standalone: bool = False
    parser_name: str | None = None
    parser_version: str | None = None

    def __post_init__(self):
        _tool_identity(self.parser_name, self.parser_version)
        if type(self.standalone) is not bool:
            raise ValueError("standalone applicability must be a boolean")
        validate_sha256(self.sha256)
        if self.version_name is not None and not isinstance(self.version_name, str):
            raise ValueError("version name must be text")
        for name in (self.package_name, self.split_name):
            if name is not None:
                _text(name)
        if self.long_version_code is not None and (
            type(self.long_version_code) is not int
            or not 0 <= self.long_version_code < 2**64
        ):
            raise ValueError("long version code must be an unsigned 64-bit integer")
        if self.role not in (None, "base", "feature", "config"):
            raise ValueError("unknown APK role")
        if (self.role == "base" and self.split_name is not None) or (
            self.role in ("feature", "config") and self.split_name is None
        ):
            raise ValueError("split name does not match APK role")
        if self.config_for_split is not None:
            if self.role not in (None, "config"):
                raise ValueError("config target requires a config split")
            if self.config_for_split != "":
                _text(self.config_for_split)
        for field in ("uses_splits", "required_split_types", "split_types"):
            _normalize(self, field, _text)
        if self.has_dex is not None and type(self.has_dex) is not bool:
            raise ValueError("has_dex must be a boolean")
        if self.variant is not None and not isinstance(self.variant, APKVariant):
            raise ValueError("invalid member variant metadata")
        if not isinstance(self.signature, SignatureVerification):
            raise TypeError("invalid signature verification record")
        if not isinstance(self.origins, (tuple, list)) or not all(
            isinstance(origin, APKOrigin) for origin in self.origins
        ):
            raise ValueError("invalid member origins")
        object.__setattr__(
            self, "origins", tuple(sorted(set(self.origins), key=_origin_sort_key))
        )

        object.__setattr__(
            self, "toc_memberships", _normalize_toc_memberships(self.toc_memberships)
        )

        object.__setattr__(
            self,
            "standalone",
            bool(self.toc_memberships)
            and (
                self.standalone
                or any(origin.member_path is None for origin in self.origins)
            ),
        )

    @property
    def standalone_applicable(self) -> bool:
        return self.standalone or not self.toc_memberships

    def with_evidence_from(self, other: APKMember) -> APKMember:
        """Keep this observation and attach another observation's contextual evidence."""
        if self.sha256 != other.sha256:
            raise ValueError("APK evidence must reference the same SHA-256")
        return replace(
            self,
            origins=self.origins + other.origins,
            toc_memberships=self.toc_memberships + other.toc_memberships,
            standalone=self.standalone_applicable or other.standalone_applicable,
        )

    def manifest_observation(self) -> dict:
        metadata = asdict(self)
        for field in ("signature", "origins", "toc_memberships", "standalone"):
            del metadata[field]
        return metadata

    @property
    def manifest_observation_id(self) -> str:
        return versioned_id("apk-manifest-observation", 1, self.manifest_observation())

    @property
    def signature_observation_id(self) -> str:
        return self.signature.observation_id(self.sha256)


def _origin_sort_key(origin: APKOrigin) -> tuple[str, str]:
    return origin.provenance_id, origin.member_path or ""


@dataclass(frozen=True, slots=True)
class DeviceProfile:
    abis: tuple[str, ...] | None = None
    density: int | None = None
    locales: tuple[str, ...] | None = None
    sdk: int | None = None

    def __post_init__(self):
        _normalize(self, "abis", _text, ordered=True)
        _normalize(self, "locales", _text, ordered=True)
        for value in (self.density, self.sdk):
            if value is not None:
                _positive_int(value)


@dataclass(frozen=True, slots=True)
class ResolutionContext:
    """Trusted selection inputs. A profile alone does not establish an expected member set."""

    profile: DeviceProfile | None = None
    toc_sha256: str | None = None
    variant_id: str | None = None
    expected_member_sha256s: tuple[str, ...] | None = None

    def __post_init__(self):
        if self.profile is not None and not isinstance(self.profile, DeviceProfile):
            raise ValueError("invalid device profile")
        if self.toc_sha256 is not None:
            validate_sha256(self.toc_sha256)
        if self.variant_id is not None:
            _text(self.variant_id)
            if self.toc_sha256 is None:
                raise ValueError("a variant selection requires a trusted TOC digest")
        _normalize(self, "expected_member_sha256s", validate_sha256)


def versioned_id(kind: str, version: int, payload) -> str:
    serialized = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    digest = hashlib.sha256(
        f"appprism:{kind}:v{version}:{serialized}".encode()
    ).hexdigest()
    return f"v{version}:{digest}"


@dataclass(frozen=True, slots=True)
class BuildSnapshot:
    """An immutable content manifest, independent of resolution and provenance."""

    member_sha256s: tuple[str, ...]
    manifest_version: int = 1

    def __post_init__(self):
        if type(self.manifest_version) is not int or self.manifest_version != 1:
            raise ValueError("unsupported build manifest version")
        hashes = _values(self.member_sha256s, validate_sha256)
        if not hashes:
            raise ValueError("a build snapshot must contain at least one member")
        object.__setattr__(self, "member_sha256s", hashes)

    @property
    def id(self) -> str:
        return versioned_id(
            "build-snapshot", self.manifest_version, self.member_sha256s
        )


@dataclass(frozen=True, slots=True)
class BuildMemberEvidence:
    sha256: str
    origins: tuple[APKOrigin, ...]
    toc_memberships: tuple[TOCMembership, ...]
    standalone: bool
    manifest_observation_id: str
    signature_observation_id: str


@dataclass(frozen=True, slots=True)
class SignatureConflict:
    """Contradictory definitive results tied to an exact member and verifier attempt."""

    member_sha256: str
    observation_ids: tuple[str, ...]

    def __post_init__(self):
        validate_sha256(self.member_sha256)
        ids = _values(self.observation_ids, _text)
        if len(ids) < 2:
            raise ValueError("a signature conflict requires at least two observations")
        object.__setattr__(self, "observation_ids", ids)


@dataclass(frozen=True, slots=True)
class BuildResolution:
    """An immutable versioned record of the selected inputs and their resolution."""

    snapshot_id: str
    context: ResolutionContext
    toc_sha256: str | None
    variant_id: str | None
    base: BasePresence
    identity: IdentityStatus
    signatures: tuple[SignatureState, ...]
    dependencies: DependencyStatus
    variant: VariantStatus
    completeness: Completeness
    installability: Installability
    missing_splits: tuple[str, ...]
    missing_split_types: tuple[str, ...]
    conflicts: tuple[GroupingConflict, ...]
    competing_member_sha256s: tuple[str, ...]
    member_evidence: tuple[BuildMemberEvidence, ...]
    signature_conflicts: tuple[SignatureConflict, ...] = ()
    version: int = BUILD_RESOLUTION_VERSION

    @property
    def id(self) -> str:
        return versioned_id("build-resolution", self.version, self.payload())

    def payload(self) -> dict:
        selection = asdict(self)
        if not self.signature_conflicts:
            del selection["signature_conflicts"]
        return selection
