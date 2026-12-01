"""Small immutable records used by the local artifact catalog."""

from dataclasses import dataclass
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
