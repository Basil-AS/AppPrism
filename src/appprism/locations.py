"""Typed static source coordinates; these do not imply execution or coverage."""

import re
from dataclasses import dataclass
from typing import Literal

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def _digest(value: str, name: str) -> None:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{name} must be a lowercase sha256 digest")


def _text(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be nonempty")


def _offset(value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("offset must be a nonnegative integer")


@dataclass(frozen=True, slots=True)
class DexLocation:
    """An instruction offset within a named method's code, in the stated unit."""

    member_sha256: str
    dex_sha256: str
    dex_name: str
    method: str
    offset: int
    offset_unit: Literal["byte", "code_unit"]

    def __post_init__(self) -> None:
        _digest(self.member_sha256, "member_sha256")
        _digest(self.dex_sha256, "dex_sha256")
        _text(self.dex_name, "dex_name")
        _text(self.method, "method")
        _offset(self.offset)
        if self.offset_unit not in ("byte", "code_unit"):
            raise ValueError("invalid offset unit")


@dataclass(frozen=True, slots=True)
class ManifestElement:
    """One XML element: expanded name and zero-based index among same-name siblings."""

    namespace_uri: str | None
    local_name: str
    sibling_index: int

    def __post_init__(self) -> None:
        if self.namespace_uri is not None:
            _text(self.namespace_uri, "namespace_uri")
        _text(self.local_name, "local_name")
        if (
            isinstance(self.sibling_index, bool)
            or not isinstance(self.sibling_index, int)
            or self.sibling_index < 0
        ):
            raise ValueError("sibling index must be a nonnegative integer")


@dataclass(frozen=True, slots=True)
class ManifestLocation:
    """Path from root to element, including root; indices count same expanded names.

    The root index is zero. None denotes no namespace; prefixes are not used.
    """

    member_sha256: str
    path: tuple[ManifestElement, ...]

    def __post_init__(self) -> None:
        _digest(self.member_sha256, "member_sha256")
        if (
            not isinstance(self.path, tuple)
            or not self.path
            or not all(isinstance(item, ManifestElement) for item in self.path)
            or self.path[0] != ManifestElement(None, "manifest", 0)
        ):
            raise ValueError(
                "manifest path must start with the unqualified manifest root"
            )


@dataclass(frozen=True, slots=True)
class NativeLocation:
    """A byte offset from the beginning of a specific ELF file."""

    member_sha256: str
    elf_sha256: str
    path: str
    byte_offset: int

    def __post_init__(self) -> None:
        _digest(self.member_sha256, "member_sha256")
        _digest(self.elf_sha256, "elf_sha256")
        _text(self.path, "path")
        _offset(self.byte_offset)


StaticLocation = DexLocation | ManifestLocation | NativeLocation
