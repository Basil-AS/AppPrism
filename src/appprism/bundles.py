"""Format-aware inventory for known Android ZIP containers.

Container metadata is only an inventory hint. Package identity, split semantics,
and signatures are deliberately left unresolved for an isolated analyzer.
"""

import json
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import PurePosixPath
from zipfile import ZipFile, ZipInfo

from appprism.archive import MAX_MEMBER_COMPRESSION_RATIO
from appprism.errors import ArtifactImportError
from appprism.models import ContainerKind, MemberRole

MemberSpec = tuple[ZipInfo, MemberRole]
MAX_METADATA_BYTES = 1024 * 1024


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ArtifactImportError(
                f"container metadata has a duplicate JSON key: {key}"
            )
        result[key] = value
    return result


@dataclass(frozen=True, slots=True)
class BundleInventory:
    container_kind: ContainerKind
    members: tuple[MemberSpec, ...]


def _reject_constant(value: str) -> None:
    raise ArtifactImportError(f"container metadata has invalid JSON constant: {value}")


def _read_metadata(archive: ZipFile, info: ZipInfo) -> object:
    if info.file_size > MAX_METADATA_BYTES:
        raise ArtifactImportError(
            "container metadata exceeds the configured byte limit"
        )
    if info.compress_size == 0 and info.file_size:
        raise ArtifactImportError("metadata has an invalid compression size")
    if (
        info.compress_size
        and info.file_size / info.compress_size > MAX_MEMBER_COMPRESSION_RATIO
    ):
        raise ArtifactImportError("metadata exceeds the compression ratio limit")
    try:
        with archive.open(info) as stream:
            raw = stream.read(MAX_METADATA_BYTES + 1)
        if len(raw) > MAX_METADATA_BYTES or len(raw) != info.file_size:
            raise ArtifactImportError(
                "container metadata exceeds the configured byte limit"
            )
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_constant,
        )
    except ArtifactImportError:
        raise
    except (
        OSError,
        EOFError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
        ValueError,
        zipfile.BadZipFile,
        zlib.error,
    ) as exc:
        raise ArtifactImportError("container metadata is not valid UTF-8 JSON") from exc


def _root_entries(infos: tuple[ZipInfo, ...]) -> dict[str, list[ZipInfo]]:
    result: dict[str, list[ZipInfo]] = {}
    for info in infos:
        if not info.is_dir():
            result.setdefault(info.filename, []).append(info)
    return result


def _member_specs(infos: tuple[ZipInfo, ...]) -> tuple[MemberSpec, ...]:
    specs: list[MemberSpec] = []
    for info in infos:
        if info.is_dir():
            continue
        suffix = PurePosixPath(info.filename).suffix.casefold()
        if suffix == ".apk":
            specs.append((info, "apk_candidate"))
        elif suffix in {".obb", ".idsig"}:
            specs.append((info, "opaque_sidecar"))
    return tuple(sorted(specs, key=lambda spec: spec[0].filename))


def _inspect_apks(archive: ZipFile, infos: tuple[ZipInfo, ...]) -> BundleInventory:
    roots = _root_entries(infos)
    bundletool_tocs = [name for name in ("toc.pb", "toc.json") if name in roots]
    sai_manifests = [
        name for name in ("meta.sai_v1.json", "meta.sai_v2.json") if name in roots
    ]
    if len(bundletool_tocs) + len(sai_manifests) > 1:
        raise ArtifactImportError(
            "APKS container has conflicting or duplicate format markers"
        )
    if bundletool_tocs:
        kind: ContainerKind = "bundletool_apks"
        marker = roots[bundletool_tocs[0]][0]
        if marker.is_dir():
            raise ArtifactImportError("bundletool APKS metadata marker is not a file")
    elif sai_manifests:
        kind = "sai_apks"
        marker = roots[sai_manifests[0]][0]
        if marker.file_size > MAX_METADATA_BYTES:
            raise ArtifactImportError(
                "SAI APKS metadata exceeds the configured byte limit"
            )
        metadata = _read_metadata(archive, marker)
        if not isinstance(metadata, dict):
            raise ArtifactImportError("SAI APKS metadata must be a JSON object")
    else:
        raise ArtifactImportError(
            "unsupported APKS format: known metadata marker is missing"
        )

    specs = _member_specs(infos)
    if not any(role == "apk_candidate" for _, role in specs):
        raise ArtifactImportError("APKS container contains no APK candidates")
    return BundleInventory(kind, specs)


def _xapk_manifest(archive: ZipFile, roots: dict[str, list[ZipInfo]]) -> dict:
    manifests = roots.get("manifest.json", [])
    if len(manifests) != 1:
        raise ArtifactImportError("XAPK must contain one root manifest.json")
    metadata = _read_metadata(archive, manifests[0])
    if not isinstance(metadata, dict):
        raise ArtifactImportError("XAPK manifest must be a JSON object")
    return metadata


def _inspect_xapk(archive: ZipFile, infos: tuple[ZipInfo, ...]) -> BundleInventory:
    roots = _root_entries(infos)
    metadata = _xapk_manifest(archive, roots)
    all_specs = _member_specs(infos)
    candidates = {
        info.filename: info for info, role in all_specs if role == "apk_candidate"
    }
    split_apks = metadata.get("split_apks")
    raw_version = metadata.get("xapk_version")
    if isinstance(raw_version, bool) or raw_version not in (None, 1, 2, "1", "2"):
        raise ArtifactImportError("unsupported XAPK manifest version")
    version = str(raw_version) if raw_version is not None else None
    pkg_name = metadata.get("package_name")
    pkg_base = pkg_name.casefold() if isinstance(pkg_name, str) and pkg_name else None
    if version == "2" and split_apks is None:
        raise ArtifactImportError("XAPK v2 manifest is missing split_apks")
    if split_apks is None:
        if len(candidates) != 1:
            raise ArtifactImportError(
                "XAPK without split_apks must contain exactly one APK candidate"
            )
    else:
        if version != "2":
            raise ArtifactImportError("XAPK split_apks requires manifest version 2")
        if not isinstance(split_apks, list) or not split_apks:
            raise ArtifactImportError("XAPK split_apks must be a non-empty list")
        listed: list[str] = []
        ids: set[str] = set()
        base_ids = 0
        for entry in split_apks:
            if not isinstance(entry, dict):
                raise ArtifactImportError(
                    "XAPK split_apks entries must use the documented {file,id} object form"
                )
            name, split_id = entry.get("file"), entry.get("id")
            if (
                not isinstance(name, str)
                or not name
                or not isinstance(split_id, str)
                or not split_id
            ):
                raise ArtifactImportError("XAPK split_apks entry is missing file or id")
            if name in listed or split_id.casefold() in ids:
                raise ArtifactImportError(
                    "XAPK split_apks contains duplicate file or id"
                )
            listed.append(name)
            folded = split_id.casefold()
            ids.add(folded)
            base_ids += folded == "base" or (
                pkg_base is not None and folded == pkg_base
            )
        if base_ids != 1 or set(listed) != set(candidates):
            raise ArtifactImportError(
                "XAPK split_apks must list every APK member and one base id"
            )
    return BundleInventory("xapk", all_specs)


def _inspect_apkm(infos: tuple[ZipInfo, ...]) -> BundleInventory:
    specs = _member_specs(infos)
    candidates = [info for info, role in specs if role == "apk_candidate"]
    if not any(info.filename == "base.apk" for info in candidates):
        raise ArtifactImportError("APKM layout must contain a root base APK")
    if not candidates:
        raise ArtifactImportError("APKM contains no APK candidates")
    return BundleInventory("apkm", specs)


def inspect_container(
    archive: ZipFile, infos: tuple[ZipInfo, ...], suffix: str
) -> BundleInventory:
    extension = suffix.casefold()
    if extension == ".apk":
        if "AndroidManifest.xml" not in _root_entries(infos):
            raise ArtifactImportError("APK is missing root AndroidManifest.xml")
        return BundleInventory("apk", ())
    if extension == ".apks":
        return _inspect_apks(archive, infos)
    if extension == ".xapk":
        return _inspect_xapk(archive, infos)
    if extension == ".apkm":
        return _inspect_apkm(infos)
    raise ArtifactImportError(f"unsupported artifact extension: {suffix or '(none)'}")
