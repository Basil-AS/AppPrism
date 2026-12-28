"""Pure-Python parser for Android Binary XML (AXML), Network Security Config, and ARSC strings."""

from __future__ import annotations

import re
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass

_RES_STRING_POOL_TYPE = 0x0001
_RES_XML_TYPE = 0x0003
_RES_TABLE_TYPE = 0x0002
_RES_TABLE_PACKAGE_TYPE = 0x0200
_RES_XML_START_NAMESPACE_TYPE = 0x0100
_RES_XML_END_NAMESPACE_TYPE = 0x0101
_RES_XML_START_ELEMENT_TYPE = 0x0102
_RES_XML_END_ELEMENT_TYPE = 0x0103
_RES_XML_RESOURCE_MAP_TYPE = 0x0180

_TYPE_NULL = 0x00
_TYPE_REFERENCE = 0x01
_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12

_ANDROID_NS = "http://schemas.android.com/apk/res/android"
_URL_RE = re.compile(r"https?://[^\s\"'<>\\\x00-\x1f]{4,512}", re.IGNORECASE)
_MAX_STRINGS_POOL = 500_000
_MAX_AXML_ELEMENTS = 100_000


@dataclass(frozen=True, slots=True)
class PermissionSpec:
    name: str
    max_sdk_version: int | None = None
    uses_permission_flags: int | None = None
    sdk23_only: bool = False


@dataclass(frozen=True, slots=True)
class ComponentSpec:
    kind: str  # activity | activity-alias | service | receiver | provider
    name: str
    exported: bool | None
    exported_inferred: bool
    permission: str | None
    intent_actions: tuple[str, ...]
    authorities: str | None = None


@dataclass(frozen=True, slots=True)
class ManifestInfo:
    package_name: str | None
    version_name: str | None
    version_code: int | None
    long_version_code: int | None
    min_sdk: int | None
    target_sdk: int | None
    compile_sdk: int | None
    split_name: str | None
    is_feature_split: bool
    config_for_split: str | None
    uses_splits: tuple[str, ...]
    required_split_types: tuple[str, ...]
    split_types: tuple[str, ...]
    debuggable: bool | None
    allow_backup: bool | None
    uses_cleartext_traffic: bool | None
    has_code: bool | None
    extract_native_libs: bool | None
    request_legacy_external_storage: bool | None
    network_security_config_ref: int | None
    permissions: tuple[PermissionSpec, ...]
    components: tuple[ComponentSpec, ...]
    queries_packages: tuple[str, ...]
    meta_data: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class NetworkSecurityConfigInfo:
    source_path: str
    cleartext_permitted: bool | None
    trusts_user_certs: bool
    trusts_system_certs: bool
    pinned_domains: tuple[str, ...]
    cleartext_domains: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class XmlAttribute:
    namespace: str
    name: str
    value_type: int
    raw_value: str | None
    data: int
    resolved: str | int | bool | None


@dataclass(frozen=True, slots=True)
class XmlElement:
    tag: str
    namespace: str
    depth: int
    attributes: dict[str, XmlAttribute]


def _decode_length8(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    pos += 1
    if first & 0x80:
        length = ((first & 0x7F) << 8) | data[pos]
        pos += 1
        return length, pos
    return first, pos


def _decode_length16(data: bytes, pos: int) -> tuple[int, int]:
    first = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if first & 0x8000:
        second = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        return ((first & 0x7FFF) << 16) | second, pos
    return first, pos


def _parse_string_pool(
    data: bytes, offset: int, chunk_size: int, max_strings: int = _MAX_STRINGS_POOL
) -> list[str]:
    if chunk_size < 28 or offset + chunk_size > len(data):
        return []
    (
        header_size,
        _chunk_size,
        string_count,
        _style_count,
        flags,
        strings_start,
        _styles_start,
    ) = struct.unpack_from("<HIIIIII", data, offset + 2)
    if header_size < 28 or string_count > max_strings:
        return []
    is_utf8 = bool(flags & 0x100)
    offsets_base = offset + header_size
    strings_base = offset + strings_start
    end = offset + chunk_size
    if offsets_base + string_count * 4 > end or strings_base > end:
        return []
    result: list[str] = []
    for idx in range(string_count):
        rel = struct.unpack_from("<I", data, offsets_base + idx * 4)[0]
        pos = strings_base + rel
        if pos >= end:
            result.append("")
            continue
        try:
            if is_utf8:
                _char_len, pos = _decode_length8(data, pos)
                byte_len, pos = _decode_length8(data, pos)
                if pos + byte_len > end:
                    result.append("")
                    continue
                result.append(data[pos : pos + byte_len].decode("utf-8", "replace"))
            else:
                char_len, pos = _decode_length16(data, pos)
                byte_len = char_len * 2
                if pos + byte_len > end:
                    result.append("")
                    continue
                result.append(data[pos : pos + byte_len].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            result.append("")
    return result


def parse_axml_elements(data: bytes) -> list[XmlElement]:
    """Decode Android Binary XML into a flat ordered list of XmlElement records."""
    if len(data) < 8:
        raise ValueError("AXML buffer is too short")
    chunk_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != _RES_XML_TYPE or header_size < 8 or total_size > len(data):
        raise ValueError("invalid AXML header")

    strings: list[str] = []
    namespaces: dict[str, str] = {}
    elements: list[XmlElement] = []
    pos = header_size
    depth = 0
    limit = min(total_size, len(data))

    while pos + 8 <= limit and len(elements) < _MAX_AXML_ELEMENTS:
        ctype, chdr, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or chdr < 8 or pos + csize > limit:
            break
        if ctype == _RES_STRING_POOL_TYPE:
            strings = _parse_string_pool(data, pos, csize)
        elif ctype == _RES_XML_START_NAMESPACE_TYPE and csize >= 24:
            _line, _comment, prefix_idx, uri_idx = struct.unpack_from(
                "<IIII", data, pos + 8
            )
            if 0 <= prefix_idx < len(strings) and 0 <= uri_idx < len(strings):
                namespaces[strings[uri_idx]] = strings[prefix_idx]
        elif ctype == _RES_XML_START_ELEMENT_TYPE and csize >= 36:
            _line, _comment, ns_idx, name_idx, attr_start, attr_size, attr_count = (
                struct.unpack_from("<IIIIHHH", data, pos + 8)
            )
            tag_ns = strings[ns_idx] if 0 <= ns_idx < len(strings) else ""
            tag_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            attrs: dict[str, XmlAttribute] = {}
            attr_base = pos + 16 + attr_start
            step = max(20, attr_size)
            for idx in range(attr_count):
                apos = attr_base + idx * step
                if apos + 20 > pos + csize:
                    break
                a_ns, a_name, a_raw, _a_size, _a_res0, a_type, a_data = (
                    struct.unpack_from("<IIIHBBI", data, apos)
                )
                ans = strings[a_ns] if 0 <= a_ns < len(strings) else ""
                aname = strings[a_name] if 0 <= a_name < len(strings) else ""
                raw_str = strings[a_raw] if 0 <= a_raw < len(strings) else None
                resolved: str | int | bool | None
                if a_type == _TYPE_STRING:
                    resolved = (
                        strings[a_data] if 0 <= a_data < len(strings) else raw_str
                    )
                elif a_type == _TYPE_INT_BOOLEAN:
                    resolved = bool(a_data)
                elif a_type in (_TYPE_INT_DEC, _TYPE_INT_HEX, _TYPE_REFERENCE):
                    resolved = a_data
                elif a_type == _TYPE_NULL:
                    resolved = None
                else:
                    resolved = raw_str if raw_str is not None else a_data
                key = f"android:{aname}" if ans == _ANDROID_NS else aname
                attrs[key] = XmlAttribute(
                    namespace=ans,
                    name=aname,
                    value_type=a_type,
                    raw_value=raw_str,
                    data=a_data,
                    resolved=resolved,
                )
            elements.append(
                XmlElement(
                    tag=tag_name, namespace=tag_ns, depth=depth, attributes=attrs
                )
            )
            depth += 1
        elif ctype == _RES_XML_END_ELEMENT_TYPE:
            depth = max(0, depth - 1)
        pos += csize
    return elements


def _attr_str(elem: XmlElement, key: str) -> str | None:
    attr = elem.attributes.get(key)
    if attr is None:
        return None
    if isinstance(attr.resolved, str):
        return attr.resolved
    if attr.raw_value is not None:
        return attr.raw_value
    if attr.resolved is not None:
        return str(attr.resolved)
    return None


def _attr_int(elem: XmlElement, key: str) -> int | None:
    attr = elem.attributes.get(key)
    if attr is None:
        return None
    if isinstance(attr.resolved, bool):
        return int(attr.resolved)
    if isinstance(attr.resolved, int):
        return attr.resolved
    if isinstance(attr.resolved, str):
        try:
            return int(attr.resolved, 0)
        except ValueError:
            return None
    return None


def _attr_bool(elem: XmlElement, key: str) -> bool | None:
    attr = elem.attributes.get(key)
    if attr is None:
        return None
    if isinstance(attr.resolved, bool):
        return attr.resolved
    if isinstance(attr.resolved, int):
        return bool(attr.resolved)
    if isinstance(attr.resolved, str):
        lowered = attr.resolved.lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None


def _attr_ref(elem: XmlElement, key: str) -> int | None:
    attr = elem.attributes.get(key)
    if attr is None:
        return None
    if attr.value_type == _TYPE_REFERENCE and attr.data:
        return attr.data
    return None


def _csv(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(sorted({item.strip() for item in value.split(",") if item.strip()}))


def _resolve_component_name(package_name: str | None, name: str | None) -> str | None:
    if not name:
        return None
    if name.startswith(".") and package_name:
        return package_name + name
    if "." not in name and package_name:
        return f"{package_name}.{name}"
    return name


def parse_manifest(data: bytes) -> ManifestInfo:
    """Extract structured manifest metadata, flags, permissions, and components."""
    elements = parse_axml_elements(data)
    package_name: str | None = None
    version_name: str | None = None
    version_code: int | None = None
    version_code_major: int | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    compile_sdk: int | None = None
    split_name: str | None = None
    is_feature_split = False
    config_for_split: str | None = None
    uses_splits: list[str] = []
    required_split_types: tuple[str, ...] = ()
    split_types: tuple[str, ...] = ()
    debuggable: bool | None = None
    allow_backup: bool | None = None
    uses_cleartext_traffic: bool | None = None
    has_code: bool | None = None
    extract_native_libs: bool | None = None
    request_legacy_external_storage: bool | None = None
    network_security_config_ref: int | None = None
    permissions: list[PermissionSpec] = []
    components: list[ComponentSpec] = []
    queries_packages: list[str] = []
    meta_data: list[tuple[str, str]] = []

    component_tags = {"activity", "activity-alias", "service", "receiver", "provider"}
    active_component: dict | None = None
    in_queries = False
    queries_depth = -1

    def flush_component() -> None:
        nonlocal active_component
        if active_component is None:
            return
        actions = tuple(sorted(set(active_component["actions"])))
        explicit_exported = active_component["exported"]
        has_filters = active_component["has_filters"]
        if explicit_exported is not None:
            exported = explicit_exported
            inferred = False
        elif has_filters:
            exported = True
            inferred = True
        else:
            exported = False
            inferred = True
        components.append(
            ComponentSpec(
                kind=active_component["kind"],
                name=active_component["name"],
                exported=exported,
                exported_inferred=inferred,
                permission=active_component["permission"],
                intent_actions=actions,
                authorities=active_component["authorities"],
            )
        )
        active_component = None

    for elem in elements:
        if in_queries and elem.depth <= queries_depth:
            in_queries = False
        if active_component is not None and elem.depth <= active_component["depth"]:
            flush_component()

        tag = elem.tag
        if tag == "manifest" and elem.depth == 0:
            package_name = _attr_str(elem, "package")
            version_name = _attr_str(elem, "android:versionName")
            version_code = _attr_int(elem, "android:versionCode")
            version_code_major = _attr_int(elem, "android:versionCodeMajor")
            compile_sdk = _attr_int(elem, "android:compileSdkVersion")
            split_name = _attr_str(elem, "split")
            is_feature_split = bool(_attr_bool(elem, "android:isFeatureSplit"))
            config_for_split = _attr_str(elem, "configForSplit")
            required_split_types = _csv(_attr_str(elem, "android:requiredSplitTypes"))
            split_types = _csv(_attr_str(elem, "android:splitTypes"))
        elif tag == "uses-sdk":
            min_sdk = _attr_int(elem, "android:minSdkVersion")
            target_sdk = _attr_int(elem, "android:targetSdkVersion")
        elif tag == "uses-split":
            name = _attr_str(elem, "android:name")
            if name:
                uses_splits.append(name)
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            name = _attr_str(elem, "android:name")
            if name:
                permissions.append(
                    PermissionSpec(
                        name=name,
                        max_sdk_version=_attr_int(elem, "android:maxSdkVersion"),
                        uses_permission_flags=_attr_int(
                            elem, "android:usesPermissionFlags"
                        ),
                        sdk23_only=(tag == "uses-permission-sdk-23"),
                    )
                )
        elif tag == "application":
            debuggable = _attr_bool(elem, "android:debuggable")
            allow_backup = _attr_bool(elem, "android:allowBackup")
            uses_cleartext_traffic = _attr_bool(elem, "android:usesCleartextTraffic")
            has_code = _attr_bool(elem, "android:hasCode")
            extract_native_libs = _attr_bool(elem, "android:extractNativeLibs")
            request_legacy_external_storage = _attr_bool(
                elem, "android:requestLegacyExternalStorage"
            )
            network_security_config_ref = _attr_ref(
                elem, "android:networkSecurityConfig"
            )
        elif tag == "queries":
            in_queries = True
            queries_depth = elem.depth
        elif tag == "package" and in_queries:
            qpkg = _attr_str(elem, "android:name")
            if qpkg:
                queries_packages.append(qpkg)
        elif tag in component_tags:
            raw_name = _attr_str(elem, "android:name")
            resolved_name = _resolve_component_name(package_name, raw_name)
            if resolved_name:
                active_component = {
                    "kind": tag,
                    "name": resolved_name,
                    "depth": elem.depth,
                    "exported": _attr_bool(elem, "android:exported"),
                    "permission": _attr_str(elem, "android:permission"),
                    "authorities": _attr_str(elem, "android:authorities"),
                    "has_filters": False,
                    "actions": [],
                }
        elif tag == "intent-filter" and active_component is not None:
            active_component["has_filters"] = True
        elif tag == "action" and active_component is not None:
            action_name = _attr_str(elem, "android:name")
            if action_name:
                active_component["actions"].append(action_name)
        elif tag == "meta-data" and elem.depth == 2:
            key = _attr_str(elem, "android:name")
            val = _attr_str(elem, "android:value")
            if key and val is not None:
                meta_data.append((key, val[:256]))

    flush_component()

    long_version_code: int | None = None
    if version_code is not None:
        major = (version_code_major or 0) & 0xFFFFFFFF
        long_version_code = (major << 32) | (version_code & 0xFFFFFFFF)

    return ManifestInfo(
        package_name=package_name,
        version_name=version_name,
        version_code=version_code,
        long_version_code=long_version_code,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        compile_sdk=compile_sdk,
        split_name=split_name,
        is_feature_split=is_feature_split,
        config_for_split=config_for_split,
        uses_splits=tuple(sorted(set(uses_splits))),
        required_split_types=required_split_types,
        split_types=split_types,
        debuggable=debuggable,
        allow_backup=allow_backup,
        uses_cleartext_traffic=uses_cleartext_traffic,
        has_code=has_code,
        extract_native_libs=extract_native_libs,
        request_legacy_external_storage=request_legacy_external_storage,
        network_security_config_ref=network_security_config_ref,
        permissions=tuple(
            sorted(permissions, key=lambda spec: (spec.name, spec.sdk23_only))
        ),
        components=tuple(components),
        queries_packages=tuple(sorted(set(queries_packages))),
        meta_data=tuple(sorted(set(meta_data))[:200]),
    )


def parse_network_security_config(
    data: bytes, source_path: str
) -> NetworkSecurityConfigInfo | None:
    """Parse network_security_config XML in either AXML or plain UTF-8 XML form."""
    cleartext: bool | None = None
    trusts_user = False
    trusts_system = False
    pinned: set[str] = set()
    cleartext_domains: set[str] = set()
    current_domain_cleartext: bool | None = None
    in_pin_set = False
    in_domain_cfg = False
    in_domain = False
    domain_cfg_depth = -1
    pin_depth = -1

    def handle_start(tag: str, depth: int, attrs: dict[str, str | bool | None]) -> None:
        nonlocal cleartext, trusts_user, trusts_system
        nonlocal current_domain_cleartext, in_pin_set, in_domain_cfg, in_domain
        nonlocal domain_cfg_depth, pin_depth
        if in_domain_cfg and depth <= domain_cfg_depth:
            in_domain_cfg = False
            current_domain_cleartext = None
        if in_pin_set and depth <= pin_depth:
            in_pin_set = False
        if tag == "base-config":
            val = attrs.get("cleartextTrafficPermitted")
            if isinstance(val, bool):
                cleartext = val
            elif isinstance(val, str):
                cleartext = val.lower() == "true"
        elif tag == "domain-config":
            in_domain_cfg = True
            domain_cfg_depth = depth
            val = attrs.get("cleartextTrafficPermitted")
            if isinstance(val, bool):
                current_domain_cleartext = val
            elif isinstance(val, str):
                current_domain_cleartext = val.lower() == "true"
            else:
                current_domain_cleartext = None
        elif tag == "pin-set":
            in_pin_set = True
            pin_depth = depth
        elif tag == "certificates":
            src = attrs.get("src")
            if src == "user":
                trusts_user = True
            elif src == "system":
                trusts_system = True
        elif tag == "domain":
            in_domain = True

    if len(data) >= 8 and struct.unpack_from("<H", data, 0)[0] == _RES_XML_TYPE:
        try:
            elements = parse_axml_elements(data)
        except ValueError:
            return None
        for elem in elements:
            mapped = {attr.name: attr.resolved for attr in elem.attributes.values()}
            handle_start(elem.tag, elem.depth, mapped)
            if elem.tag == "domain" and current_domain_cleartext:
                for val in mapped.values():
                    if isinstance(val, str) and "." in val:
                        cleartext_domains.add(val.lower())
        if not any(elem.tag == "network-security-config" for elem in elements):
            return None
    else:
        try:
            text = data.decode("utf-8", "strict")
            if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
                return None
            root = ET.fromstring(text)
        except (UnicodeDecodeError, ET.ParseError):
            return None
        if root.tag != "network-security-config":
            return None

        def walk(node: ET.Element, depth: int) -> None:
            nonlocal in_domain
            handle_start(node.tag, depth, dict(node.attrib))
            if node.tag == "domain" and node.text:
                dom = node.text.strip().lower()
                if dom:
                    if current_domain_cleartext:
                        cleartext_domains.add(dom)
                    if any(child.tag == "pin-set" for child in node):
                        pinned.add(dom)
            if node.tag == "domain-config" and any(
                child.tag == "pin-set" for child in node
            ):
                for child in node:
                    if child.tag == "domain" and child.text:
                        pinned.add(child.text.strip().lower())
            in_domain = False
            for child in node:
                walk(child, depth + 1)

        walk(root, 0)

    return NetworkSecurityConfigInfo(
        source_path=source_path,
        cleartext_permitted=cleartext,
        trusts_user_certs=trusts_user,
        trusts_system_certs=trusts_system,
        pinned_domains=tuple(sorted(pinned)),
        cleartext_domains=tuple(sorted(cleartext_domains)),
    )


def extract_arsc_urls(data: bytes, *, max_strings: int = 100_000) -> tuple[str, ...]:
    """Scan the global string pool of resources.arsc for HTTP(S) URLs."""
    if len(data) < 12:
        return ()
    ctype, chdr, csize = struct.unpack_from("<HHI", data, 0)
    if ctype != _RES_TABLE_TYPE or chdr < 12 or csize > len(data):
        return ()
    pos = chdr
    urls: set[str] = set()
    limit = min(csize, len(data))
    while pos + 8 <= limit:
        sub_type, _sub_hdr, sub_size = struct.unpack_from("<HHI", data, pos)
        if sub_size < 8 or pos + sub_size > limit:
            break
        if sub_type == _RES_STRING_POOL_TYPE:
            for item in _parse_string_pool(
                data, pos, sub_size, max_strings=max_strings
            ):
                if "http" in item.lower():
                    for match in _URL_RE.findall(item):
                        urls.add(match)
            break
        if sub_type == _RES_TABLE_PACKAGE_TYPE:
            break
        pos += sub_size
    return tuple(sorted(urls))
