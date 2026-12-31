"""Structured APK and DEX extraction through the pinned Androguard API."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

# Androguard 4.1.4 renders parameter descriptors with spaces. Match the whole
# method before canonicalizing; stopping at the first space loses overloads.
_METHOD_TARGET = re.compile(
    r"L[^;,\s]+;->[^,(\s]+\([^)]*\)(?:\[*L[^;,\s]+;|\[*[BCDFIJSZ]|V)"
)


@dataclass(frozen=True, slots=True)
class AnalyzerLimits:
    max_dex_files: int = 64
    max_methods: int = 100_000
    max_callsites: int = 250_000
    max_field_refs: int = 250_000
    max_strings: int = 100_000

    def __post_init__(self) -> None:
        values = (
            self.max_dex_files,
            self.max_methods,
            self.max_callsites,
            self.max_field_refs,
            self.max_strings,
        )
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1
            for value in values
        ):
            raise ValueError("analyzer limits must be positive integers")


@dataclass(frozen=True, slots=True)
class MethodRef:
    dex_name: str
    class_descriptor: str
    name: str
    descriptor: str
    access_flags: str


@dataclass(frozen=True, slots=True)
class CallsiteRef:
    dex_name: str
    class_descriptor: str
    method_name: str
    method_descriptor: str
    instruction_offset_code_units: int
    opcode: str
    target: str


@dataclass(frozen=True, slots=True)
class FieldRef:
    dex_name: str
    class_descriptor: str
    method_name: str
    method_descriptor: str
    instruction_offset_code_units: int
    opcode: str
    target: str


@dataclass(frozen=True, slots=True)
class StringRef:
    dex_name: str
    string_id: int
    value: str


@dataclass(frozen=True, slots=True)
class StaticModel:
    member_sha256: str
    member_name: str
    package_name: str | None
    version_name: str | None
    version_code: str | None
    min_sdk: str | None
    target_sdk: str | None
    permissions: tuple[str, ...]
    activities: tuple[str, ...]
    services: tuple[str, ...]
    receivers: tuple[str, ...]
    providers: tuple[str, ...]
    dex_names: tuple[str, ...]
    bytecode_dex_names: tuple[str, ...]
    methods: tuple[MethodRef, ...]
    callsites: tuple[CallsiteRef, ...]
    field_refs: tuple[FieldRef, ...]
    strings: tuple[StringRef, ...]


@dataclass(frozen=True, slots=True)
class StaticModelResult:
    model: StaticModel
    status: Literal["complete", "partial"]
    warnings: tuple[str, ...]


def _optional_string(value: Any) -> str | None:
    return None if value is None else str(value)


def _code_units(byte_offset: int) -> int:
    """Androguard get_instructions_idx() counts bytes, DEX addresses use u16s."""
    if type(byte_offset) is not int or byte_offset < 0 or byte_offset % 2:
        raise ValueError("invalid DEX instruction byte offset")
    return byte_offset // 2


def build_static_model(
    *,
    apk: Any,
    dex_factory: Callable[[bytes], Any],
    member_sha256: str,
    member_name: str,
    limits: AnalyzerLimits = AnalyzerLimits(),
) -> StaticModelResult:
    """Normalize an APK parser and DEX parser into stable static observations."""

    dex_names = tuple(str(name) for name in apk.get_dex_names())
    dex_payloads = apk.get_all_dex()
    warnings: list[str] = []
    methods: list[MethodRef] = []
    callsites: list[CallsiteRef] = []
    field_refs: list[FieldRef] = []
    strings: list[StringRef] = []
    bytecode_dex_names: list[str] = []
    string_cap_hit = False

    if len(dex_names) > limits.max_dex_files:
        warnings.append(
            f"DEX cap reached: {limits.max_dex_files} of {len(dex_names)} files"
        )
    payload_count = 0
    capped_dex_inventory = len(dex_names) > limits.max_dex_files
    for index, payload in enumerate(dex_payloads):
        if index >= limits.max_dex_files:
            capped_dex_inventory = True
            warnings.append(f"DEX payload cap reached: {limits.max_dex_files} files")
            break
        payload_count += 1
        dex_name = (
            dex_names[index] if index < len(dex_names) else f"classes{index + 1}.dex"
        )
        try:
            dex = dex_factory(payload)
            dex_complete = True
            if not string_cap_hit:
                for string_id, value in enumerate(dex.get_strings()):
                    if len(strings) >= limits.max_strings:
                        warnings.append(f"string cap reached: {limits.max_strings}")
                        string_cap_hit = True
                        break
                    strings.append(
                        StringRef(
                            dex_name=dex_name, string_id=string_id, value=str(value)
                        )
                    )
            for klass in dex.get_classes():
                if (
                    len(methods) >= limits.max_methods
                    or len(callsites) >= limits.max_callsites
                    or len(field_refs) >= limits.max_field_refs
                ):
                    warnings.append("method or callsite cap reached")
                    dex_complete = False
                    break
                class_descriptor = str(klass.get_name())
                for method in klass.get_methods():
                    if len(callsites) >= limits.max_callsites:
                        warnings.append(f"callsite cap reached: {limits.max_callsites}")
                        dex_complete = False
                        break
                    if len(field_refs) >= limits.max_field_refs:
                        warnings.append(
                            f"field reference cap reached: {limits.max_field_refs}"
                        )
                        dex_complete = False
                        break
                    if len(methods) >= limits.max_methods:
                        warnings.append(f"method cap reached: {limits.max_methods}")
                        dex_complete = False
                        break
                    method_name = str(method.get_name())
                    descriptor = "".join(str(method.get_descriptor()).split())
                    methods.append(
                        MethodRef(
                            dex_name=dex_name,
                            class_descriptor=class_descriptor,
                            name=method_name,
                            descriptor=descriptor,
                            access_flags=str(method.get_access_flags_string()),
                        )
                    )
                    for offset, instruction in method.get_instructions_idx():
                        if len(callsites) >= limits.max_callsites:
                            warnings.append(
                                f"callsite cap reached: {limits.max_callsites}"
                            )
                            dex_complete = False
                            break
                        if len(field_refs) >= limits.max_field_refs:
                            warnings.append(
                                f"field reference cap reached: {limits.max_field_refs}"
                            )
                            dex_complete = False
                            break
                        opcode = str(instruction.get_name())
                        output = str(instruction.get_output())
                        if opcode.startswith("invoke-"):
                            target_match = _METHOD_TARGET.search(output)
                            if target_match:
                                callsites.append(
                                    CallsiteRef(
                                        dex_name=dex_name,
                                        class_descriptor=class_descriptor,
                                        method_name=method_name,
                                        method_descriptor=descriptor,
                                        instruction_offset_code_units=_code_units(
                                            offset
                                        ),
                                        opcode=opcode,
                                        target="".join(target_match.group(0).split()),
                                    )
                                )
                        elif opcode.startswith(("sget", "iget")):
                            target_match = re.search(
                                r"(L[^,\s]+;)->([^:,\s]+)(?::|\s+)([^,\s]+)",
                                output,
                            )
                            if target_match:
                                field_refs.append(
                                    FieldRef(
                                        dex_name=dex_name,
                                        class_descriptor=class_descriptor,
                                        method_name=method_name,
                                        method_descriptor=descriptor,
                                        instruction_offset_code_units=_code_units(
                                            offset
                                        ),
                                        opcode=opcode,
                                        target=(
                                            f"{target_match.group(1)}->"
                                            f"{target_match.group(2)}:"
                                            f"{target_match.group(3)}"
                                        ),
                                    )
                                )
                    if not dex_complete:
                        break
                if not dex_complete:
                    break
            if dex_complete:
                bytecode_dex_names.append(dex_name)
            else:
                break
        except Exception as exc:  # noqa: BLE001 - parser failures are stage data
            warnings.append(f"{dex_name}: {type(exc).__name__}: {str(exc)[:500]}")
    if not capped_dex_inventory and payload_count != len(dex_names):
        warnings.append(
            f"DEX inventory mismatch: {len(dex_names)} names for {payload_count} payloads"
        )

    model = StaticModel(
        member_sha256=member_sha256,
        member_name=member_name,
        package_name=_optional_string(apk.get_package()),
        version_name=_optional_string(apk.get_androidversion_name()),
        version_code=_optional_string(apk.get_androidversion_code()),
        min_sdk=_optional_string(apk.get_min_sdk_version()),
        target_sdk=_optional_string(apk.get_target_sdk_version()),
        permissions=tuple(sorted(str(value) for value in apk.get_permissions())),
        activities=tuple(sorted(str(value) for value in apk.get_activities())),
        services=tuple(sorted(str(value) for value in apk.get_services())),
        receivers=tuple(sorted(str(value) for value in apk.get_receivers())),
        providers=tuple(sorted(str(value) for value in apk.get_providers())),
        dex_names=dex_names,
        bytecode_dex_names=tuple(bytecode_dex_names),
        methods=tuple(methods),
        callsites=tuple(callsites),
        field_refs=tuple(field_refs),
        strings=tuple(strings),
    )
    return StaticModelResult(
        model=model,
        status="partial" if warnings else "complete",
        warnings=tuple(warnings),
    )


def extract_static_model(
    apk_path: str,
    *,
    member_sha256: str,
    member_name: str,
    limits: AnalyzerLimits = AnalyzerLimits(),
) -> StaticModelResult:
    """Parse an APK using Androguard; call only inside the isolated worker."""

    from loguru import logger

    logger.remove()
    from androguard.core.apk import APK
    from androguard.core.dex import DEX

    return build_static_model(
        apk=APK(apk_path, raw=False),
        dex_factory=DEX,
        member_sha256=member_sha256,
        member_name=member_name,
        limits=limits,
    )


__all__ = [
    "AnalyzerLimits",
    "CallsiteRef",
    "FieldRef",
    "MethodRef",
    "StaticModel",
    "StaticModelResult",
    "StringRef",
    "build_static_model",
    "extract_static_model",
]
