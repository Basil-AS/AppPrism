"""Translate structured DEX observations into conservative KB candidates."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from appprism.analyzers.androguard import StaticModel
from appprism.knowledge import (
    KnowledgeFinding,
    KnowledgePack,
    Observation,
    evaluate,
    load_core_pack,
)

_METHOD_RE = re.compile(r"^(L[^;]+;)->([^ (]+)\(([^)]*)\).+$")
_FIELD_RE = re.compile(r"^(L[^;]+;)->([^:]+):.+$")
_TYPE_NAMES = {
    "B": "byte",
    "C": "char",
    "D": "double",
    "F": "float",
    "I": "int",
    "J": "long",
    "S": "short",
    "V": "void",
    "Z": "boolean",
}


def _type_name(descriptor: str) -> str:
    dimensions = len(descriptor) - len(descriptor.lstrip("["))
    descriptor = descriptor[dimensions:]
    if descriptor.startswith("L") and descriptor.endswith(";"):
        name = descriptor[1:-1].replace("/", ".").replace("$", ".")
    else:
        name = _TYPE_NAMES.get(descriptor, descriptor)
    return name + "[]" * dimensions


def _split_types(descriptor: str) -> tuple[str, ...]:
    values: list[str] = []
    index = 0
    while index < len(descriptor):
        start = index
        while index < len(descriptor) and descriptor[index] == "[":
            index += 1
        if index < len(descriptor) and descriptor[index] == "L":
            end = descriptor.find(";", index)
            if end < 0:
                raise ValueError("unterminated object type in DEX descriptor")
            index = end + 1
        else:
            index += 1
        if index <= start:
            raise ValueError("invalid type in DEX descriptor")
        values.append(_type_name(descriptor[start:index]))
    return tuple(values)


def _java_method_signature(target: str) -> str | None:
    match = _METHOD_RE.match(target)
    if match is None:
        return None
    class_name, method_name, params = match.groups()
    try:
        parameter_names = _split_types(params)
    except ValueError:
        return None
    class_name = class_name[1:-1].replace("/", ".").replace("$", ".")
    return f"{class_name}#{method_name}({','.join(parameter_names)})"


def _java_field_signature(target: str) -> str | None:
    match = _FIELD_RE.match(target)
    if match is None:
        return None
    class_name, field_name = match.groups()
    class_name = class_name[1:-1].replace("/", ".").replace("$", ".")
    return f"{class_name}#{field_name}"


def observations_from_model(model: StaticModel) -> tuple[Observation, ...]:
    """Produce E1 method observations; strings/permissions remain separate E0 data."""

    observations: list[Observation] = []
    for permission in model.permissions:
        if not permission:
            continue
        observations.append(
            Observation(
                kind="permission",
                value=permission,
                evidence_tier="E0",
                location=(
                    f"{model.member_sha256}!AndroidManifest.xml:"
                    f"uses-permission#{permission}"
                ),
            )
        )
    for string in model.strings:
        if not string.value:
            continue
        coordinate = (
            f"{model.member_sha256}!{string.dex_name}:string_id[{string.string_id}]"
        )
        observations.append(
            Observation(
                kind="string",
                value=string.value,
                evidence_tier="E0",
                location=coordinate,
            )
        )
        if string.value.startswith(("http://", "https://")):
            try:
                hostname = urlsplit(string.value).hostname
            except ValueError:
                hostname = None
            if hostname:
                observations.append(
                    Observation(
                        kind="domain",
                        value=hostname,
                        evidence_tier="E0",
                        location=coordinate,
                    )
                )
    for reference in model.field_refs:
        signature = _java_field_signature(reference.target)
        if signature is None:
            continue
        coordinate = (
            f"{model.member_sha256}!{reference.dex_name}:"
            f"{reference.class_descriptor}->{reference.method_name}"
            f"{reference.method_descriptor}@code-unit:"
            f"0x{reference.instruction_offset_code_units:x}"
        )
        observations.append(
            Observation(
                kind="field",
                value=signature,
                evidence_tier="E1",
                location=coordinate,
            )
        )
    for callsite in model.callsites:
        signature = _java_method_signature(callsite.target)
        if signature is None:
            continue
        coordinate = (
            f"{model.member_sha256}!{callsite.dex_name}:"
            f"{callsite.class_descriptor}->{callsite.method_name}"
            f"{callsite.method_descriptor}@code-unit:0x{callsite.instruction_offset_code_units:x}"
        )
        observations.append(
            Observation(
                kind="method",
                value=signature,
                evidence_tier="E1",
                location=coordinate,
            )
        )
    return tuple(observations)


def run_behavior_rules(
    model: StaticModel, snapshot: KnowledgePack | None = None
) -> tuple[KnowledgeFinding, ...]:
    """Evaluate exact static observations against one immutable KB snapshot."""

    return evaluate(snapshot or load_core_pack(), observations_from_model(model))


__all__ = ["observations_from_model", "run_behavior_rules"]
