from __future__ import annotations

import pytest

from appprism.analyzers.androguard import (
    AnalyzerLimits,
    StaticModel,
    build_static_model,
)


class FakeInstruction:
    def __init__(self, name: str, output: str) -> None:
        self.name = name
        self.output = output

    def get_name(self) -> str:
        return self.name

    def get_output(self) -> str:
        return self.output


class FakeEncodedMethod:
    def __init__(
        self,
        name: str,
        descriptor: str,
        instructions: list[tuple[int, FakeInstruction]],
    ) -> None:
        self.name = name
        self.descriptor = descriptor
        self.instructions = instructions

    def get_name(self) -> str:
        return self.name

    def get_descriptor(self) -> str:
        return self.descriptor

    def get_access_flags_string(self) -> str:
        return "public"

    def get_instructions_idx(self):
        return iter(self.instructions)


class FakeClass:
    def get_name(self) -> str:
        return "Lexample/App;"

    def get_superclassname(self) -> str:
        return "Ljava/lang/Object;"

    def get_methods(self):
        return [
            FakeEncodedMethod(
                "collect",
                "()V",
                [
                    (
                        0x12,
                        FakeInstruction(
                            "invoke-virtual",
                            "v0, Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;",
                        ),
                    ),
                    (
                        0x16,
                        FakeInstruction(
                            "sget-object",
                            "v0, Landroid/os/Build;->FINGERPRINT Ljava/lang/String;",
                        ),
                    ),
                ],
            )
        ]

    def get_fields(self):
        return []


class FakeDex:
    def get_classes(self):
        return [FakeClass()]

    def get_strings(self):
        return ["https://telemetry.example/upload", "device"]


class FakeApk:
    def get_package(self):
        return "example.app"

    def get_androidversion_name(self):
        return "2.1"

    def get_androidversion_code(self):
        return "21"

    def get_min_sdk_version(self):
        return "23"

    def get_target_sdk_version(self):
        return "35"

    def get_permissions(self):
        return ["android.permission.READ_PHONE_STATE"]

    def get_activities(self):
        return ["example.AppActivity"]

    def get_services(self):
        return []

    def get_receivers(self):
        return []

    def get_providers(self):
        return []

    def get_dex_names(self):
        return iter(["classes.dex", "classes2.dex"])

    def get_all_dex(self):
        return [b"dex-one", b"dex-two"]


def test_build_static_model_keeps_multidex_and_instruction_coordinates() -> None:
    result = build_static_model(
        apk=FakeApk(),
        dex_factory=lambda _data: FakeDex(),
        member_sha256="a" * 64,
        member_name="base.apk",
    )

    assert isinstance(result.model, StaticModel)
    assert result.status == "complete"
    assert result.model.package_name == "example.app"
    assert result.model.version_name == "2.1"
    assert result.model.dex_names == ("classes.dex", "classes2.dex")
    assert result.model.permissions == ("android.permission.READ_PHONE_STATE",)
    assert len(result.model.methods) == 2
    assert all(
        method.dex_name in result.model.dex_names for method in result.model.methods
    )
    assert len(result.model.callsites) == 2
    assert all(
        callsite.opcode.startswith("invoke-") for callsite in result.model.callsites
    )
    assert result.model.callsites[0].instruction_offset_code_units == 0x9
    assert result.model.callsites[0].target == (
        "Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;"
    )
    assert len(result.model.field_refs) == 2
    assert result.model.field_refs[0].instruction_offset_code_units == 0xB
    assert result.model.field_refs[0].target == (
        "Landroid/os/Build;->FINGERPRINT:Ljava/lang/String;"
    )
    assert len(result.model.strings) == 4
    assert result.model.strings[0].string_id == 0
    assert result.model.strings[0].value == "https://telemetry.example/upload"


def test_build_static_model_surfaces_per_dex_parse_failure() -> None:
    calls = 0

    def fail_second(_data: bytes):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise ValueError("bad dex")
        return FakeDex()

    result = build_static_model(
        apk=FakeApk(),
        dex_factory=fail_second,
        member_sha256="b" * 64,
        member_name="base.apk",
    )

    assert result.status == "partial"
    assert result.model.dex_names == ("classes.dex", "classes2.dex")
    assert result.model.bytecode_dex_names == ("classes.dex",)
    assert result.warnings == ("classes2.dex: ValueError: bad dex",)


def test_build_static_model_marks_bounded_output_as_partial() -> None:
    result = build_static_model(
        apk=FakeApk(),
        dex_factory=lambda _data: FakeDex(),
        member_sha256="c" * 64,
        member_name="base.apk",
        limits=AnalyzerLimits(max_methods=1),
    )

    assert result.status == "partial"
    assert result.model.bytecode_dex_names == ("classes.dex",)
    assert any("cap reached" in warning for warning in result.warnings)


def test_extra_dex_payload_is_visible_when_inventory_hits_cap() -> None:
    class InconsistentApk(FakeApk):
        def get_dex_names(self):
            return iter(["classes.dex"])

        def get_all_dex(self):
            return iter([b"dex-one", b"extra-dex"])

    result = build_static_model(
        apk=InconsistentApk(),
        dex_factory=lambda _data: FakeDex(),
        member_sha256="d" * 64,
        member_name="base.apk",
        limits=AnalyzerLimits(max_dex_files=1),
    )

    assert result.status == "partial"
    assert any("DEX payload cap reached" in warning for warning in result.warnings)


@pytest.mark.parametrize("opcode", ["invoke-interface", "invoke-interface/range"])
def test_spaced_method_descriptors_keep_all_arguments_in_observations(opcode):
    from appprism.analyzers.behaviors import observations_from_model

    class ArgumentClass(FakeClass):
        def get_methods(self):
            return [
                FakeEncodedMethod(
                    "collect",
                    "(Ljava/lang/String; I)V",
                    [
                        (
                            18,
                            FakeInstruction(
                                opcode,
                                "v0, v1, v2, Landroid/view/inputmethod/InputConnection;"
                                "->getTextBeforeCursor(I I)Ljava/lang/CharSequence;",
                            ),
                        )
                    ],
                )
            ]

    class ArgumentDex(FakeDex):
        def get_classes(self):
            return [ArgumentClass()]

    result = build_static_model(
        apk=FakeApk(),
        dex_factory=lambda _: ArgumentDex(),
        member_sha256="e" * 64,
        member_name="base.apk",
    )

    assert result.status == "complete"
    call = result.model.callsites[0]
    assert call.target.endswith("getTextBeforeCursor(II)Ljava/lang/CharSequence;")
    assert call.method_descriptor == "(Ljava/lang/String;I)V"
    assert result.model.methods[0].descriptor == "(Ljava/lang/String;I)V"
    assert call.instruction_offset_code_units == 9
    assert any(
        finding.value
        == "android.view.inputmethod.InputConnection#getTextBeforeCursor(int,int)"
        and "code-unit:0x9" in finding.location
        for finding in observations_from_model(result.model)
    )


def test_unaligned_instruction_offset_is_partial_instead_of_wrong_evidence():
    class InvalidClass(FakeClass):
        def get_methods(self):
            return [
                FakeEncodedMethod(
                    "bad",
                    "()V",
                    [
                        (
                            3,
                            FakeInstruction(
                                "invoke-virtual",
                                "v0, Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;",
                            ),
                        )
                    ],
                )
            ]

    class InvalidDex(FakeDex):
        def get_classes(self):
            return [InvalidClass()]

    result = build_static_model(
        apk=FakeApk(),
        dex_factory=lambda _: InvalidDex(),
        member_sha256="f" * 64,
        member_name="base.apk",
    )

    assert result.status == "partial"
    assert not result.model.callsites
    assert any(
        "invalid DEX instruction byte offset" in item for item in result.warnings
    )


@pytest.mark.parametrize("range_invoke", [False, True])
@pytest.mark.parametrize(
    ("second_argument", "rule_id"),
    [
        ("Ljava/lang/String;", "sdk.appmetrica.report_event_string"),
        ("Ljava/util/Map;", "sdk.appmetrica.report_event_map"),
    ],
)
def test_pinned_androguard_instruction_contract(range_invoke, second_argument, rule_id):
    """Use actual pinned instruction rendering and byte iterator on owned bytes.

    This exercises the third-party API contract without opening any APK. The
    CI installs the worker extra so these dependency contract checks cannot skip.
    """
    import struct
    from types import SimpleNamespace

    dex = pytest.importorskip("androguard.core.dex")
    from appprism.analyzers.behaviors import run_behavior_rules

    descriptor = f"(Ljava/lang/String; {second_argument})V"
    method_reference = SimpleNamespace(
        get_class_name=lambda: "Lio/appmetrica/analytics/AppMetrica;",
        get_name=lambda: "reportEvent",
        get_descriptor=lambda: descriptor,
    )
    manager = SimpleNamespace(
        packer={fmt: struct.Struct("<" + fmt) for fmt in ("3H", "BBHH", "BBH", "BB")},
        get_method_ref=lambda _: method_reference,
        get_field=lambda _: ("Landroid/os/Build;", "Ljava/lang/String;", "FINGERPRINT"),
    )
    invoke = (
        dex.Instruction3rc(manager, struct.pack("<BBHH", 0x77, 2, 0, 0))
        if range_invoke
        else dex.Instruction35c(manager, struct.pack("<3H", 0x2071, 0, 0x0010))
    )
    instructions = [
        dex.Instruction10x(manager, b"\x00\x00"),
        invoke,
        dex.Instruction21c(manager, struct.pack("<BBH", 0x62, 0, 0)),
    ]
    code = SimpleNamespace(
        get_bc=lambda: SimpleNamespace(get_instructions=lambda: iter(instructions))
    )
    method = SimpleNamespace(
        get_name=lambda: "collect",
        get_descriptor=lambda: "(I I)V",
        get_access_flags_string=lambda: "public",
        get_code=lambda: code,
    )
    method.get_instructions_idx = lambda: dex.EncodedMethod.get_instructions_idx(method)
    klass = SimpleNamespace(
        get_name=lambda: "Lexample/OwnedFixture;", get_methods=lambda: [method]
    )
    owned_dex = SimpleNamespace(get_classes=lambda: [klass], get_strings=list)

    # These are values from Androguard itself, not hand-written expected output.
    assert descriptor in invoke.get_output()
    assert [offset for offset, _ in method.get_instructions_idx()] == [0, 2, 8]
    result = build_static_model(
        apk=FakeApk(),
        dex_factory=lambda _: owned_dex,
        member_sha256="1" * 64,
        member_name="owned.apk",
    )
    assert result.status == "complete"
    assert result.model.callsites[0].instruction_offset_code_units == 1
    assert result.model.field_refs[0].instruction_offset_code_units == 4
    assert result.model.callsites[0].target.endswith("".join(descriptor.split()))
    findings = run_behavior_rules(result.model)
    matching = [item for item in findings if item.rule_id == rule_id]
    assert len(matching) == 2  # one per owned DEX payload
    assert all("@code-unit:0x1" in item.location for item in matching)
    other_overload = (
        "sdk.appmetrica.report_event_map"
        if rule_id.endswith("string")
        else "sdk.appmetrica.report_event_string"
    )
    assert not any(item.rule_id == other_overload for item in findings)
