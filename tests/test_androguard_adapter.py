from __future__ import annotations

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
    assert result.model.callsites[0].instruction_offset_code_units == 0x12
    assert result.model.callsites[0].target == (
        "Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;"
    )
    assert len(result.model.field_refs) == 2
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
