from __future__ import annotations

from appprism.analyzers.androguard import CallsiteRef, FieldRef, StaticModel, StringRef
from appprism.analyzers.behaviors import observations_from_model, run_behavior_rules
from appprism.knowledge import evaluate, load_core_pack


def test_known_api_callsite_becomes_location_backed_candidate() -> None:
    model = StaticModel(
        member_sha256="a" * 64,
        member_name="base.apk",
        package_name="example.app",
        version_name="1",
        version_code="1",
        min_sdk="23",
        target_sdk="35",
        permissions=("android.permission.READ_PHONE_STATE",),
        activities=(),
        services=(),
        receivers=(),
        providers=(),
        dex_names=("classes.dex",),
        bytecode_dex_names=("classes.dex",),
        methods=(),
        field_refs=(
            FieldRef(
                dex_name="classes.dex",
                class_descriptor="Lexample/Device;",
                method_name="read",
                method_descriptor="()V",
                instruction_offset_code_units=0x16,
                opcode="sget-object",
                target="Landroid/os/Build;->FINGERPRINT:Ljava/lang/String;",
            ),
        ),
        callsites=(
            CallsiteRef(
                dex_name="classes.dex",
                class_descriptor="Lexample/Device;",
                method_name="read",
                method_descriptor="()V",
                instruction_offset_code_units=0x2A,
                opcode="invoke-virtual",
                target="Landroid/telephony/TelephonyManager;->getImei()Ljava/lang/String;",
            ),
            CallsiteRef(
                dex_name="classes.dex",
                class_descriptor="Lexample/Keyboard;",
                method_name="readAroundCursor",
                method_descriptor="()V",
                instruction_offset_code_units=0x40,
                opcode="invoke-interface",
                target="Landroid/view/inputmethod/InputConnection;->getTextBeforeCursor(II)Ljava/lang/CharSequence;",
            ),
        ),
        strings=(
            StringRef(
                dex_name="classes.dex",
                string_id=7,
                value="org.torproject.android",
            ),
            StringRef(
                dex_name="classes.dex",
                string_id=8,
                value="https://app.adjust.com/track",
            ),
            StringRef(dex_name="classes.dex", string_id=9, value=""),
        ),
    )

    observations = observations_from_model(model)
    assert all(observation.value for observation in observations)
    assert any(
        observation.value == "org.torproject.android"
        and observation.evidence_tier == "E0"
        for observation in observations
    )
    findings = run_behavior_rules(model, load_core_pack())

    finding = next(
        item for item in findings if item.rule_id == "api.telephony.get_imei"
    )
    assert finding.evidence_tier == "E1"
    assert finding.status == "candidate"
    assert "classes.dex" in (finding.location or "")
    assert "code-unit:0x2a" in (finding.location or "")
    assert "callsite does not establish access success" in finding.limitations.lower()


def test_input_text_rule_rejects_similar_overload() -> None:
    from appprism.knowledge import Observation

    findings = evaluate(
        load_core_pack(),
        [
            Observation(
                "method",
                "android.view.inputmethod.InputConnection#getTextBeforeCursor(int)",
                "E1",
            )
        ],
    )
    assert findings == ()
