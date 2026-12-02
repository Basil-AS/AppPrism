import pytest

from appprism.evidence import Evidence, EvidenceLocation, EvidenceTier


def test_evidence_keeps_exact_code_location_and_provenance_hashes():
    evidence = Evidence(
        rule_id="android.input.text.read",
        claim="The code reads text around the active input cursor",
        tier="E1",
        artifact_sha256="a" * 64,
        tool="androguard",
        tool_version="4.1.4",
        config_sha256="b" * 64,
        knowledge_sha256="c" * 64,
        raw_output_sha256="d" * 64,
        location=EvidenceLocation(
            member_sha256="a" * 64,
            dex_name="classes2.dex",
            class_descriptor="Lcom/example/Keyboard;",
            method_name="readTextBeforeCursor",
            method_descriptor="readTextBeforeCursor(IILandroid/os/Bundle;)Landroid/view/inputmethod/ExtractedText;",
            instruction_offset_code_units=0x48,
        ),
        rationale="A concrete DEX invoke references InputConnection.getTextBeforeCursor.",
        limitations=("The callsite is not proof that the method executes on-device.",),
    )

    assert evidence.location.dex_name == "classes2.dex"
    assert evidence.location.instruction_offset_code_units == 0x48
    assert evidence.tier == "E1"
    assert evidence.artifact_sha256 == evidence.location.member_sha256


@pytest.mark.parametrize("digest", ["", "not-a-hash", "A" * 64, "a" * 63])
def test_evidence_rejects_noncanonical_provenance_hashes(digest):
    with pytest.raises(ValueError, match="sha256"):
        Evidence(
            rule_id="android.vpn.interface.read",
            claim="The code inspects network interfaces",
            tier="E1",
            artifact_sha256=digest,
            tool="androguard",
            tool_version="4.1.4",
            config_sha256="b" * 64,
            knowledge_sha256="c" * 64,
            raw_output_sha256="d" * 64,
            location=EvidenceLocation(
                member_sha256=digest,
                dex_name="classes.dex",
                class_descriptor="Lcom/example/NetworkCheck;",
                method_name="check",
                method_descriptor="check()V",
                instruction_offset_code_units=0,
            ),
            rationale="An exact callsite was extracted.",
            limitations=("Static callsite does not prove execution.",),
        )


def test_evidence_rejects_runtime_tier_from_static_tool():
    with pytest.raises(ValueError, match="runtime"):
        Evidence(
            rule_id="android.vpn.state.read",
            claim="The app observed a VPN connection",
            tier="E3",
            artifact_sha256="a" * 64,
            tool="androguard",
            tool_version="4.1.4",
            config_sha256="b" * 64,
            knowledge_sha256="c" * 64,
            raw_output_sha256="d" * 64,
            location=EvidenceLocation(
                member_sha256="a" * 64,
                dex_name="classes.dex",
                class_descriptor="Lcom/example/NetworkCheck;",
                method_name="check",
                method_descriptor="check()V",
                instruction_offset_code_units=0,
            ),
            rationale="This would improperly claim observed runtime behavior.",
            limitations=("Static analysis cannot claim runtime observations.",),
        )


def test_evidence_location_requires_exactly_one_valid_code_coordinate():
    with pytest.raises(ValueError, match="offset"):
        EvidenceLocation(
            member_sha256="a" * 64,
            dex_name="classes.dex",
            class_descriptor="Lcom/example/NetworkCheck;",
            method_descriptor="check()V",
            instruction_offset_code_units=-1,
        )


def test_evidence_tier_is_a_closed_contract():
    assert {tier.value for tier in EvidenceTier} == {"E0", "E1", "E2", "E3"}


def test_e1_location_rejects_mixed_coordinate_systems():
    with pytest.raises(ValueError, match="exactly one coordinate kind"):
        EvidenceLocation(
            member_sha256="a" * 64,
            dex_name="classes.dex",
            resource_path="res/values/strings.xml",
        )


def test_native_address_requires_a_native_path():
    with pytest.raises(ValueError, match="native path"):
        EvidenceLocation(member_sha256="a" * 64, native_address=0x40)
