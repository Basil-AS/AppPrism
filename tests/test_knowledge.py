from copy import deepcopy

import pytest

from appprism.knowledge import (
    KnowledgePackError,
    Observation,
    evaluate,
    load_core_pack,
    validate_pack,
)


def test_core_pack_has_stable_coverage_families_and_unmapped_rks_checks():
    pack = load_core_pack()

    assert pack.version == "1.0.0"
    assert {
        "ads",
        "trackers",
        "analytics",
        "telemetry",
        "anti_fraud_integrity",
        "fingerprinting",
        "vpn_proxy_tor",
        "system_api",
        "localmess_historical",
    } <= set(pack.categories)
    assert pack.rks_check_count == 68
    assert pack.rks_named_check_count == 0
    assert pack.rks_unmapped_check_count == 68
    assert {
        "contacts",
        "sms",
        "files_media",
        "camera",
        "accessibility",
        "clipboard",
    } <= {item["id"] for item in pack.raw["data_categories"]}


def test_sdk_and_api_matches_keep_the_observation_evidence_tier():
    pack = load_core_pack()
    observations = [
        Observation(
            "class",
            "com.google.android.gms.ads.AdView",
            evidence_tier="E0",
            location="classes.dex!Lcom/example/MainActivity;",
        ),
        Observation(
            "method",
            "com.google.firebase.analytics.FirebaseAnalytics#logEvent(java.lang.String,android.os.Bundle)",
            evidence_tier="E1",
            location="classes.dex!Lcom/example/Analytics;->send()V",
        ),
        Observation(
            "method",
            "android.telephony.TelephonyManager#getImei()",
            evidence_tier="E1",
            location="classes.dex!Lcom/example/DeviceInfo;->id()V",
        ),
    ]

    findings = evaluate(pack, observations)

    assert [(item.rule_id, item.evidence_tier) for item in findings] == [
        ("sdk.google_mobile_ads.ad_view", "E0"),
        ("sdk.firebase_analytics.log_event", "E1"),
        ("api.telephony.get_imei", "E1"),
    ]
    assert all(item.status == "candidate" for item in findings)
    assert all(item.evidence_tier in {"E0", "E1"} for item in findings)
    assert findings[2].android_api_min == 26


def test_permission_alone_does_not_match_an_api_use_rule():
    findings = evaluate(
        load_core_pack(),
        [
            Observation(
                "permission",
                "android.permission.READ_PHONE_STATE",
                evidence_tier="E0",
            )
        ],
    )

    assert findings == ()


def test_tracker_domain_match_uses_a_labelled_suffix_boundary():
    pack = load_core_pack()

    direct = evaluate(
        pack, [Observation("domain", "app.adjust.com", evidence_tier="E0")]
    )
    subdomain = evaluate(
        pack,
        [Observation("domain", "edge.app.adjust.com.", evidence_tier="E0")],
    )
    suffix_trap = evaluate(
        pack,
        [Observation("domain", "app.adjust.com.attacker.example", evidence_tier="E0")],
    )

    assert [item.rule_id for item in direct] == ["domain.easyprivacy.adjust_app"]
    assert [item.rule_id for item in subdomain] == ["domain.easyprivacy.adjust_app"]
    assert suffix_trap == ()
    assert "EasyPrivacy" in direct[0].claim
    assert "not app behavior" in direct[0].limitations


def test_static_knowledge_rules_cannot_claim_runtime_observation():
    pack = load_core_pack()
    invalid = deepcopy(pack.raw)
    invalid["rules"][0]["evidence_tier"] = "E3"

    with pytest.raises(
        KnowledgePackError, match="static knowledge rules cannot use E3"
    ):
        validate_pack(invalid)


def test_unknown_or_nonredistributable_source_blocks_a_rule():
    pack = load_core_pack()
    invalid = deepcopy(pack.raw)
    source_id = invalid["rules"][0]["source_ids"][0]
    source = next(item for item in invalid["sources"] if item["id"] == source_id)
    source["redistribution_decision"] = "manual_review"

    with pytest.raises(KnowledgePackError, match="not cleared for redistribution"):
        validate_pack(invalid)


def test_duplicate_rule_ids_are_rejected():
    pack = load_core_pack()
    invalid = deepcopy(pack.raw)
    invalid["rules"].append(deepcopy(invalid["rules"][0]))

    with pytest.raises(KnowledgePackError, match="duplicate rule id"):
        validate_pack(invalid)


def test_sdk_versions_are_compared_as_semver_and_reported_outside_tested_range():
    pack = load_core_pack()
    symbol = "com.segment.analytics.Analytics#track(java.lang.String)"

    tested = evaluate(
        pack, [Observation("method", symbol, "E1", sdk_version="4.11.3")]
    )[0]
    newer_patch = evaluate(
        pack, [Observation("method", symbol, "E1", sdk_version="4.11.4")]
    )[0]
    unknown = evaluate(pack, [Observation("method", symbol, "E1")])[0]

    assert tested.version_status == "within_tested_range"
    assert tested.confidence == "medium"
    assert newer_patch.version_status == "outside_tested_range"
    assert newer_patch.confidence == "low"
    assert unknown.version_status == "unknown"
    assert unknown.confidence == "low"


def test_static_evaluator_rejects_runtime_observation_tier():
    with pytest.raises(ValueError, match="does not accept E3"):
        evaluate(
            load_core_pack(),
            [Observation("method", "x.Y#z()", "E3")],
        )


def test_rule_source_needs_a_checked_snapshot_hash():
    pack = load_core_pack()
    invalid = deepcopy(pack.raw)
    source_id = invalid["rules"][0]["source_ids"][0]
    source = next(item for item in invalid["sources"] if item["id"] == source_id)
    source["content_sha256"] = None

    with pytest.raises(KnowledgePackError, match="source snapshot hash is required"):
        validate_pack(invalid)


def test_method_and_historical_sources_must_resolve_to_reference_only_sources():
    pack = load_core_pack()
    invalid = deepcopy(pack.raw)
    invalid["rks_method"]["source_id"] = "missing-source"

    with pytest.raises(KnowledgePackError, match="unknown RKS method source"):
        validate_pack(invalid)

    invalid = deepcopy(pack.raw)
    localmess = next(
        item
        for item in invalid["historical_references"]
        if item["id"] == "localmess-cross-context"
    )
    localmess["source_ids"] = ["missing-source"]
    localmess.pop("source_id", None)

    with pytest.raises(KnowledgePackError, match="unknown historical source"):
        validate_pack(invalid)
