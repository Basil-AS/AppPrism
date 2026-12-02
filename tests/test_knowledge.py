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

    assert pack.version == "1.0.7"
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


def test_rks_method_reference_records_license_and_does_not_claim_coverage():
    pack = load_core_pack()
    source = next(
        item for item in pack.raw["sources"] if item["id"] == "rks-68-method-reference"
    )

    assert source["license_spdx"] == "CC-BY-SA-4.0"
    assert source["license_url"] == "https://creativecommons.org/licenses/by-sa/4.0/"
    assert source["redistribution_decision"] == "reference_only"
    assert (
        source["url"]
        == "https://rks.global/files/research/russian_apps_search_for_vpn_ru.pdf"
    )
    assert source["artifact_sha256"] == (
        "85ad3e87b0d0271ce978ef70dd05da415a3390879de4404a81e5d24548f2c291"
    )
    assert source["hash_method"] == "SHA-256 of exact downloaded PDF bytes"
    assert "68 static checks across 12 categories" in source["upstream_revision"]
    assert pack.rks_check_count == 68
    assert pack.rks_named_check_count == 0


def test_rks_categories_link_only_thematically_related_appprism_signals():
    pack = load_core_pack()
    rules = {rule["id"] for rule in pack.raw["rules"]}
    groups = pack.raw["rks_method"]["groups"]

    assert len(groups) == 12
    assert all(group["named_check_ids"] == [] for group in groups)
    assert all(
        group["coverage_relation"] == "thematic_only"
        for group in groups
        if group["related_rule_ids"]
    )
    assert all(
        group["coverage_relation"] == "unmapped"
        for group in groups
        if not group["related_rule_ids"]
    )
    assert all(set(group["related_rule_ids"]) <= rules for group in groups)
    assert "api.packages.query_intent_services" in groups[0]["related_rule_ids"]
    assert "api.network.vpn_transport_query" in groups[1]["related_rule_ids"]
    assert "VPN/Tor-specific intent" in groups[1]["coverage_note"]
    assert "api.integrity.play_token" not in groups[2]["related_rule_ids"]
    assert groups[5]["related_rule_ids"] == []
    assert groups[10]["related_rule_ids"] == []
    assert groups[11]["related_rule_ids"] == []
    assert pack.rks_named_check_count == 0


def test_rks_coverage_matrix_rejects_unknown_appprism_rules():
    pack = load_core_pack()
    invalid = deepcopy(pack.raw)
    invalid["rks_method"]["groups"][0]["related_rule_ids"].append("missing.rule")

    with pytest.raises(
        KnowledgePackError, match="unknown AppPrism rule in RKS coverage"
    ):
        validate_pack(invalid)


def test_core_pack_hash_is_canonical_stable_and_changes_with_the_snapshot():
    pack = load_core_pack()

    assert len(pack.canonical_sha256) == 64
    assert load_core_pack().canonical_sha256 == pack.canonical_sha256
    reordered = dict(reversed(list(pack.raw.items())))
    assert validate_pack(reordered).canonical_sha256 == pack.canonical_sha256

    changed = pack.raw
    changed["version"] = "1.0.8"
    assert validate_pack(changed).canonical_sha256 != pack.canonical_sha256


def test_new_sdk_and_system_api_rules_match_only_exact_positive_signatures():
    observations = [
        Observation(
            "method",
            "com.google.android.gms.ads.MobileAds#initialize(android.content.Context)",
            "E1",
        ),
        Observation(
            "method",
            "com.google.firebase.crashlytics.FirebaseCrashlytics#recordException(java.lang.Throwable)",
            "E1",
        ),
        Observation(
            "method",
            "android.net.VpnService#prepare(android.content.Context)",
            "E1",
        ),
        Observation("method", "android.net.VpnService.Builder#establish()", "E1"),
        Observation(
            "method",
            "android.net.ConnectivityManager#getDefaultProxy()",
            "E1",
        ),
        Observation(
            "method",
            "android.telephony.TelephonyManager#getSubscriberId()",
            "E1",
        ),
    ]

    findings = evaluate(load_core_pack(), observations)

    assert [finding.rule_id for finding in findings] == [
        "sdk.google_mobile_ads.initialize",
        "sdk.firebase_crashlytics.record_exception",
        "api.vpn_service.prepare",
        "api.vpn_service.establish",
        "api.proxy.get_default",
        "api.telephony.get_subscriber_id",
    ]
    assert all(finding.evidence_tier == "E1" for finding in findings)
    assert findings[1].category_id == "telemetry"
    assert findings[1].data_categories == ("diagnostic_events",)
    assert findings[5].data_categories == ("device_identifier",)


def test_privacy_api_rules_cover_vpn_service_queries_interfaces_and_location_updates():
    observations = [
        Observation(
            "method",
            "android.content.pm.PackageManager#queryIntentServices(android.content.Intent,int)",
            "E1",
        ),
        Observation(
            "method",
            "android.content.pm.PackageManager#queryIntentServices(android.content.Intent,android.content.pm.PackageManager.ResolveInfoFlags)",
            "E1",
        ),
        Observation("method", "java.net.NetworkInterface#getNetworkInterfaces()", "E1"),
        Observation("method", "java.net.NetworkInterface#getName()", "E1"),
        Observation(
            "method",
            "android.location.LocationManager#requestLocationUpdates(java.lang.String,long,float,android.location.LocationListener)",
            "E1",
        ),
        Observation(
            "method",
            "android.location.LocationManager#requestLocationUpdates(java.lang.String,long,float,android.app.PendingIntent)",
            "E1",
        ),
        Observation(
            "method",
            "android.location.LocationManager#requestLocationUpdates(java.lang.String,android.location.LocationRequest,android.app.PendingIntent)",
            "E1",
        ),
        Observation(
            "method",
            "android.location.LocationManager#requestLocationUpdates(java.lang.String,android.location.LocationRequest,java.util.concurrent.Executor,android.location.LocationListener)",
            "E1",
        ),
    ]

    findings = evaluate(load_core_pack(), observations)

    assert [finding.rule_id for finding in findings] == [
        "api.packages.query_intent_services",
        "api.packages.query_intent_services_flags",
        "api.network_interface.enumerate",
        "api.network_interface.get_name",
        "api.location.request_updates_listener",
        "api.location.request_updates_pending_intent",
        "api.location.request_updates_location_request_pending_intent",
        "api.location.request_updates_location_request_listener",
    ]
    assert all(finding.evidence_tier == "E1" for finding in findings)
    assert findings[0].data_categories == ("package_inventory",)
    assert findings[2].data_categories == ("network_configuration",)
    assert all(finding.data_categories == ("location",) for finding in findings[4:])
    assert all(finding.status == "candidate" for finding in findings)
    assert [finding.android_api_min for finding in findings] == [
        1,
        33,
        1,
        1,
        1,
        3,
        31,
        31,
    ]


def test_privacy_api_rules_reject_similar_overloads_and_preserve_limits():
    findings = evaluate(
        load_core_pack(),
        [
            Observation(
                "method",
                "android.content.pm.PackageManager#queryIntentActivities(android.content.Intent,int)",
                "E1",
            ),
            Observation(
                "method",
                "java.net.NetworkInterface#getInetAddresses()",
                "E1",
            ),
            Observation(
                "method",
                "android.location.LocationManager#requestLocationUpdates(java.lang.String,int)",
                "E1",
            ),
        ],
    )

    assert findings == ()


def test_appmetrica_rules_distinguish_sdk_presence_from_exact_api_calls():
    observations = [
        Observation("class", "io.appmetrica.analytics.AppMetrica", "E0"),
        Observation(
            "method",
            "io.appmetrica.analytics.AppMetrica#activate(android.content.Context,io.appmetrica.analytics.AppMetricaConfig)",
            "E1",
        ),
        Observation(
            "method",
            "io.appmetrica.analytics.AppMetrica#reportEvent(java.lang.String,java.lang.String)",
            "E1",
        ),
        Observation(
            "method",
            "io.appmetrica.analytics.AppMetrica#reportEvent(java.lang.String,java.util.Map)",
            "E1",
        ),
        Observation(
            "method", "io.appmetrica.analytics.AppMetrica#sendEventsBuffer()", "E1"
        ),
        Observation(
            "method",
            "io.appmetrica.analytics.AppMetrica#setLocationTracking(boolean)",
            "E1",
        ),
        Observation(
            "method",
            "io.appmetrica.analytics.AppMetrica#setLocation(android.location.Location)",
            "E1",
        ),
        Observation(
            "method",
            "io.appmetrica.analytics.AppMetrica#setAdvIdentifiersTracking(boolean)",
            "E1",
        ),
        Observation(
            "method",
            "io.appmetrica.analytics.AppMetrica#setDataSendingEnabled(boolean)",
            "E1",
        ),
        Observation(
            "method",
            "io.appmetrica.analytics.AppMetrica#setUserProfileID(java.lang.String)",
            "E1",
        ),
        Observation(
            "method",
            "io.appmetrica.analytics.AppMetrica#reportUserProfile(io.appmetrica.analytics.profile.UserProfile)",
            "E1",
        ),
    ]

    findings = evaluate(load_core_pack(), observations)

    assert [finding.rule_id for finding in findings] == [
        "sdk.appmetrica.class_present",
        "sdk.appmetrica.activate",
        "sdk.appmetrica.report_event_string",
        "sdk.appmetrica.report_event_map",
        "sdk.appmetrica.send_events_buffer",
        "sdk.appmetrica.set_location_tracking",
        "sdk.appmetrica.set_location",
        "sdk.appmetrica.set_adv_identifiers_tracking",
        "sdk.appmetrica.set_data_sending_enabled",
        "sdk.appmetrica.set_user_profile_id",
        "sdk.appmetrica.report_user_profile",
    ]
    assert [finding.evidence_tier for finding in findings] == ["E0"] + ["E1"] * 10
    assert findings[2].data_categories == ("app_events",)
    assert findings[5].data_categories == ("location",)
    assert findings[7].data_categories == ("advertising_identifier",)
    assert findings[9].data_categories == ("app_events",)
    assert all(finding.status == "candidate" for finding in findings)
    assert all(finding.evidence_tier != "E3" for finding in findings)
    assert "boolean argument" in findings[5].limitations
    assert "custom profile ID" in findings[9].limitations


def test_appmetrica_rules_reject_similar_classes_and_unrelated_overloads():
    findings = evaluate(
        load_core_pack(),
        [
            Observation("class", "com.example.AppMetrica", "E0"),
            Observation(
                "method",
                "io.appmetrica.analytics.AppMetrica#reportEvent(java.lang.String,int)",
                "E1",
            ),
            Observation(
                "method",
                "io.appmetrica.analytics.AppMetrica#setLocationTracking()",
                "E1",
            ),
            Observation("string", "AppMetrica#sendEventsBuffer()", "E0"),
        ],
    )

    assert findings == ()


def test_adjust_rules_cover_exact_init_event_revenue_parameters_and_external_id():
    observations = [
        Observation(
            "method",
            "com.adjust.sdk.Adjust#initSdk(com.adjust.sdk.AdjustConfig)",
            "E1",
        ),
        Observation(
            "method",
            "com.adjust.sdk.Adjust#trackEvent(com.adjust.sdk.AdjustEvent)",
            "E1",
        ),
        Observation(
            "method",
            "com.adjust.sdk.AdjustEvent#setRevenue(double,java.lang.String)",
            "E1",
        ),
        Observation(
            "method",
            "com.adjust.sdk.AdjustEvent#addCallbackParameter(java.lang.String,java.lang.String)",
            "E1",
        ),
        Observation(
            "method",
            "com.adjust.sdk.AdjustConfig#setExternalDeviceId(java.lang.String)",
            "E1",
        ),
    ]

    findings = evaluate(load_core_pack(), observations)

    assert [finding.rule_id for finding in findings] == [
        "sdk.adjust.init",
        "sdk.adjust.track_event",
        "sdk.adjust.event_revenue",
        "sdk.adjust.event_callback_parameter",
        "sdk.adjust.external_device_id",
    ]
    assert all(finding.evidence_tier == "E1" for finding in findings)
    assert findings[0].category_id == "analytics"
    assert findings[1].data_categories == ("app_events",)
    assert findings[2].category_id == "ads"
    assert findings[2].data_categories == ()
    assert findings[3].data_categories == ()
    assert findings[4].data_categories == ("device_identifier",)
    assert all(finding.status == "candidate" for finding in findings)
    assert all(finding.evidence_tier != "E3" for finding in findings)
    assert "does not prove" in findings[1].limitations
    assert "value" in findings[2].limitations
    assert "custom external device ID" in findings[4].limitations


def test_adjust_rules_reject_similar_class_overload_and_string_only_observations():
    findings = evaluate(
        load_core_pack(),
        [
            Observation(
                "method",
                "com.example.adjust.Adjust#trackEvent(com.adjust.sdk.AdjustEvent)",
                "E1",
            ),
            Observation(
                "method",
                "com.adjust.sdk.Adjust#trackEvent(java.lang.String)",
                "E1",
            ),
            Observation(
                "method",
                "com.adjust.sdk.AdjustEvent#setRevenue(int,java.lang.String)",
                "E1",
            ),
            Observation(
                "method",
                "com.adjust.sdk.AdjustConfig#setExternalDeviceId()",
                "E1",
            ),
            Observation(
                "method",
                "com.adjust.sdk.AdjustConfig#disableDeviceIdsReading()",
                "E1",
            ),
            Observation("string", "Adjust#trackEvent(AdjustEvent)", "E0"),
        ],
    )

    assert findings == ()


def test_adjust_source_provenance_pins_files_hashes_and_mit_license():
    pack = load_core_pack()
    sources = {
        source["id"]: source
        for source in pack.raw["sources"]
        if source["id"].startswith("adjust-android-")
    }

    assert set(sources) == {
        "adjust-android-api",
        "adjust-android-config-api",
        "adjust-android-event-api",
    }
    expected_hashes = {
        "adjust-android-api": (
            "613fec88b932707bae043656b43b671454d56d83771507a8b21e4ad3589db86f"
        ),
        "adjust-android-config-api": (
            "6e902c672e4e342b7a3e2031f365c4467b4725ffc7290a5880906d3f9323c9c6"
        ),
        "adjust-android-event-api": (
            "cc5a91b32787a9a966a44df8f1b379b45bcb2eb4443b322af7ee32960f0fd187"
        ),
    }
    for source_id, source in sources.items():
        assert source["license_spdx"] == "MIT"
        assert source["upstream_revision"] == (
            "Adjust Android SDK v5.8.0; commit b31ee274a2d189c4ff705c2ee6c47ad09ca5eb62"
        )
        assert source["artifact_sha256"] == expected_hashes[source_id]
        assert source["hash_method"] == "SHA-256 of exact file bytes at pinned revision"
        assert "b31ee274a2d189c4ff705c2ee6c47ad09ca5eb62" in source["url"]
        assert source["license_spdx"] == "MIT"
        assert source["license_artifact_sha256"] == (
            "bd246ff98dbf942d71409648795bac922f5b64b71026ab5a3a7ebadd97478401"
        )
        assert source["license_hash_subject"] == "LICENSE"
        assert (
            source["license_hash_method"]
            == "SHA-256 of exact file bytes at pinned revision"
        )


def test_new_exact_rules_reject_similar_unrelated_and_overload_observations():
    observations = [
        Observation(
            "method",
            "com.example.ads.MobileAds#initialize(android.content.Context)",
            "E1",
        ),
        Observation(
            "method",
            "com.google.firebase.crashlytics.FirebaseCrashlytics#recordException()",
            "E1",
        ),
        Observation(
            "method",
            "android.net.VpnService.Builder#establish(java.lang.String)",
            "E1",
        ),
        Observation(
            "method",
            "android.net.ConnectivityManager#getDefaultProxy(java.lang.String)",
            "E1",
        ),
        Observation(
            "method",
            "android.telephony.SubscriptionManager#getSubscriberId()",
            "E1",
        ),
    ]

    findings = evaluate(load_core_pack(), observations)

    assert findings == ()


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
    source_id = "sentry-android-source"
    source = next(item for item in invalid["sources"] if item["id"] == source_id)
    source.pop("artifact_sha256")

    with pytest.raises(
        KnowledgePackError, match="artifact hash and subject must appear together"
    ):
        validate_pack(invalid)


def test_hash_method_must_describe_the_artifact_capture():
    pack = load_core_pack()
    invalid = deepcopy(pack.raw)
    source = next(
        item for item in invalid["sources"] if item["id"] == "rks-68-method-reference"
    )
    source["hash_method"] = "SHA-256 of some file"

    with pytest.raises(KnowledgePackError, match="invalid pinned artifact hash"):
        validate_pack(invalid)


def test_live_documentation_sources_do_not_claim_unavailable_page_digests():
    pack = load_core_pack()
    for source in pack.raw["sources"]:
        if source["id"].startswith("aosp-") or source["id"] in {
            "firebase-analytics-api",
            "google-mobile-ads-adview",
            "android-ad-id-api",
            "play-integrity-api",
        }:
            assert "artifact_sha256" not in source
            assert source["page_hash_status"].startswith("not_hashed:")


def test_android_developer_docs_use_their_site_specific_apache_license():
    pack = load_core_pack()
    android_docs = [
        source
        for source in pack.raw["sources"]
        if source["url"].startswith("https://developer.android.com/")
    ]

    assert android_docs
    assert all(source["license_spdx"] == "Apache-2.0" for source in android_docs)
    assert all(
        source["license_basis_url"] == "https://developer.android.com/legal"
        for source in android_docs
    )


def test_legacy_ambiguous_content_digest_field_is_rejected():
    pack = load_core_pack()
    invalid = deepcopy(pack.raw)
    invalid["sources"][0]["content_sha256"] = "0" * 64

    with pytest.raises(
        KnowledgePackError, match="ambiguous content_sha256 is unsupported"
    ):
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


def test_pack_views_are_copy_out_and_cannot_mutate_evaluator_rules():
    pack = load_core_pack()
    sentry_index = next(
        index
        for index, rule in enumerate(pack.rules)
        if rule["id"] == "sdk.sentry_android.init"
    )
    baseline = evaluate(
        pack,
        [
            Observation(
                "method",
                "io.sentry.android.core.SentryAndroid#init(android.content.Context)",
                "E1",
            )
        ],
    )

    pack.raw["rules"][sentry_index]["claim"] = "tampered through raw"
    pack.rules[sentry_index]["match"]["pattern"] = "tampered.Changed#call()"
    pack.raw["rules"].clear()
    with pytest.raises(TypeError):
        pack._raw["rules"][sentry_index]["claim"] = "tampered through _raw"
    with pytest.raises(TypeError):
        pack._rules[sentry_index]["claim"] = "tampered through _rules"

    after_mutation = evaluate(
        pack,
        [
            Observation(
                "method",
                "io.sentry.android.core.SentryAndroid#init(android.content.Context)",
                "E1",
            )
        ],
    )
    assert after_mutation == baseline
    assert after_mutation[0].claim != "tampered through raw"


def test_malformed_sdk_version_degrades_to_unknown_for_matching_rule():
    symbol = "com.segment.analytics.Analytics#track(java.lang.String)"

    finding = evaluate(
        load_core_pack(),
        [Observation("method", symbol, "E1", sdk_version="not-a-version")],
    )[0]

    assert finding.version_status == "unknown"
    assert finding.confidence == "low"
