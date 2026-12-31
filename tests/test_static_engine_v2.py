"""Tests for Knowledge Base v2, unified locations, ELF inspection, and real compiled APK analysis."""

from __future__ import annotations

import shutil
import struct
import subprocess
import zipfile
from pathlib import Path

import pytest

from appprism.analyzers.native import detect_frameworks, inspect_elf
from appprism.analyzers.static_engine import (
    EXTRACTOR_NAME,
    EXTRACTOR_VERSION,
    extract_apk_analysis,
    file_sha256,
)
from appprism.knowledge.v2 import (
    ObservationV2,
    evaluate_v2,
    load_pack_v2,
    normalize_domain,
)
from appprism.locations import (
    ArchiveLocation,
    DexLocation,
    ManifestElement,
    ManifestLocation,
    NativeLocation,
    ResourceLocation,
)


def test_kb_v2_loads_cleanly_with_no_empty_categories_and_valid_patterns():
    pack = load_pack_v2()
    assert pack.version == "2.0.0"
    assert len(pack.rules) >= 200
    used_cats = {rule.category_id for rule in pack.rules}
    defined_cats = {cat["id"] for cat in pack.categories}
    assert used_cats == defined_cats
    used_dcs = {dc for rule in pack.rules for dc in rule.data_categories}
    assert used_dcs == set(pack.data_categories)
    # Cached identity
    assert load_pack_v2() is pack


def test_domain_normalization_rejects_malformed_inputs():
    assert normalize_domain("App.Adjust.Com.") == "app.adjust.com"
    assert normalize_domain("127.0.0.1") is None
    assert normalize_domain("user@app.adjust.com") is None
    assert normalize_domain("a_b.example.com") is None
    assert normalize_domain("https://app.adjust.com") is None
    assert normalize_domain("localhost") is None


def test_evaluate_v2_constant_arg_positive_and_negative_pairs():
    pack = load_pack_v2()
    sha = "a" * 64
    obs = [
        # Positive VPN (4) and negative Wi-Fi (1)
        ObservationV2(
            "method",
            "android.net.NetworkCapabilities#hasTransport(int)",
            "E1",
            f"{sha}!classes.dex:pos",
            ((0, 4),),
        ),
        ObservationV2(
            "method",
            "android.net.NetworkCapabilities#hasTransport(int)",
            "E1",
            f"{sha}!classes.dex:neg",
            ((0, 1),),
        ),
        # Unresolved transport
        ObservationV2(
            "method",
            "android.net.NetworkCapabilities#hasTransport(int)",
            "E1",
            f"{sha}!classes.dex:unk",
            (),
        ),
        # Positive android_id and negative unrelated key
        ObservationV2(
            "method",
            "android.provider.Settings.Secure#getString(android.content.ContentResolver,java.lang.String)",
            "E1",
            f"{sha}!classes.dex:aid_pos",
            ((1, "android_id"),),
        ),
        ObservationV2(
            "method",
            "android.provider.Settings.Secure#getString(android.content.ContentResolver,java.lang.String)",
            "E1",
            f"{sha}!classes.dex:aid_neg",
            ((1, "bluetooth_name"),),
        ),
        # Subdomain matching
        ObservationV2(
            "domain", "edge.app.adjust.com", "E0", f"{sha}!classes.dex:string_id[1]"
        ),
        # Class prefix
        ObservationV2(
            "class",
            "com.appsflyer.AppsFlyerLib",
            "E1",
            f"{sha}!classes.dex:class:com.appsflyer.AppsFlyerLib",
        ),
    ]
    findings = evaluate_v2(pack, obs)
    by_loc = {}
    for f in findings:
        by_loc.setdefault(f.location, []).append(f.rule_id)

    assert by_loc[f"{sha}!classes.dex:pos"] == [
        "vpn.network_capabilities.has_transport_vpn"
    ]
    assert f"{sha}!classes.dex:neg" not in by_loc
    assert by_loc[f"{sha}!classes.dex:unk"] == [
        "vpn.network_capabilities.has_transport_any"
    ]
    assert by_loc[f"{sha}!classes.dex:aid_pos"] == ["id.settings_secure.android_id"]
    assert f"{sha}!classes.dex:aid_neg" not in by_loc
    assert "domain.adjust_app" in by_loc[f"{sha}!classes.dex:string_id[1]"]
    assert (
        "sdk.appsflyer" in by_loc[f"{sha}!classes.dex:class:com.appsflyer.AppsFlyerLib"]
    )


def test_unified_locations_format_and_serialize():
    sha = "1" * 64
    dex_sha = "2" * 64
    dloc = DexLocation(sha, dex_sha, "classes.dex", "La/B;->c()V", 12, "code_unit")
    assert dloc.format() == f"{sha}!classes.dex:La/B;->c()V@code-unit:0xc"
    assert dloc.to_dict()["kind"] == "dex"

    mloc = ManifestLocation(
        sha,
        (ManifestElement(None, "manifest", 0), ManifestElement(None, "application", 0)),
    )
    assert mloc.format() == f"{sha}!AndroidManifest.xml:/manifest[0]/application[0]"

    nloc = NativeLocation(sha, dex_sha, "lib/arm64-v8a/libfoo.so", 0, "JNI_OnLoad")
    assert nloc.format() == f"{sha}!lib/arm64-v8a/libfoo.so#JNI_OnLoad"

    rloc = ResourceLocation(sha, "res/xml/nsc.xml", "network-security-config")
    assert rloc.format() == f"{sha}!res/xml/nsc.xml:network-security-config"

    aloc = ArchiveLocation(sha, "assets/config.json")
    assert aloc.format() == f"{sha}!assets/config.json"


def test_minimal_elf64_inspector_and_framework_detection():
    # Build minimal valid ELF64 header with ET_DYN + PT_GNU_STACK (no PF_X) + markers
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # little-endian
    struct.pack_into("<H", hdr, 16, 3)  # ET_DYN
    struct.pack_into("<Q", hdr, 32, 64)  # e_phoff
    struct.pack_into("<HH", hdr, 54, 56, 1)  # e_phentsize, e_phnum
    ph = bytearray(56)
    struct.pack_into("<II", ph, 0, 0x6474E551, 6)  # PT_GNU_STACK, RW (NX enabled)
    raw = bytes(hdr) + bytes(ph) + b"frida-server https://ingest.sentry.io/api/1"
    info = inspect_elf(raw, "lib/arm64-v8a/libdemo.so", "arm64-v8a", "3" * 64)
    assert info is not None
    assert info.elf_class == 64
    assert info.is_pie is True
    assert info.nx_enabled is True
    assert "frida" in info.markers
    assert "https://ingest.sentry.io/api/1" in info.urls

    assert detect_frameworks(
        {"lib/arm64-v8a/libflutter.so", "assets/index.android.bundle"}
    ) == (
        "flutter",
        "react_native",
    )


def _android_tool(name: str) -> Path | None:
    direct = shutil.which(name)
    if direct:
        return Path(direct)
    sdk = Path("/opt/android-sdk/build-tools")
    if sdk.is_dir():
        matches = sorted(sdk.glob(f"*/{name}"), reverse=True)
        if matches:
            return matches[0]
    return None


@pytest.mark.skipif(
    any(
        tool is None
        for tool in (
            shutil.which("javac"),
            shutil.which("keytool"),
            _android_tool("d8"),
            _android_tool("aapt2"),
            _android_tool("apksigner"),
        )
    )
    or not list(Path("/opt/android-sdk/platforms").glob("android-*/android.jar")),
    reason="Android SDK build-tools and JDK required for real compiled APK test",
)
def test_real_compiled_apk_end_to_end(tmp_path: Path):
    android_jar = max(Path("/opt/android-sdk/platforms").glob("android-*/android.jar"))
    d8 = _android_tool("d8")
    aapt2 = _android_tool("aapt2")
    apksigner = _android_tool("apksigner")
    assert d8 and aapt2 and apksigner

    src_dir = tmp_path / "src"
    cls_dir = tmp_path / "classes"
    res_dir = tmp_path / "res" / "xml"
    dex_dir = tmp_path / "dex"
    for d in (src_dir / "com/example/probe", cls_dir, res_dir, dex_dir):
        d.mkdir(parents=True)

    (src_dir / "com/example/probe/Probe.java").write_text(
        """package com.example.probe;
import android.content.ContentResolver;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.provider.Settings;
import android.telephony.TelephonyManager;

public class Probe {
    public boolean checkVpn(NetworkCapabilities caps) {
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }
    public boolean checkWifi(NetworkCapabilities caps) {
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
    }
    public String readAndroidId(ContentResolver cr) {
        return Settings.Secure.getString(cr, "android_id");
    }
    public String readOtherSetting(ContentResolver cr) {
        return Settings.Secure.getString(cr, "screen_brightness");
    }
    public String readProxy() {
        return System.getProperty("http.proxyHost");
    }
    public String readFingerprint(TelephonyManager tm) {
        return Build.FINGERPRINT + tm.getNetworkOperator() + "https://app.adjust.com/event";
    }
}
""",
        encoding="utf-8",
    )

    (res_dir / "network_security_config.xml").write_text(
        """<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system" />
      <certificates src="user" />
    </trust-anchors>
  </base-config>
</network-security-config>
""",
        encoding="utf-8",
    )

    manifest_xml = tmp_path / "AndroidManifest.xml"
    manifest_xml.write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.probe"
    android:versionCode="7"
    android:versionName="1.2.3">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />
  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
  <uses-permission android:name="android.permission.READ_PHONE_STATE" />
  <application
      android:label="Probe"
      android:debuggable="true"
      android:allowBackup="true"
      android:usesCleartextTraffic="true"
      android:networkSecurityConfig="@xml/network_security_config">
    <receiver android:name=".BootReceiver" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.BOOT_COMPLETED" />
      </intent-filter>
    </receiver>
  </application>
</manifest>
""",
        encoding="utf-8",
    )

    subprocess.run(
        [
            "javac",
            "--release",
            "11",
            "-cp",
            str(android_jar),
            "-d",
            str(cls_dir),
            str(src_dir / "com/example/probe/Probe.java"),
        ],
        check=True,
    )
    class_files = [str(p) for p in cls_dir.rglob("*.class")]
    subprocess.run(
        [str(d8), "--lib", str(android_jar), "--output", str(dex_dir), *class_files],
        check=True,
    )

    compiled_res = tmp_path / "compiled_res.zip"
    subprocess.run(
        [
            str(aapt2),
            "compile",
            "--dir",
            str(tmp_path / "res"),
            "-o",
            str(compiled_res),
        ],
        check=True,
    )
    unsigned_apk = tmp_path / "probe-unsigned.apk"
    subprocess.run(
        [
            str(aapt2),
            "link",
            "-I",
            str(android_jar),
            "--manifest",
            str(manifest_xml),
            "-o",
            str(unsigned_apk),
            str(compiled_res),
        ],
        check=True,
    )
    with zipfile.ZipFile(unsigned_apk, "a") as apk_zip:
        apk_zip.write(dex_dir / "classes.dex", "classes.dex")

    keystore = tmp_path / "test.jks"
    subprocess.run(
        [
            "keytool",
            "-genkeypair",
            "-keystore",
            str(keystore),
            "-storepass",
            "android",
            "-keypass",
            "android",
            "-alias",
            "test",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-validity",
            "365",
            "-dname",
            "CN=AppPrism Fixture,O=Test,C=US",
        ],
        check=True,
        capture_output=True,
    )
    signed_apk = tmp_path / "probe.apk"
    subprocess.run(
        [
            str(apksigner),
            "sign",
            "--ks",
            str(keystore),
            "--ks-pass",
            "pass:android",
            "--key-pass",
            "pass:android",
            "--out",
            str(signed_apk),
            str(unsigned_apk),
        ],
        check=True,
    )

    sha = file_sha256(signed_apk)
    report, obs = extract_apk_analysis(
        signed_apk, member_sha256=sha, member_name="base.apk"
    )
    assert EXTRACTOR_NAME == "appprism-static"
    assert EXTRACTOR_VERSION == "2.0.0"
    assert report["package_name"] == "com.example.probe"
    assert report["version_name"] == "1.2.3"
    assert report["version_code"] == 7
    assert report["manifest"]["min_sdk"] == 24
    assert report["manifest"]["target_sdk"] == 35
    assert report["manifest"]["debuggable"] is True
    assert report["manifest"]["uses_cleartext_traffic"] is True
    assert report["signature"]["state"] == "valid"
    assert report["signature"]["verifier_name"] == "apksigner"
    assert report["network_security_config"]["trusts_user_certs"] is True

    rule_ids = {f["rule_id"] for f in report["findings"]}
    # Constant propagation accuracy checks!
    assert "vpn.network_capabilities.has_transport_vpn" in rule_ids
    assert "vpn.network_capabilities.has_transport_any" not in rule_ids
    assert "id.settings_secure.android_id" in rule_ids
    assert "id.settings_secure.get_string_any" not in rule_ids
    assert "vpn.system_property.http_proxy" in rule_ids
    assert "id.build.fingerprint" in rule_ids
    assert "id.telephony.get_network_operator" in rule_ids
    assert "domain.adjust_app" in rule_ids
    # Manifest & NSC findings
    assert "manifest.flag.debuggable" in rule_ids
    assert "manifest.flag.cleartext_traffic" in rule_ids
    assert "manifest.flag.nsc_trusts_user_certs" in rule_ids
    assert "manifest.flag.boot_receiver" in rule_ids
    assert "manifest.flag.exported_unprotected" in rule_ids
    # Observations preserved for KB-only re-evaluation
    assert len(obs) > 0
    assert report["coverage"]["parsed_dex_files"] == 1
    assert report["coverage"]["dex_files"] == 1
    perm_map = {
        p["permission"]: p["evidence_status"] for p in report["permission_usage"]
    }
    assert perm_map["android.permission.READ_PHONE_STATE"] == "api_reference_found"
    assert perm_map["android.permission.ACCESS_FINE_LOCATION"] == "declared_only"
