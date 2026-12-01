import pytest

from appprism.knowledge import Observation, evaluate, load_core_pack
from appprism.locations import (
    DexLocation,
    ManifestElement,
    ManifestLocation,
    NativeLocation,
)


def test_knowledge_finding_preserves_the_exact_dex_location():
    location = DexLocation(
        member_sha256="a" * 64,
        dex_sha256="b" * 64,
        dex_name="classes2.dex",
        method="Lexample/Device;->read()V",
        offset=6,
        offset_unit="byte",
    )
    observation = Observation(
        "method", "android.telephony.TelephonyManager#getImei()", "E1", location
    )
    finding = evaluate(load_core_pack(), [observation])[0]
    assert finding.location is location
    assert finding.location.member_sha256 != finding.location.dex_sha256
    assert finding.location.offset_unit == "byte"


def test_source_locations_preserve_the_member_and_source_coordinate():
    manifest = ManifestLocation(
        "a" * 64,
        (
            ManifestElement(None, "manifest", 0),
            ManifestElement(None, "uses-permission", 0),
        ),
    )
    native = NativeLocation("b" * 64, "c" * 64, "lib/arm64-v8a/libexample.so", 42)
    assert manifest.member_sha256 == "a" * 64
    assert native.member_sha256 == "b" * 64
    assert native.elf_sha256 == "c" * 64
    assert native.byte_offset == 42


@pytest.mark.parametrize("bad_digest", ["", "A" * 64, "a" * 63])
def test_locations_reject_noncanonical_source_hashes(bad_digest):
    with pytest.raises(ValueError, match="sha256"):
        DexLocation("a" * 64, bad_digest, "classes.dex", "Lx;->f()V", 0, "byte")


def test_dex_offset_unit_is_explicit_and_offsets_are_nonnegative():
    with pytest.raises(ValueError, match="offset"):
        DexLocation("a" * 64, "b" * 64, "classes.dex", "Lx;->f()V", -1, "byte")
    with pytest.raises(ValueError, match="offset unit"):
        DexLocation("a" * 64, "b" * 64, "classes.dex", "Lx;->f()V", 0, "unknown")


def test_manifest_path_distinguishes_repeated_and_unnamed_elements():
    root = ManifestElement(None, "manifest", 0)
    app = ManifestElement(None, "application", 0)
    first = ManifestLocation(
        "a" * 64, (root, app, ManifestElement(None, "meta-data", 0))
    )
    second = ManifestLocation(
        "a" * 64, (root, app, ManifestElement(None, "meta-data", 1))
    )
    namespaced = ManifestLocation(
        "a" * 64, (root, app, ManifestElement("urn:example", "meta-data", 0))
    )
    assert first != second
    assert first != namespaced
    assert first.path[-1].namespace_uri is None


def test_manifest_path_must_have_a_root_and_valid_indices():
    with pytest.raises(ValueError, match="path"):
        ManifestLocation("a" * 64, ())
    with pytest.raises(ValueError, match="index"):
        ManifestElement(None, "application", -1)
    with pytest.raises(ValueError, match="index"):
        ManifestElement(None, "application", True)
    with pytest.raises(ValueError, match="namespace"):
        ManifestElement("", "application", 0)
