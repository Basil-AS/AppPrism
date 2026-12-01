import json
from uuid import UUID

import pytest

from appprism.worker_manifest import MAX_MANIFEST_BYTES, JobManifest, ManifestError


def valid_document():
    return {
        "schema_version": 1,
        "job_id": "550e8400-e29b-41d4-a716-446655440000",
        "member_sha256": ["a" * 64, "b" * 64],
        "config_sha256": "c" * 64,
        "image_sha256": "d" * 64,
        "tool": {"name": "fixture", "version": "1.0"},
        "limits": {
            "cpu_capacity_millicores": 1000,
            "memory_bytes": 1024,
            "max_processes": 2,
            "wall_time_seconds": 10,
            "guest_storage_bytes": 1024,
            "output_bytes": 128,
        },
    }


def encode(document):
    return json.dumps(document).encode()


def test_manifest_roundtrip_is_canonical_and_member_order_independent():
    document = valid_document()
    document["member_sha256"].reverse()
    manifest = JobManifest.from_json(encode(document))
    assert manifest.job_id == UUID(document["job_id"])
    assert manifest.member_sha256 == ("a" * 64, "b" * 64)
    canonical = manifest.to_json()
    assert JobManifest.from_json(canonical) == manifest
    assert canonical == JobManifest.from_json(encode(valid_document())).to_json()


@pytest.mark.parametrize(
    ("change", "value"),
    [
        ("schema_version", 2),
        ("schema_version", True),
        ("job_id", "not-uuid"),
        ("member_sha256", []),
        ("member_sha256", ["a" * 64, "a" * 64]),
        ("member_sha256", ["A" * 64]),
        ("config_sha256", "invalid"),
        ("image_sha256", "d" * 63),
        ("command", "run arbitrary program"),
    ],
)
def test_rejects_bad_schema_and_unrecognized_fields(change, value):
    document = valid_document()
    document[change] = value
    with pytest.raises(ManifestError):
        JobManifest.from_json(encode(document))


@pytest.mark.parametrize("value", [0, -1, True, 1.5, None, "4"])
def test_limits_are_positive_integers(value):
    document = valid_document()
    document["limits"]["memory_bytes"] = value
    with pytest.raises(ManifestError):
        JobManifest.from_json(encode(document))


def test_rejects_duplicate_json_keys_and_nonstandard_numbers():
    raw = encode(valid_document()).replace(
        b'"schema_version": 1', b'"schema_version": 1, "schema_version": 1'
    )
    with pytest.raises(ManifestError):
        JobManifest.from_json(raw)
    raw = encode(valid_document()).replace(
        b'"memory_bytes": 1024', b'"memory_bytes": NaN'
    )
    with pytest.raises(ManifestError):
        JobManifest.from_json(raw)


def test_rejects_oversized_and_invalid_json():
    with pytest.raises(ManifestError):
        JobManifest.from_json(b" " * (MAX_MANIFEST_BYTES + 1))
    with pytest.raises(ManifestError):
        JobManifest.from_json(b"\xff")


def test_requested_limits_preserve_their_explicit_units_and_scope():
    manifest = JobManifest.from_json(encode(valid_document()))
    assert manifest.limits.cpu_capacity_millicores == 1000
    assert manifest.limits.max_processes == 2
    assert manifest.limits.wall_time_seconds == 10
    assert manifest.limits.guest_storage_bytes == 1024
    assert manifest.limits.output_bytes == 128
    assert "cpu_millis" not in manifest.to_json().decode()


@pytest.mark.parametrize("value", [1, 2**63 - 1])
def test_limit_integer_boundaries_are_inclusive(value):
    document = valid_document()
    document["limits"]["guest_storage_bytes"] = value
    assert JobManifest.from_json(encode(document)).limits.guest_storage_bytes == value


def test_limit_larger_than_signed_64_bit_is_rejected():
    document = valid_document()
    document["limits"]["guest_storage_bytes"] = 2**63
    with pytest.raises(ManifestError):
        JobManifest.from_json(encode(document))
