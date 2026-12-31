"""APK signature inspection (v1/v2/v3) and apksigner verification wrapper."""

from __future__ import annotations

import hashlib
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from appprism.models import SignatureVerification

_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_SCHEME_IDS = {
    0x7109871A: "v2",
    0xF05368C0: "v3",
    0x1B93AD61: "v3.1",
}
_SIG_SUFFIXES = (".RSA", ".EC", ".DSA")
_CERT_DIGEST_RE = re.compile(
    r"Signer #\d+ certificate SHA-256 digest:\s*([0-9a-fA-F]{64})"
)
_SCHEME_RE = re.compile(
    r"Verified using (v\d(?:\.\d)?) scheme.*:\s*true", re.IGNORECASE
)
_VERSION_RE = re.compile(r"\b(\d+\.\d+(?:\.\d+)?)\b")


@dataclass(frozen=True, slots=True)
class CertificateSummary:
    sha256: str
    subject: str | None
    issuer: str | None
    not_before: str | None
    not_after: str | None
    is_debug: bool


@dataclass(frozen=True, slots=True)
class ApkSignatureReport:
    verification: SignatureVerification
    detected_schemes: tuple[str, ...]
    certificates: tuple[CertificateSummary, ...]


def _find_apksigner() -> str | None:
    direct = shutil.which("apksigner")
    if direct:
        return direct
    sdk_root = Path("/opt/android-sdk/build-tools")
    if sdk_root.is_dir():
        candidates = sorted(sdk_root.glob("*/apksigner"), reverse=True)
        for cand in candidates:
            if cand.is_file():
                return str(cand)
    return None


def detect_signing_block_schemes(apk_path: Path) -> tuple[str, ...]:
    """Locate the APK Signing Block before ZIP Central Directory and report v2/v3 IDs."""
    schemes: set[str] = set()
    try:
        size = apk_path.stat().st_size
        if size < 48:
            return ()
        with apk_path.open("rb") as fh:
            tail_len = min(size, 22 + 65535)
            fh.seek(size - tail_len)
            tail = fh.read(tail_len)
            eocd_rel = tail.rfind(b"PK\x05\x06")
            if eocd_rel < 0 or eocd_rel + 22 > len(tail):
                return ()
            cd_offset = struct.unpack_from("<I", tail, eocd_rel + 16)[0]
            if cd_offset < 24 or cd_offset > size:
                return ()
            fh.seek(cd_offset - 24)
            footer = fh.read(24)
            if len(footer) != 24 or footer[8:] != _APK_SIG_BLOCK_MAGIC:
                return ()
            block_size = struct.unpack_from("<Q", footer, 0)[0]
            block_start = cd_offset - block_size - 8
            if block_start < 0 or block_size < 24 or block_size > 32 * 1024 * 1024:
                return ()
            fh.seek(block_start)
            block_header_size = struct.unpack("<Q", fh.read(8))[0]
            if block_header_size != block_size:
                return ()
            remaining = block_size - 24
            data = fh.read(remaining)
        pos = 0
        while pos + 12 <= len(data):
            pair_len = struct.unpack_from("<Q", data, pos)[0]
            pos += 8
            if pair_len < 4 or pos + pair_len > len(data):
                break
            pair_id = struct.unpack_from("<I", data, pos)[0]
            if pair_id in _SCHEME_IDS:
                schemes.add(_SCHEME_IDS[pair_id])
            pos += pair_len
    except (OSError, struct.error):
        return ()
    return tuple(sorted(schemes))


def _parse_openssl_cert(pem: bytes) -> CertificateSummary | None:
    try:
        der = subprocess.run(
            ["openssl", "x509", "-outform", "DER"],
            input=pem,
            capture_output=True,
            check=True,
            timeout=5,
        ).stdout
        sha = hashlib.sha256(der).hexdigest()
        info_bytes = subprocess.run(
            [
                "openssl",
                "x509",
                "-noout",
                "-subject",
                "-issuer",
                "-dates",
            ],
            input=pem,
            capture_output=True,
            check=True,
            timeout=5,
        ).stdout
        info = info_bytes.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return None
    subject = issuer = not_before = not_after = None
    for line in info.splitlines():
        if line.startswith("subject="):
            subject = line.removeprefix("subject=").strip()
        elif line.startswith("issuer="):
            issuer = line.removeprefix("issuer=").strip()
        elif line.startswith("notBefore="):
            not_before = line.removeprefix("notBefore=").strip()
        elif line.startswith("notAfter="):
            not_after = line.removeprefix("notAfter=").strip()
    is_debug = bool(subject and "android debug" in subject.lower())
    return CertificateSummary(
        sha256=sha,
        subject=subject,
        issuer=issuer,
        not_before=not_before,
        not_after=not_after,
        is_debug=is_debug,
    )


def _extract_v1_certificates(
    archive: zipfile.ZipFile,
) -> tuple[bool, tuple[CertificateSummary, ...]]:
    sig_files = [
        info
        for info in archive.infolist()
        if not info.is_dir()
        and info.filename.upper().startswith("META-INF/")
        and info.filename.upper().endswith(_SIG_SUFFIXES)
        and info.file_size <= 4 * 1024 * 1024
    ]
    if not sig_files:
        return False, ()
    certs: dict[str, CertificateSummary] = {}
    for info in sig_files[:4]:
        try:
            raw = archive.read(info)
            out = subprocess.run(
                ["openssl", "pkcs7", "-inform", "DER", "-print_certs"],
                input=raw,
                capture_output=True,
                check=True,
                timeout=5,
            ).stdout
        except (OSError, subprocess.SubprocessError, zipfile.BadZipFile):
            continue
        blocks = re.findall(
            rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            out,
            flags=re.DOTALL,
        )
        for pem in blocks[:4]:
            summary = _parse_openssl_cert(pem)
            if summary is not None:
                certs[summary.sha256] = summary
    return True, tuple(sorted(certs.values(), key=lambda c: c.sha256))


def _verify_with_apksigner(apk_path: Path) -> SignatureVerification | None:
    tool = _find_apksigner()
    if tool is None:
        return None
    try:
        ver_proc = subprocess.run(
            [tool, "version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        match = _VERSION_RE.search(ver_proc.stdout + ver_proc.stderr)
        tool_version = match.group(1) if match else "unknown"
        with tempfile.TemporaryDirectory(prefix="apksig-") as _unused:
            proc = subprocess.run(
                [tool, "verify", "--verbose", "--print-certs", str(apk_path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
    except (OSError, subprocess.SubprocessError):
        return None
    combined = proc.stdout + "\n" + proc.stderr
    digests = tuple(sorted({d.lower() for d in _CERT_DIGEST_RE.findall(combined)}))
    schemes = tuple(sorted({s.lower() for s in _SCHEME_RE.findall(combined)}))
    if proc.returncode == 0 and digests:
        return SignatureVerification(
            state="valid",
            current_signer_sha256s=digests,
            certificate_sha256s=digests,
            schemes=schemes,
            diagnostics=(),
            verifier_name="apksigner",
            verifier_version=tool_version,
        )
    if "no signers" in combined.lower() or "missing meta-inf" in combined.lower():
        return SignatureVerification(
            state="unsigned",
            certificate_sha256s=(),
            schemes=(),
            diagnostics=("APK contains no verifiable signer",),
            verifier_name="apksigner",
            verifier_version=tool_version,
        )
    first_err = next(
        (line.strip() for line in combined.splitlines() if line.strip()),
        "signature verification failed",
    )[:240]
    return SignatureVerification(
        state="invalid",
        certificate_sha256s=digests,
        schemes=schemes,
        diagnostics=(first_err,),
        verifier_name="apksigner",
        verifier_version=tool_version,
    )


def inspect_apk_signatures(
    apk_path: Path, archive: zipfile.ZipFile
) -> ApkSignatureReport:
    """Detect v1/v2/v3 signatures, extract v1 certificates, and verify with apksigner when present."""
    block_schemes = detect_signing_block_schemes(apk_path)
    has_v1, certs = _extract_v1_certificates(archive)
    detected = tuple(sorted({*(("v1",) if has_v1 else ()), *block_schemes}))

    verified = _verify_with_apksigner(apk_path)
    if verified is not None:
        return ApkSignatureReport(
            verification=verified,
            detected_schemes=tuple(sorted({*detected, *verified.schemes})),
            certificates=certs,
        )

    if not detected:
        return ApkSignatureReport(
            verification=SignatureVerification(
                state="unsigned",
                diagnostics=("no v1, v2, or v3 APK signatures detected",),
            ),
            detected_schemes=(),
            certificates=(),
        )
    cert_digests = tuple(sorted(cert.sha256 for cert in certs))
    return ApkSignatureReport(
        verification=SignatureVerification(
            state="unavailable",
            certificate_sha256s=cert_digests,
            schemes=detected,
            diagnostics=(
                "apksigner is unavailable; detected schemes and extracted certificates are unverified hints",
            ),
        ),
        detected_schemes=detected,
        certificates=certs,
    )
