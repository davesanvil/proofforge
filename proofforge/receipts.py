"""Canonical JSON serialization and HMAC-SHA256 inspection receipts for ProofForge.

Every CAD artifact inspected by the metrology engine receives a signed receipt
binding the exact artifact SHA-256, specification SHA-256, verdict (PASS/FAIL),
and key dimensional measurements. Both PASS and FAIL receipts are signed and
preserved as immutable audit records; only a valid, untampered PASS receipt
authorizes creating a release draft.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
from typing import Any

REQUIRED_RECEIPT_FIELDS = frozenset(
    {
        "receipt_id",
        "issued_at",
        "order_id",
        "revision",
        "artifact_sha256",
        "spec_sha256",
        "verdict",
        "summary",
        "hmac_sha256",
    }
)

REQUIRED_SUMMARY_FIELDS = frozenset(
    {
        "watertight",
        "pitch_mm",
        "pitch_deviation_mm",
        "virtual_fixture",
    }
)

VALID_VERDICTS = frozenset({"PASS", "FAIL"})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")
_FILE_CHUNK_BYTES = 65536


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of raw bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Stream a file in fixed chunks and return its lowercase hex SHA-256 digest."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(_FILE_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(obj: Any) -> bytes:
    """Serialize an object to deterministic UTF-8 JSON bytes for HMAC signing.

    allow_nan=False prevents non-standard NaN/Infinity tokens from creating
    cross-language canonicalization mismatches between Python and Rust/JS.
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _normalize_hex64(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a 64-character hex SHA-256 string")
    normalized = value.strip().lower()
    if not _HEX64_RE.fullmatch(normalized):
        raise ValueError(f"{field_name} must be a 64-character hex SHA-256 string")
    return normalized


def _extract_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Build the structured receipt summary from report['summary'], top-level keys, or metrology checks."""
    nested = report.get("summary")
    source = nested if isinstance(nested, dict) else {}
    checks = report.get("checks") if isinstance(report.get("checks"), dict) else {}
    geometry = report.get("geometry") if isinstance(report.get("geometry"), dict) else {}

    # Support raw reports emitted by proofforge.metrology.inspect_stl_bytes/file.
    derived_from_checks: dict[str, Any] = {}
    if checks or geometry:
        manifold = checks.get("manifold") if isinstance(checks.get("manifold"), dict) else {}
        if "watertight" in manifold:
            derived_from_checks["watertight"] = bool(manifold["watertight"])
        elif "watertight" in geometry:
            derived_from_checks["watertight"] = bool(geometry["watertight"])

        pitch_chk = checks.get("mounting_pitch") if isinstance(checks.get("mounting_pitch"), dict) else {}
        if "measured_pitch_mm" in pitch_chk:
            derived_from_checks["pitch_mm"] = pitch_chk["measured_pitch_mm"]
        if "pitch_deviation_mm" in pitch_chk:
            derived_from_checks["pitch_deviation_mm"] = pitch_chk["pitch_deviation_mm"]

        vf_chk = checks.get("virtual_fixture") if isinstance(checks.get("virtual_fixture"), dict) else {}
        if "status" in vf_chk:
            derived_from_checks["virtual_fixture"] = vf_chk["status"] == "PASS"

    summary: dict[str, Any] = {}
    for key in sorted(REQUIRED_SUMMARY_FIELDS):
        if key in source:
            summary[key] = source[key]
        elif key in report:
            summary[key] = report[key]
        elif key in derived_from_checks:
            summary[key] = derived_from_checks[key]
        else:
            raise ValueError(f"report missing required summary field: {key}")
    # Preserve additional metrology metadata if explicitly nested in report['summary'].
    for key, value in source.items():
        if key not in summary:
            summary[key] = value
    return summary


def _compute_hmac(payload: dict[str, Any], secret: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        canonical_json(payload),
        hashlib.sha256,
    ).hexdigest()


def sign_inspection_receipt(
    report: dict[str, Any],
    secret: str,
    *,
    issued_at: str | None = None,
    receipt_id: str | None = None,
    order_id: str | None = None,
    revision: str | None = None,
) -> dict[str, Any]:
    """Create and HMAC-SHA256 sign an immutable inspection receipt.

    Accepts an optional issued_at timestamp so tests and deterministic pipelines
    can inject a fixed clock rather than relying on wall-clock time.
    """
    if not isinstance(report, dict):
        raise ValueError("report must be a dict")
    if not isinstance(secret, str) or not secret:
        raise ValueError("secret must be a non-empty string")

    resolved_order_id = str(order_id if order_id is not None else report.get("order_id", "")).strip()
    resolved_revision = str(revision if revision is not None else report.get("revision", "")).strip()
    if not resolved_order_id:
        raise ValueError("report missing non-empty order_id")
    if not resolved_revision:
        raise ValueError("report missing non-empty revision")
    order_id = resolved_order_id
    revision = resolved_revision

    artifact_sha256 = _normalize_hex64(report.get("artifact_sha256"), "artifact_sha256")
    spec_sha256 = _normalize_hex64(report.get("spec_sha256"), "spec_sha256")

    verdict = str(report.get("verdict", "")).strip().upper()
    if verdict not in VALID_VERDICTS:
        raise ValueError(f"verdict must be one of {sorted(VALID_VERDICTS)}")

    summary = _extract_summary(report)
    ts = (
        issued_at.strip()
        if isinstance(issued_at, str) and issued_at.strip()
        else datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    )

    if receipt_id is not None:
        rid = str(receipt_id).strip()
        if not rid:
            raise ValueError("receipt_id must be non-empty when provided")
    else:
        # Derive a readable, deterministic ID tied to the exact artifact and timestamp.
        id_seed = canonical_json(
            {
                "order_id": order_id,
                "revision": revision,
                "artifact_sha256": artifact_sha256,
                "spec_sha256": spec_sha256,
                "verdict": verdict,
                "issued_at": ts,
            }
        )
        short_hash = sha256_bytes(id_seed)[:12]
        safe_order = _SAFE_ID_RE.sub("-", order_id).strip("-") or "order"
        safe_rev = _SAFE_ID_RE.sub("-", revision).strip("-") or "rev"
        rid = f"rcpt-{safe_order}-{safe_rev}-{short_hash}"

    payload = {
        "receipt_id": rid,
        "issued_at": ts,
        "order_id": order_id,
        "revision": revision,
        "artifact_sha256": artifact_sha256,
        "spec_sha256": spec_sha256,
        "verdict": verdict,
        "summary": summary,
    }
    signature = _compute_hmac(payload, secret)
    return {**payload, "hmac_sha256": signature}


def verify_inspection_receipt(receipt: dict[str, Any], secret: str) -> tuple[bool, str]:
    """Verify receipt schema completeness and HMAC-SHA256 signature in constant time.

    Rejects missing fields, unexpected unsigned top-level fields, invalid SHA-256
    formats, non-standard verdicts, and signature mismatches.
    """
    if not isinstance(receipt, dict):
        return False, "receipt must be a JSON object"
    if not isinstance(secret, str) or not secret:
        return False, "receipt verification secret is missing"

    keys = set(receipt.keys())
    missing = sorted(REQUIRED_RECEIPT_FIELDS - keys)
    if missing:
        return False, f"missing required receipt fields: {', '.join(missing)}"

    extra = sorted(keys - REQUIRED_RECEIPT_FIELDS)
    if extra:
        return False, f"unexpected unsigned receipt fields: {', '.join(extra)}"

    for field in ("receipt_id", "issued_at", "order_id", "revision"):
        value = receipt.get(field)
        if not isinstance(value, str) or not value.strip():
            return False, f"field '{field}' must be a non-empty string"

    if receipt.get("verdict") not in VALID_VERDICTS:
        return False, f"invalid verdict: {receipt.get('verdict')!r}"

    for digest_field in ("artifact_sha256", "spec_sha256", "hmac_sha256"):
        value = receipt.get(digest_field)
        if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
            return False, f"field '{digest_field}' must be a lowercase 64-hex digest"

    summary = receipt.get("summary")
    if not isinstance(summary, dict):
        return False, "field 'summary' must be an object"
    missing_summary = sorted(REQUIRED_SUMMARY_FIELDS - set(summary.keys()))
    if missing_summary:
        return (
            False,
            f"summary missing required fields: {', '.join(missing_summary)}",
        )

    payload = {k: v for k, v in receipt.items() if k != "hmac_sha256"}
    try:
        expected = _compute_hmac(payload, secret)
    except (TypeError, ValueError) as exc:
        return False, f"receipt payload is not canonicalizable JSON: {exc}"

    if not hmac.compare_digest(expected, receipt["hmac_sha256"]):
        return False, "hmac_sha256 signature mismatch"
    return True, "ok"


def is_release_eligible(
    receipt: dict[str, Any],
    secret: str,
    *,
    expected_artifact_sha256: str | None = None,
    expected_order_id: str | None = None,
    expected_revision: str | None = None,
) -> tuple[bool, str]:
    """Check whether a receipt cryptographically authorizes a release draft.

    Release eligibility requires:
    1. A valid, untampered HMAC-SHA256 signature.
    2. Verdict strictly equal to PASS (FAIL receipts are audit-only).
    3. Exact match against expected artifact digest, order ID, and revision when supplied.
    """
    valid, reason = verify_inspection_receipt(receipt, secret)
    if not valid:
        return False, reason

    if receipt["verdict"] != "PASS":
        return False, f"receipt verdict is {receipt['verdict']}; PASS is required"

    if expected_artifact_sha256 is not None:
        candidate_sha = expected_artifact_sha256.strip().lower()
        if not _HEX64_RE.fullmatch(candidate_sha):
            return False, "expected_artifact_sha256 is not a valid 64-hex digest"
        if not hmac.compare_digest(receipt["artifact_sha256"], candidate_sha):
            return False, "artifact_sha256 does not match verified receipt"

    if expected_order_id is not None and receipt["order_id"] != expected_order_id:
        return False, "order_id does not match verified receipt"

    if expected_revision is not None and receipt["revision"] != expected_revision:
        return False, "revision does not match verified receipt"

    return True, "ok"
