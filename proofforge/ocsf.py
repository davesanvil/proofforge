"""Authentic NVIDIA OpenShell (0.1.12 / 0.1.13) OCSF v1.8.0 JSONL parser and strict evidence ledger.

Parses structured OCSF v1.8.0 JSONL telemetry emitted by the OpenShell gateway and
sandbox supervisor, preserves raw records for audit drill-down, and computes a
strictly separated evidence rollup where OpenShell OCSF telemetry, openshell-prover
SMT checks, supervisor-middleware decisions, and ProofForge application receipts are
never conflated—and any missing evidence source reports UNVERIFIED rather than green.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlsplit

# Official NVIDIA OpenShell (0.1.12 / 0.1.13) OCSF v1.8.0 class_uid registry.
OCSF_CLASSES: dict[int, tuple[str, str]] = {
    0: ("Base Event", "EVENT"),
    1007: ("Process Activity", "PROC"),
    2004: ("Detection Finding", "FINDING"),
    3002: ("Authentication", "AUTH"),
    4001: ("Network Activity", "NET"),
    4002: ("HTTP Activity", "HTTP"),
    4007: ("SSH Activity", "SSH"),
    5019: ("Device Config State Change", "CONFIG"),
    6002: ("Application Lifecycle", "LIFECYCLE"),
    6003: ("API Activity", "API"),
}

_DENIED_TOKENS = frozenset(
    {"denied", "deny", "blocked", "block", "dropped", "drop", "rejected", "reject", "failure"}
)
_ALLOWED_TOKENS = frozenset({"allowed", "allow", "permitted", "permit", "success"})


def _get_nested(mapping: Any, *keys: str) -> Any:
    current = mapping
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _first_non_empty(*values: Any) -> str | None:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
    return None


def _normalize_timestamp(raw_time: Any) -> str | None:
    """Convert OCSF epoch milliseconds, epoch seconds, or ISO string to UTC ISO-8601."""
    if isinstance(raw_time, str) and raw_time.strip():
        return raw_time.strip()
    if isinstance(raw_time, (int, float)) and not isinstance(raw_time, bool):
        # OCSF v1.x uses epoch milliseconds (>= 1e12 for modern timestamps).
        seconds = float(raw_time) / 1000.0 if abs(raw_time) >= 1_000_000_000_000 else float(raw_time)
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        except (OSError, OverflowError, ValueError):
            return None
    return None


def infer_source_stream(
    path: Path | None = None,
    record: dict[str, Any] | None = None,
    explicit_stream: str | None = None,
) -> str:
    """Identify whether an OCSF record originated from OpenShell gateway or supervisor."""
    if explicit_stream:
        lowered = explicit_stream.strip().lower()
        if lowered in ("gateway", "supervisor"):
            return lowered
        return lowered

    if path is not None:
        name = path.name.lower()
        if "gateway" in name:
            return "gateway"
        if "supervisor" in name:
            return "supervisor"

    if isinstance(record, dict):
        product = _first_non_empty(
            _get_nested(record, "metadata", "product", "name"),
            _get_nested(record, "metadata", "product", "feature", "name"),
            _get_nested(record, "unmapped", "source_stream"),
        )
        if product:
            lowered = product.lower()
            if "gateway" in lowered:
                return "gateway"
            if "supervisor" in lowered:
                return "supervisor"

    return "unknown"


def _classify_decision(record: dict[str, Any], disposition: str | None, action: str | None, status: str | None) -> str:
    """Classify an event's policy outcome without falsely marking neutral events as allows."""
    # Check explicit OCSF disposition/action strings first, then OCSF numeric IDs.
    for candidate in (disposition, action):
        if isinstance(candidate, str) and candidate.strip():
            lowered = candidate.strip().lower()
            if lowered in _DENIED_TOKENS or any(tok in lowered for tok in ("deny", "block", "drop", "reject")):
                return "DENIED"
            if lowered in _ALLOWED_TOKENS or "allow" in lowered:
                return "ALLOWED"

    disposition_id = record.get("disposition_id")
    if disposition_id == 2:
        return "DENIED"
    if disposition_id == 1:
        return "ALLOWED"

    class_uid = record.get("class_uid")
    message = str(record.get("message", "")).lower()
    if class_uid in (4001, 4002, 4007, 6003, 3002):
        if any(tok in message for tok in ("denied", "blocked", "dropped", "rejected", "forbidden")):
            return "DENIED"
        if record.get("status_id") == 2 or (isinstance(status, str) and status.strip().lower() in _DENIED_TOKENS):
            return "DENIED"
        if "allowed" in message:
            return "ALLOWED"
        if record.get("status_id") == 1 or (isinstance(status, str) and status.strip().lower() in _ALLOWED_TOKENS):
            return "ALLOWED"

    if isinstance(status, str) and status.strip().lower() in _DENIED_TOKENS:
        return "DENIED"
    return "OBSERVED"


def normalize_ocsf_record(
    record: dict[str, Any],
    *,
    source_stream: str | None = None,
    source_file: str | None = None,
    line_number: int | None = None,
) -> dict[str, Any]:
    """Normalize a single OpenShell OCSF JSON object while retaining the exact raw record."""
    raw_uid = record.get("class_uid")
    class_uid: int | None = raw_uid if isinstance(raw_uid, int) and not isinstance(raw_uid, bool) else None
    if class_uid in OCSF_CLASSES:
        class_name, class_code = OCSF_CLASSES[class_uid]
    else:
        class_name = _first_non_empty(record.get("class_name")) or "Unknown"
        class_code = "UNKNOWN"

    resolved_stream = infer_source_stream(
        Path(source_file) if source_file else None,
        record,
        explicit_stream=source_stream,
    )

    disposition = _first_non_empty(
        record.get("disposition"),
        _get_nested(record, "unmapped", "disposition"),
    )
    action = _first_non_empty(
        record.get("action"),
        disposition,
        record.get("status"),
    )
    status = _first_non_empty(record.get("status"))

    sandbox_id = _first_non_empty(
        _get_nested(record, "unmapped", "sandbox_id"),
        _get_nested(record, "metadata", "sandbox_id"),
        _get_nested(record, "device", "container", "uid"),
        _get_nested(record, "device", "uid"),
        _get_nested(record, "actor", "session", "uid"),
        _get_nested(record, "metadata", "uid"),
    )
    sandbox_name = _first_non_empty(
        _get_nested(record, "unmapped", "sandbox_name"),
        _get_nested(record, "metadata", "sandbox_name"),
        _get_nested(record, "device", "container", "name"),
        _get_nested(record, "device", "name"),
        _get_nested(record, "device", "hostname"),
    )

    http_req = record.get("http_request") if isinstance(record.get("http_request"), dict) else {}
    http_method = _first_non_empty(
        http_req.get("http_method"),
        http_req.get("method"),
        _get_nested(record, "unmapped", "http_method"),
    )

    raw_url = http_req.get("url")
    url_str: str | None = None
    url_host: str | None = None
    url_port: int | None = None
    if isinstance(raw_url, dict):
        url_str = _first_non_empty(raw_url.get("url"), raw_url.get("url_string"))
        url_host = _first_non_empty(raw_url.get("hostname"), raw_url.get("host"))
        if isinstance(raw_url.get("port"), int):
            url_port = raw_url["port"]
        elif not url_str and url_host:
            path_part = raw_url.get("path") or ""
            scheme = raw_url.get("scheme") or "http"
            url_str = f"{scheme}://{url_host}{path_part}"
    elif isinstance(raw_url, str) and raw_url.strip():
        url_str = raw_url.strip()

    if url_str and not url_host:
        parsed_url = urlsplit(url_str)
        if parsed_url.hostname:
            url_host = parsed_url.hostname
        if parsed_url.port and url_port is None:
            url_port = parsed_url.port

    host = _first_non_empty(
        url_host,
        _get_nested(record, "dst_endpoint", "hostname"),
        _get_nested(record, "dst_endpoint", "domain"),
        _get_nested(record, "dst_endpoint", "ip"),
        _get_nested(record, "dst_endpoint", "address"),
        _get_nested(record, "api", "service", "name"),
    )
    dst_port = _get_nested(record, "dst_endpoint", "port")
    if not isinstance(dst_port, int):
        dst_port = url_port

    binary_path = _first_non_empty(
        _get_nested(record, "actor", "process", "file", "path"),
        _get_nested(record, "process", "file", "path"),
        _get_nested(record, "actor", "process", "name"),
        _get_nested(record, "process", "name"),
    )

    finding_title = _first_non_empty(
        _get_nested(record, "finding_info", "title"),
        _get_nested(record, "finding", "title"),
        record.get("message") if class_uid == 2004 else None,
    )

    raw_time = record.get("time")
    decision = _classify_decision(record, disposition, action, status)

    return {
        "source_stream": resolved_stream,
        "source_file": Path(source_file).name if source_file else None,
        "line_number": line_number,
        "time": raw_time,
        "time_iso": _normalize_timestamp(raw_time),
        "class_uid": class_uid,
        "class_name": class_name,
        "class_code": class_code,
        "activity_name": _first_non_empty(record.get("activity_name")),
        "severity": _first_non_empty(record.get("severity")),
        "action": action,
        "disposition": disposition,
        "status": status,
        "decision": decision,
        "sandbox_id": sandbox_id,
        "sandbox_name": sandbox_name,
        "http_method": http_method,
        "url": url_str,
        "host": host,
        "dst_port": dst_port,
        "binary_path": binary_path,
        "finding_title": finding_title,
        "message": _first_non_empty(record.get("message")),
        "raw": record,
    }


def parse_ocsf_file(
    path: str | Path,
    *,
    source_stream: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse one OCSF JSONL file, skipping blank lines and capturing malformed lines cleanly."""
    file_path = Path(path)
    events: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    if not file_path.is_file():
        errors.append(
            {
                "file": file_path.name,
                "line_number": 0,
                "error": f"file not found: {file_path}",
                "raw_preview": "",
            }
        )
        return events, errors

    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            # Support OpenShell supervisor stderr streams (`<ts> OCSF-JSON {...}`),
            # while ignoring human-readable `<ts> OCSF <CLASS>:...` shorthand lines.
            if " OCSF-JSON " in stripped:
                stripped = stripped.split(" OCSF-JSON ", 1)[1].strip()
            elif " OCSF " in stripped and not stripped.startswith("{"):
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                errors.append(
                    {
                        "file": file_path.name,
                        "line_number": line_number,
                        "error": f"malformed JSON: {exc.msg}",
                        "raw_preview": stripped[:160],
                    }
                )
                continue

            if not isinstance(parsed, dict):
                errors.append(
                    {
                        "file": file_path.name,
                        "line_number": line_number,
                        "error": f"expected JSON object, got {type(parsed).__name__}",
                        "raw_preview": stripped[:160],
                    }
                )
                continue

            events.append(
                normalize_ocsf_record(
                    parsed,
                    source_stream=source_stream,
                    source_file=str(file_path),
                    line_number=line_number,
                )
            )

    return events, errors


def parse_ocsf_files(
    paths: Sequence[str | Path],
    *,
    stream_overrides: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse multiple OCSF JSONL files while preserving per-stream attribution."""
    all_events: list[dict[str, Any]] = []
    all_errors: list[dict[str, Any]] = []
    overrides = stream_overrides or {}

    for item in paths:
        file_path = Path(item)
        stream = overrides.get(str(file_path)) or overrides.get(file_path.name)
        events, errors = parse_ocsf_file(file_path, source_stream=stream)
        all_events.extend(events)
        all_errors.extend(errors)

    return all_events, all_errors


def evaluate_evidence(
    ocsf_events: Sequence[dict[str, Any]] | None,
    prover_results: Sequence[dict[str, Any]] | dict[str, Any] | None = None,
    receipts: Sequence[dict[str, Any]] | None = None,
    drafts: Sequence[dict[str, Any]] | None = None,
    *,
    middleware_events: Sequence[dict[str, Any]] | None = None,
    parse_errors: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Roll up all four evidence domains strictly separately.

    Zero-record slots always report UNVERIFIED so missing OpenShell logs,
    unrun prover checks, or missing middleware logs can never appear green.
    """
    events_list = list(ocsf_events or [])
    errors_list = list(parse_errors or [])

    stream_counts: dict[str, int] = {"gateway": 0, "supervisor": 0, "unknown": 0}
    class_counts: Counter[str] = Counter()
    denied_events: list[dict[str, Any]] = []
    network_denied_events: list[dict[str, Any]] = []
    allowed_count = 0
    findings_count = 0
    config_changes_count = 0
    network_events_count = 0

    for event in events_list:
        stream = str(event.get("source_stream") or "unknown")
        stream_counts[stream] = stream_counts.get(stream, 0) + 1

        uid = event.get("class_uid")
        code = event.get("class_code") or "UNKNOWN"
        class_key = f"{uid}:{code}" if uid is not None else "unknown:UNKNOWN"
        class_counts[class_key] += 1

        if uid == 2004:
            findings_count += 1
        elif uid == 5019:
            config_changes_count += 1
        if uid in (4001, 4002):
            network_events_count += 1

        if event.get("decision") == "DENIED":
            denied_events.append(event)
            if uid in (4001, 4002):
                network_denied_events.append(event)
        elif event.get("decision") == "ALLOWED":
            allowed_count += 1

    ocsf_slots = {
        "gateway_stream": "VERIFIED" if stream_counts.get("gateway", 0) > 0 else "UNVERIFIED",
        "supervisor_stream": "VERIFIED" if stream_counts.get("supervisor", 0) > 0 else "UNVERIFIED",
        "policy_config_loaded": "VERIFIED" if config_changes_count > 0 else "UNVERIFIED",
        "network_enforcement": "VERIFIED" if network_events_count > 0 else "UNVERIFIED",
        "egress_blocks_observed": "VERIFIED" if len(network_denied_events) > 0 else "UNVERIFIED",
    }
    # Require gateway + supervisor streams, network enforcement, and at least one denial
    # before reporting the OCSF telemetry domain as fully VERIFIED. Partial logs stay UNVERIFIED.
    core_slots_ok = all(
        ocsf_slots[k] == "VERIFIED"
        for k in ("gateway_stream", "supervisor_stream", "network_enforcement", "egress_blocks_observed")
    )
    ocsf_status = "VERIFIED" if core_slots_ok else "UNVERIFIED"

    openshell_ocsf = {
        "status": ocsf_status,
        "total_events": len(events_list),
        "parse_error_count": len(errors_list),
        "parse_errors": errors_list,
        "by_stream": stream_counts,
        "by_class_uid": dict(sorted(class_counts.items())),
        "allowed_events_count": allowed_count,
        "denied_events_count": len(denied_events),
        "findings_count": findings_count,
        "config_changes_count": config_changes_count,
        "slots": ocsf_slots,
        "denied_events": denied_events,
        "events": events_list,
    }

    # OpenShell formal prover domain (SMT containment checks).
    if isinstance(prover_results, dict):
        prover_list = [prover_results]
    else:
        prover_list = [item for item in (prover_results or []) if isinstance(item, dict)]

    within_count = sum(1 for item in prover_list if item.get("result") == "within_boundary")
    exceeds_count = sum(1 for item in prover_list if item.get("result") == "exceeds_boundary")
    error_count = sum(
        1 for item in prover_list if item.get("result") in ("error", "unsupported", "inconclusive")
    )
    if not prover_list:
        prover_status = "UNVERIFIED"
    elif error_count > 0:
        prover_status = "FAILED"
    else:
        prover_status = "VERIFIED"

    openshell_prover = {
        "status": prover_status,
        "total_checks": len(prover_list),
        "within_boundary_count": within_count,
        "exceeds_boundary_count": exceeds_count,
        "error_count": error_count,
        "checks": prover_list,
    }

    # Supervisor-middleware HTTP guard decisions (outside sandbox, pre-credential injection).
    mw_list = [item for item in (middleware_events or []) if isinstance(item, dict)]
    mw_allowed = sum(
        1 for item in mw_list if str(item.get("decision", "")).lower() in ("allow", "allowed")
    )
    mw_denied = sum(
        1 for item in mw_list if str(item.get("decision", "")).lower() in ("deny", "denied", "block", "blocked")
    )
    middleware_decisions = {
        "status": "VERIFIED" if len(mw_list) > 0 else "UNVERIFIED",
        "total_decisions": len(mw_list),
        "allowed_count": mw_allowed,
        "denied_count": mw_denied,
        "events": mw_list,
    }

    # Application-layer cryptographic receipts and registry drafts.
    receipts_list = [item for item in (receipts or []) if isinstance(item, dict)]
    drafts_list = [item for item in (drafts or []) if isinstance(item, dict)]
    pass_receipts = sum(1 for item in receipts_list if item.get("verdict") == "PASS")
    fail_receipts = sum(1 for item in receipts_list if item.get("verdict") == "FAIL")
    pending_drafts = sum(
        1 for item in drafts_list if item.get("status") == "DRAFT_PENDING_HUMAN_APPROVAL"
    )
    application_receipts = {
        "status": "VERIFIED" if len(receipts_list) > 0 else "UNVERIFIED",
        "total_receipts": len(receipts_list),
        "pass_receipts": pass_receipts,
        "fail_receipts": fail_receipts,
        "total_drafts": len(drafts_list),
        "pending_human_approval_drafts": pending_drafts,
    }

    domain_statuses = {
        "openshell_ocsf": openshell_ocsf["status"],
        "openshell_prover": openshell_prover["status"],
        "middleware_decisions": middleware_decisions["status"],
        "application_receipts": application_receipts["status"],
    }
    unverified_domains = [name for name, st in domain_statuses.items() if st == "UNVERIFIED"]

    return {
        "summary": {
            "domains": domain_statuses,
            "unverified_domains": unverified_domains,
            "all_verified": len(unverified_domains) == 0 and prover_status == "VERIFIED",
        },
        "openshell_ocsf": openshell_ocsf,
        "openshell_prover": openshell_prover,
        "middleware_decisions": middleware_decisions,
        "application_receipts": application_receipts,
    }


def _load_json_list(paths: Sequence[str]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for raw_path in paths:
        file_path = Path(raw_path)
        if not file_path.is_file():
            continue
        text = file_path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            continue
        if file_path.suffix.lower() == ".jsonl":
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    items.append(obj)
        else:
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, list):
                items.extend(x for x in obj if isinstance(x, dict))
            elif isinstance(obj, dict):
                items.append(obj)
    return items


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Parse NVIDIA OpenShell OCSF v1.8.0 JSONL telemetry and emit strict evidence summary."
    )
    parser.add_argument(
        "--jsonl",
        action="append",
        required=True,
        help="Path to an OpenShell OCSF JSONL file (repeatable for gateway + supervisor streams).",
    )
    parser.add_argument(
        "--prover",
        action="append",
        default=[],
        help="Optional path to openshell-prover JSON result file.",
    )
    parser.add_argument(
        "--middleware",
        action="append",
        default=[],
        help="Optional path to supervisor-middleware JSON or JSONL decision log.",
    )
    args = parser.parse_args(argv)

    events, errors = parse_ocsf_files(args.jsonl)
    prover_results = _load_json_list(args.prover)
    middleware_events = _load_json_list(args.middleware)
    rollup = evaluate_evidence(
        events,
        prover_results=prover_results,
        middleware_events=middleware_events,
        parse_errors=errors,
    )
    print(json.dumps(rollup, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
