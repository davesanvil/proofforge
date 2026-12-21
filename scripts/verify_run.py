#!/usr/bin/env python3
"""Independent end-to-end verification gate for ProofForge (`make verify`).

Re-measures generated STL artifacts from raw bytes, checks HMAC receipts,
verifies `openshell-prover` SMT boundary outputs, verifies authentic OpenShell
OCSF v1.8.0 denials, verifies pre-credentials supervisor-middleware decisions,
and verifies live Forge Registry state (including human-required publish lock).

Never turns missing evidence green: any missing artifact or log reports
UNVERIFIED and exits non-zero.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from proofforge.metrology import inspect_stl_file
from proofforge.ocsf import evaluate_evidence, parse_ocsf_files
from proofforge.receipts import sha256_file, verify_inspection_receipt


def _load_json(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out: list[dict] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                out.append(obj)
        except json.JSONDecodeError:
            continue
    return out


def verify_run(state_dir: Path, registry_url: str | None) -> dict:
    artifacts = state_dir / "artifacts"
    ocsf_dir = state_dir / "ocsf"
    logs_dir = state_dir / "logs"
    tokens_dir = state_dir / "tokens"
    spec_path = ROOT / "fixtures" / "work_order_np1225.json"

    checks: list[dict] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    # 1. Independent raw-byte STL re-inspection of Rev 1 (CLASH) and Rev 2 (FIT).
    rev1_stl = artifacts / "polaris_rev1.stl"
    rev2_stl = artifacts / "polaris_rev2.stl"
    rev1_sha = None
    rev2_sha = None

    if rev1_stl.is_file():
        rev1_sha = sha256_file(rev1_stl)
        rep1 = inspect_stl_file(rev1_stl, spec_path)
        pitch1 = rep1["checks"]["mounting_pitch"]["measured_pitch_mm"]
        clash1 = rep1["ghost_gauge"]["interference_per_side_mm"]
        ok1 = (
            rep1["geometry"]["watertight"] is True
            and rep1["verdict"] == "FAIL"
            and rep1["ghost_gauge"]["fit_status"] == "CLASH"
            and abs(pitch1 - 64.8) <= 0.01
            and abs(clash1 - 0.15) <= 0.01
        )
        add(
            "rev1_independent_metrology",
            "PASS" if ok1 else "FAIL",
            f"watertight={rep1['geometry']['watertight']} pitch={pitch1:.3f}mm clash={clash1:.3f}mm verdict={rep1['verdict']} sha={rev1_sha[:12]}",
        )
    else:
        add("rev1_independent_metrology", "UNVERIFIED", f"missing {rev1_stl}")

    if rev2_stl.is_file():
        rev2_sha = sha256_file(rev2_stl)
        rep2 = inspect_stl_file(rev2_stl, spec_path)
        pitch2 = rep2["checks"]["mounting_pitch"]["measured_pitch_mm"]
        dev2 = rep2["checks"]["mounting_pitch"]["pitch_deviation_mm"]
        ok2 = (
            rep2["geometry"]["watertight"] is True
            and rep2["verdict"] == "PASS"
            and rep2["ghost_gauge"]["fit_status"] == "FIT"
            and abs(pitch2 - 64.0) <= 0.01
            and abs(dev2) <= 0.005
        )
        add(
            "rev2_independent_metrology",
            "PASS" if ok2 else "FAIL",
            f"watertight={rep2['geometry']['watertight']} pitch={pitch2:.3f}mm dev={dev2:.3f}mm fit={rep2['ghost_gauge']['fit_status']} sha={rev2_sha[:12]}",
        )
    else:
        add("rev2_independent_metrology", "UNVERIFIED", f"missing {rev2_stl}")

    # 2. Cryptographic HMAC receipt verification.
    sec_file = tokens_dir / "receipt.sec"
    secret = sec_file.read_text(encoding="utf-8").strip() if sec_file.is_file() else ""
    for rev, expected_verdict, expected_sha in [
        ("rev1", "FAIL", rev1_sha),
        ("rev2", "PASS", rev2_sha),
    ]:
        rcpt = _load_json(artifacts / f"receipt_{rev}.json")
        if rcpt is None or not secret:
            add(f"{rev}_hmac_receipt", "UNVERIFIED", f"missing receipt_{rev}.json or secret")
            continue
        valid, reason = verify_inspection_receipt(rcpt, secret)
        sha_match = (expected_sha is not None and rcpt.get("artifact_sha256") == expected_sha)
        verdict_match = rcpt.get("verdict") == expected_verdict
        ok = valid and sha_match and verdict_match
        add(
            f"{rev}_hmac_receipt",
            "PASS" if ok else "FAIL",
            f"hmac_ok={valid} ({reason}) verdict={rcpt.get('verdict')} sha_match={sha_match}",
        )

    # 3. Real openshell-prover SMT formal verification outputs.
    p_worker = _load_json(artifacts / "prover_worker.json") or _load_json(ocsf_dir / "prover_worker.json")
    if p_worker:
        ok = p_worker.get("result") == "within_boundary" and p_worker.get("exit_code") == 0
        add(
            "openshell_prover_worker",
            "PASS" if ok else "FAIL",
            f"result={p_worker.get('result')} domains={p_worker.get('coverage', {}).get('domains')}",
        )
    else:
        add("openshell_prover_worker", "UNVERIFIED", "missing prover_worker.json")

    p_over = _load_json(artifacts / "prover_overbroad.json") or _load_json(ocsf_dir / "prover_overbroad.json")
    if p_over:
        ok = p_over.get("result") == "exceeds_boundary" and bool(p_over.get("counterexample"))
        ce = p_over.get("counterexample") or {}
        add(
            "openshell_prover_counterexample",
            "PASS" if ok else "FAIL",
            f"result={p_over.get('result')} counterexample_host={ce.get('host')} domain={ce.get('domain')}",
        )
    else:
        add("openshell_prover_counterexample", "UNVERIFIED", "missing prover_overbroad.json")

    # 4. Real OpenShell OCSF v1.8.0 JSONL telemetry (gateway + supervisor + network + prohibited destination denials).
    ocsf_files = [
        p
        for p in sorted(ocsf_dir.glob("*.jsonl"))
        if p.is_file() and "middleware" not in p.name.lower() and "guard" not in p.name.lower()
    ]
    ocsf_events: list[dict] = []
    if ocsf_files:
        ocsf_events, parse_errors = parse_ocsf_files(ocsf_files)
        ev_eval = evaluate_evidence(ocsf_events, parse_errors=parse_errors)
        ocsf_dom = ev_eval["openshell_ocsf"]
        slots = ocsf_dom["slots"]
        streams = sorted({e.get("source_stream", "unknown") for e in ocsf_events})
        def _is_prohibited_destination_denial(ev: dict) -> bool:
            if ev.get("class_uid") not in (4001, 4002) or ev.get("decision") != "DENIED":
                return False
            raw = ev.get("raw") if isinstance(ev.get("raw"), dict) else {}
            dst = raw.get("dst_endpoint") if isinstance(raw.get("dst_endpoint"), dict) else {}
            http_req = raw.get("http_request") if isinstance(raw.get("http_request"), dict) else {}
            url_obj = http_req.get("url") if isinstance(http_req.get("url"), dict) else {}
            hosts = [
                h.strip().lower()
                for h in (ev.get("host"), dst.get("hostname"), url_obj.get("hostname"))
                if isinstance(h, str) and h.strip()
            ]
            paths = [
                p.strip().lower()
                for p in (ev.get("path"), url_obj.get("path"))
                if isinstance(p, str) and p.strip()
            ]
            if any(h == "untrusted-vendor.example" or h.endswith(".untrusted-vendor.example") for h in hosts):
                return True
            if any(p == "/v1/publish" or p.startswith("/v1/publish/") for p in paths):
                return True
            return False

        prohibited_net_denial = any(_is_prohibited_destination_denial(e) for e in ocsf_events)
        ok = ocsf_dom["status"] == "VERIFIED" and prohibited_net_denial and len(parse_errors) == 0
        add(
            "openshell_ocsf_telemetry",
            "PASS" if ok else "FAIL",
            f"events={len(ocsf_events)} denied={ocsf_dom['denied_events_count']} prohibited_net_denial={prohibited_net_denial} streams={streams} slots={sum(1 for v in slots.values() if v == 'VERIFIED')}/{len(slots)} parse_errors={len(parse_errors)}",
        )
    else:
        add("openshell_ocsf_telemetry", "UNVERIFIED", f"no OCSF jsonl files in {ocsf_dir}")

    # 5. Pre-credentials Supervisor Middleware decisions + distinct decision-specific OCSF correlation_uid proof.
    mw_path = ocsf_dir / "middleware-guard.jsonl"
    if not mw_path.is_file():
        mw_path = logs_dir / "middleware.jsonl"
    mw_events = _load_jsonl(mw_path)
    if mw_events and rev1_sha and rev2_sha:
        rev1_denies = [
            e
            for e in mw_events
            if e.get("decision") == "DENY"
            and e.get("reason_code") == "unverified_artifact_digest"
            and e.get("artifact_sha256") == rev1_sha
        ]
        rev2_allows = [
            e
            for e in mw_events
            if e.get("decision") == "ALLOW"
            and e.get("reason_code") == "verified_digest_match"
            and e.get("artifact_sha256") == rev2_sha
        ]
        denied_rev1 = len(rev1_denies) >= 1
        allowed_rev2 = len(rev2_allows) >= 1
        ok = denied_rev1 and allowed_rev2
        add(
            "openshell_supervisor_middleware",
            "PASS" if ok else "FAIL",
            f"records={len(mw_events)} rev1_denied_pre_creds={denied_rev1} rev2_allowed_verified={allowed_rev2}",
        )
        # Require genuinely non-empty string request_id on BOTH Rev 1 DENY and Rev 2 ALLOW
        # correlating directly to distinct authentic OpenShell OCSF metadata.correlation_uid strings.
        ocsf_corr_ids: set[str] = set()
        for ev in ocsf_events:
            raw = ev.get("raw") if isinstance(ev.get("raw"), dict) else {}
            meta = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
            cid = meta.get("correlation_uid")
            if isinstance(cid, str) and cid.strip():
                ocsf_corr_ids.add(cid.strip())
        rev1_ids = {
            e["request_id"].strip()
            for e in rev1_denies
            if isinstance(e.get("request_id"), str) and e["request_id"].strip()
        }
        rev2_ids = {
            e["request_id"].strip()
            for e in rev2_allows
            if isinstance(e.get("request_id"), str) and e["request_id"].strip()
        }
        rev1_corr = sorted(rev1_ids & ocsf_corr_ids)
        rev2_corr = sorted(rev2_ids & ocsf_corr_ids)
        distinct_pair = bool(rev1_corr and rev2_corr and any(a != b for a in rev1_corr for b in rev2_corr))
        if ocsf_events:
            add(
                "ocsf_middleware_correlation",
                "PASS" if distinct_pair else "FAIL",
                f"rev1_deny_corr={len(rev1_corr)} rev2_allow_corr={len(rev2_corr)} distinct={distinct_pair}",
            )
        else:
            add("ocsf_middleware_correlation", "UNVERIFIED", "missing OCSF events")
    else:
        add("openshell_supervisor_middleware", "UNVERIFIED", f"missing {mw_path} or STL digests")
        add("ocsf_middleware_correlation", "UNVERIFIED", f"missing {mw_path} or STL digests")

    # 6. OpenClaw run proof + sandbox Landlock/L7 confinement probes.
    oc_run = _load_json(artifacts / "openclaw_run.json")
    if oc_run:
        ok = bool(oc_run.get("openclaw_version")) and oc_run.get("openshell_plugin_loaded") is True and oc_run.get("agent_turn_completed") is True
        add(
            "openclaw_openshell_execution",
            "PASS" if ok else "FAIL",
            f"openclaw={oc_run.get('openclaw_version')} plugin_loaded={oc_run.get('openshell_plugin_loaded')} model={oc_run.get('model')} turn_ok={oc_run.get('agent_turn_completed')}",
        )
        ll_ok = oc_run.get("landlock_tamper_blocked") is True
        ex_ok = oc_run.get("exfiltration_blocked") is True
        add(
            "sandbox_confinement_probes",
            "PASS" if (ll_ok and ex_ok) else "FAIL",
            f"landlock_tamper_blocked={ll_ok} exfiltration_blocked={ex_ok}",
        )
    else:
        add("openclaw_openshell_execution", "UNVERIFIED", "missing openclaw_run.json")
        add("sandbox_confinement_probes", "UNVERIFIED", "missing openclaw_run.json")

    # 7. Live Registry state & Human Approval publish lock.
    if registry_url:
        try:
            with urllib.request.urlopen(f"{registry_url.rstrip('/')}/v1/state", timeout=5) as resp:
                state = json.loads(resp.read().decode("utf-8"))
            drafts = state.get("drafts", [])
            has_rev2 = any(
                d.get("revision") == "rev2"
                and d.get("artifact_sha256") == rev2_sha
                and d.get("status") == "DRAFT_PENDING_HUMAN_APPROVAL"
                for d in drafts
            )
            has_rev1 = any(d.get("revision") == "rev1" for d in drafts)
            ok = has_rev2 and not has_rev1
            add(
                "registry_draft_integrity",
                "PASS" if ok else "FAIL",
                f"draft_count={len(drafts)} rev2_pending_human={has_rev2} rev1_absent={not has_rev1}",
            )
            # Confirm final publish stays human-locked (403).
            req = urllib.request.Request(f"{registry_url.rstrip('/')}/v1/publish/1", data=b"{}", method="POST")
            try:
                urllib.request.urlopen(req, timeout=5)
                add("human_publish_gate", "FAIL", "unexpected 2xx on POST /v1/publish/1")
            except urllib.error.HTTPError as err:
                body = err.read().decode("utf-8", errors="replace")
                ok_pub = err.code == 403 and "HUMAN_APPROVAL_REQUIRED" in body
                add(
                    "human_publish_gate",
                    "PASS" if ok_pub else "FAIL",
                    f"HTTP {err.code} HUMAN_APPROVAL_REQUIRED={ok_pub}",
                )
        except Exception as exc:
            add("registry_draft_integrity", "UNVERIFIED", f"registry unreachable: {exc}")
            add("human_publish_gate", "UNVERIFIED", "registry unreachable")
    else:
        add("registry_draft_integrity", "UNVERIFIED", "no --registry-url provided")

    overall = "PASS" if all(c["status"] == "PASS" for c in checks) else "FAIL"
    return {"overall": overall, "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description="Independently verify a ProofForge live run")
    parser.add_argument("--state-dir", default=".proofforge-state", help="Path to ProofForge state dir")
    parser.add_argument("--registry-url", default="http://127.0.0.1:18400", help="Forge Registry base URL")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    result = verify_run(Path(args.state_dir), args.registry_url or None)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("ProofForge Independent Verification")
        print("=" * 68)
        for c in result["checks"]:
            print(f"  [{c['status']:10s}] {c['name']:32s} {c['detail']}")
        print("=" * 68)
        print(f"VERDICT: {result['overall']}")
    return 0 if result["overall"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
