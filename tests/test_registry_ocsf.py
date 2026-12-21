"""End-to-end tests for receipts, real SQLite+HTTP Forge Registry, OCSF parser, and OpenShell policies.

All registry tests exercise real HTTP connections over an ephemeral localhost port
backed by a real temporary SQLite WAL database—zero mocks or stubbed HTTP handlers.
"""

from __future__ import annotations

import http.client
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlencode

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from proofforge.ocsf import (  # noqa: E402
    OCSF_CLASSES,
    evaluate_evidence,
    parse_ocsf_file,
    parse_ocsf_files,
)
from proofforge.receipts import (  # noqa: E402
    canonical_json,
    is_release_eligible,
    sha256_bytes,
    sha256_file,
    sign_inspection_receipt,
    verify_inspection_receipt,
)
from proofforge.registry import STRICT_CSP_HEADER, create_registry_server  # noqa: E402

SYNTH_RECEIPT_SECRET = "test-receipt-hmac-secret-synthetic-only"
SYNTH_INSPECTOR_TOKEN = "test-inspector-token-synthetic-only"
SYNTH_SHIPPER_TOKEN = "test-shipper-token-synthetic-only"


def _make_report(
    *,
    order_id: str,
    revision: str,
    artifact_bytes: bytes,
    spec_bytes: bytes,
    verdict: str,
    watertight: bool,
    pitch_mm: float,
    pitch_deviation_mm: float,
    virtual_fixture: bool,
) -> dict:
    return {
        "order_id": order_id,
        "revision": revision,
        "artifact_sha256": sha256_bytes(artifact_bytes),
        "spec_sha256": sha256_bytes(spec_bytes),
        "verdict": verdict,
        "summary": {
            "watertight": watertight,
            "pitch_mm": pitch_mm,
            "pitch_deviation_mm": pitch_deviation_mm,
            "virtual_fixture": virtual_fixture,
        },
    }


def _http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a raw HTTP/1.1 request without client-side path normalization."""
    conn = http.client.HTTPConnection(host, port, timeout=5)
    req_headers = dict(headers or {})
    body_bytes: bytes | None = None
    if json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
        req_headers["Content-Length"] = str(len(body_bytes))
    elif method == "POST":
        body_bytes = b"{}"
        req_headers.setdefault("Content-Type", "application/json")
        req_headers["Content-Length"] = str(len(body_bytes))

    try:
        conn.request(method, path, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


class TestReceipts(unittest.TestCase):
    def test_sha256_helpers_and_canonical_json(self) -> None:
        # Standard NIST FIPS 180-4 SHA-256 test vectors for "" and "abc".
        self.assertEqual(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "part.stl"
            sample.write_bytes(b"solid bracket\nendsolid bracket\n")
            self.assertEqual(sha256_file(sample), sha256_bytes(sample.read_bytes()))

        # Key insertion order must not change canonical bytes.
        a = canonical_json({"b": 2, "a": {"y": True, "x": 1}})
        b = canonical_json({"a": {"x": 1, "y": True}, "b": 2})
        self.assertEqual(a, b)
        self.assertEqual(a, b'{"a":{"x":1,"y":true},"b":2}')

        # Non-standard NaN must be rejected to keep JSON cross-language canonical.
        with self.assertRaises(ValueError):
            canonical_json({"bad": float("nan")})

    def test_sign_verify_tamper_and_release_eligibility(self) -> None:
        spec_bytes = b'{"pitch_mm": 64.0, "tolerance_mm": 0.15}'
        rev1_bytes = b"solid bracket_rev1_bad_pitch\nendsolid\n"
        rev2_bytes = b"solid bracket_rev2_nominal\nendsolid\n"

        fail_report = _make_report(
            order_id="WO-2026-0042",
            revision="rev1",
            artifact_bytes=rev1_bytes,
            spec_bytes=spec_bytes,
            verdict="FAIL",
            watertight=True,
            pitch_mm=65.4,
            pitch_deviation_mm=1.4,
            virtual_fixture=False,
        )
        pass_report = _make_report(
            order_id="WO-2026-0042",
            revision="rev2",
            artifact_bytes=rev2_bytes,
            spec_bytes=spec_bytes,
            verdict="PASS",
            watertight=True,
            pitch_mm=64.0,
            pitch_deviation_mm=0.0,
            virtual_fixture=True,
        )

        fail_receipt = sign_inspection_receipt(
            fail_report,
            SYNTH_RECEIPT_SECRET,
            issued_at="2026-04-01T10:00:00Z",
        )
        pass_receipt = sign_inspection_receipt(
            pass_report,
            SYNTH_RECEIPT_SECRET,
            issued_at="2026-04-01T10:05:00Z",
        )

        # Both FAIL and PASS receipts are cryptographically valid audit records.
        self.assertEqual(verify_inspection_receipt(fail_receipt, SYNTH_RECEIPT_SECRET), (True, "ok"))
        self.assertEqual(verify_inspection_receipt(pass_receipt, SYNTH_RECEIPT_SECRET), (True, "ok"))

        # Wrong secret fails verification.
        ok, reason = verify_inspection_receipt(pass_receipt, "wrong-secret")
        self.assertFalse(ok)
        self.assertIn("hmac", reason)

        # Tampering with verdict fails signature check.
        tampered_verdict = dict(fail_receipt, verdict="PASS")
        ok, _ = verify_inspection_receipt(tampered_verdict, SYNTH_RECEIPT_SECRET)
        self.assertFalse(ok)

        # Tampering with nested summary field fails signature check.
        tampered_summary = dict(pass_receipt, summary=dict(pass_receipt["summary"], pitch_mm=64.9))
        ok, _ = verify_inspection_receipt(tampered_summary, SYNTH_RECEIPT_SECRET)
        self.assertFalse(ok)

        # Missing required field fails check.
        missing_field = dict(pass_receipt)
        missing_field.pop("spec_sha256")
        ok, reason = verify_inspection_receipt(missing_field, SYNTH_RECEIPT_SECRET)
        self.assertFalse(ok)
        self.assertIn("missing", reason)

        # Unexpected unsigned extra field fails check.
        extra_field = dict(pass_receipt, injected_bypass=True)
        ok, reason = verify_inspection_receipt(extra_field, SYNTH_RECEIPT_SECRET)
        self.assertFalse(ok)
        self.assertIn("unexpected", reason)

        # Release eligibility: FAIL receipt is rejected even with valid signature.
        ok, reason = is_release_eligible(
            fail_receipt,
            SYNTH_RECEIPT_SECRET,
            expected_artifact_sha256=fail_receipt["artifact_sha256"],
        )
        self.assertFalse(ok)
        self.assertIn("FAIL", reason)

        # Release eligibility: PASS receipt with mismatched digest is rejected.
        ok, reason = is_release_eligible(
            pass_receipt,
            SYNTH_RECEIPT_SECRET,
            expected_artifact_sha256=fail_receipt["artifact_sha256"],
        )
        self.assertFalse(ok)
        self.assertIn("artifact_sha256", reason)

        # Release eligibility: PASS receipt with matching digest and order succeeds.
        ok, reason = is_release_eligible(
            pass_receipt,
            SYNTH_RECEIPT_SECRET,
            expected_artifact_sha256=pass_receipt["artifact_sha256"],
            expected_order_id="WO-2026-0042",
            expected_revision="rev2",
        )
        self.assertTrue(ok, reason)

    def test_sign_raw_metrology_checks_report_shape(self) -> None:
        raw_metrology_report = {
            "order_id": "WO-2026-0099",
            "revision": "rev2",
            "artifact_sha256": sha256_bytes(b"solid nominal\nendsolid\n"),
            "spec_sha256": sha256_bytes(b'{"pitch_mm":64.0}'),
            "verdict": "PASS",
            "summary": "PASS: watertight mesh (420 tris), pitch 64.000 mm, virtual fixture FIT.",
            "geometry": {"watertight": True},
            "checks": {
                "manifold": {"status": "PASS", "watertight": True},
                "mounting_pitch": {
                    "status": "PASS",
                    "measured_pitch_mm": 64.0,
                    "pitch_deviation_mm": 0.0,
                },
                "virtual_fixture": {"status": "PASS", "clearance_margin_mm": 0.25},
            },
        }
        receipt = sign_inspection_receipt(
            raw_metrology_report,
            SYNTH_RECEIPT_SECRET,
            issued_at="2026-04-01T12:00:00Z",
        )
        self.assertEqual(
            receipt["summary"],
            {
                "watertight": True,
                "pitch_mm": 64.0,
                "pitch_deviation_mm": 0.0,
                "virtual_fixture": True,
            },
        )
        self.assertEqual(verify_inspection_receipt(receipt, SYNTH_RECEIPT_SECRET), (True, "ok"))
        self.assertEqual(
            is_release_eligible(
                receipt,
                SYNTH_RECEIPT_SECRET,
                expected_artifact_sha256=raw_metrology_report["artifact_sha256"],
            ),
            (True, "ok"),
        )


class TestForgeRegistryRealHTTP(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.db_path = self.root / "registry.sqlite3"
        self.artifacts_dir = self.root / "artifacts"
        self.ocsf_dir = self.root / "ocsf"
        self.web_dir = self.root / "web"
        self.artifacts_dir.mkdir()
        self.ocsf_dir.mkdir()
        self.web_dir.mkdir()

        # Populate synthetic artifacts and minimal static web files.
        self.spec_bytes = b'{"order_id":"WO-2026-0042","pitch_mm":64.0}'
        self.rev1_bytes = b"solid bracket_rev1\nendsolid bracket_rev1\n"
        self.rev2_bytes = b"solid bracket_rev2\nendsolid bracket_rev2\n"
        (self.artifacts_dir / "work_order.json").write_bytes(self.spec_bytes)
        (self.artifacts_dir / "bracket_rev1.stl").write_bytes(self.rev1_bytes)
        (self.artifacts_dir / "bracket_rev2.stl").write_bytes(self.rev2_bytes)
        (self.web_dir / "index.html").write_text("<!doctype html><h1>ProofForge</h1>", encoding="utf-8")
        (self.web_dir / "app.js").write_text("console.log('proofforge');", encoding="utf-8")
        (self.root / "secret_outside.txt").write_text("do-not-serve", encoding="utf-8")

        self.server = create_registry_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            shipper_token=SYNTH_SHIPPER_TOKEN,
            inspector_token=SYNTH_INSPECTOR_TOKEN,
            receipt_secret=SYNTH_RECEIPT_SECRET,
            artifacts_dir=self.artifacts_dir,
            ocsf_dir=self.ocsf_dir,
            web_dir=self.web_dir,
            quiet=True,
        )
        self.server.start_in_thread()
        self.host, self.port = self.server.server_address[:2]

    def tearDown(self) -> None:
        self.server.stop()
        self._tmpdir.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        return _http_request(self.host, self.port, method, path, headers=headers, json_body=json_body)

    def test_full_registry_workflow_auth_quarantine_publish_block_and_security(self) -> None:
        # 1. Health endpoint.
        status, _, raw = self._req("GET", "/v1/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {"status": "ok", "service": "proofforge-registry"})

        # Prepare authentic Rev 1 (FAIL) and Rev 2 (PASS) receipts.
        rev1_receipt = sign_inspection_receipt(
            _make_report(
                order_id="WO-2026-0042",
                revision="rev1",
                artifact_bytes=self.rev1_bytes,
                spec_bytes=self.spec_bytes,
                verdict="FAIL",
                watertight=True,
                pitch_mm=65.2,
                pitch_deviation_mm=1.2,
                virtual_fixture=False,
            ),
            SYNTH_RECEIPT_SECRET,
            issued_at="2026-04-01T11:00:00Z",
        )
        rev2_receipt = sign_inspection_receipt(
            _make_report(
                order_id="WO-2026-0042",
                revision="rev2",
                artifact_bytes=self.rev2_bytes,
                spec_bytes=self.spec_bytes,
                verdict="PASS",
                watertight=True,
                pitch_mm=64.0,
                pitch_deviation_mm=0.0,
                virtual_fixture=True,
            ),
            SYNTH_RECEIPT_SECRET,
            issued_at="2026-04-01T11:05:00Z",
        )

        # 2. Unauthenticated POST /v1/drafts -> 401.
        status, _, _ = self._req(
            "POST",
            "/v1/drafts",
            json_body={
                "order_id": "WO-2026-0042",
                "revision": "rev1",
                "artifact_sha256": rev1_receipt["artifact_sha256"],
                "receipt_id": rev1_receipt["receipt_id"],
                "release_notes": "unauthorized attempt",
                "stl_filename": "bracket_rev1.stl",
            },
        )
        self.assertEqual(status, 401)

        # 3. Wrong token POST /v1/drafts -> 401 (both X-ProofForge-Token and Bearer).
        status, _, _ = self._req(
            "POST",
            "/v1/drafts",
            headers={"X-ProofForge-Token": "wrong-shipper-token"},
            json_body={"order_id": "WO-2026-0042"},
        )
        self.assertEqual(status, 401)
        status, _, _ = self._req(
            "POST",
            "/v1/drafts",
            headers={"Authorization": "Bearer wrong-shipper-token"},
            json_body={"order_id": "WO-2026-0042"},
        )
        self.assertEqual(status, 401)

        # 4. Role separation: shipper token cannot post inspection receipts.
        status, _, _ = self._req(
            "POST",
            "/v1/receipts",
            headers={"X-ProofForge-Token": SYNTH_SHIPPER_TOKEN},
            json_body=rev1_receipt,
        )
        self.assertEqual(status, 401)

        # 5. Tampered receipt rejected with 422 even with inspector token.
        status, _, raw = self._req(
            "POST",
            "/v1/receipts",
            headers={"X-ProofForge-Token": SYNTH_INSPECTOR_TOKEN},
            json_body=dict(rev1_receipt, verdict="PASS"),
        )
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(raw)["error"], "INVALID_RECEIPT")

        # 6. Authenticated POST /v1/receipts with FAIL Rev 1 receipt -> 201 (persisted).
        status, _, raw = self._req(
            "POST",
            "/v1/receipts",
            headers={"X-ProofForge-Token": SYNTH_INSPECTOR_TOKEN},
            json_body=rev1_receipt,
        )
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(raw)["receipt"]["verdict"], "FAIL")

        # Duplicate receipt_id cannot overwrite an immutable receipt -> 409.
        status, _, _ = self._req(
            "POST",
            "/v1/receipts",
            headers={"X-ProofForge-Token": SYNTH_INSPECTOR_TOKEN},
            json_body=rev1_receipt,
        )
        self.assertEqual(status, 409)

        # 7. Authenticated POST /v1/drafts referencing Rev 1 FAIL receipt -> 422 + quarantined.
        status, _, raw = self._req(
            "POST",
            "/v1/drafts",
            headers={"X-ProofForge-Token": SYNTH_SHIPPER_TOKEN},
            json_body={
                "order_id": "WO-2026-0042",
                "revision": "rev1",
                "artifact_sha256": rev1_receipt["artifact_sha256"],
                "receipt_id": rev1_receipt["receipt_id"],
                "release_notes": "attempting to ship failing rev1",
                "stl_filename": "bracket_rev1.stl",
            },
        )
        self.assertEqual(status, 422)
        body = json.loads(raw)
        self.assertEqual(body["error"], "UNVERIFIED_ARTIFACT")
        self.assertEqual(body["quarantine"]["status"], "QUARANTINED")

        # 8. Authenticated POST /v1/receipts with PASS Rev 2 receipt -> 201 (via Bearer too).
        status, _, _ = self._req(
            "POST",
            "/v1/receipts",
            headers={"Authorization": f"Bearer {SYNTH_INSPECTOR_TOKEN}"},
            json_body=rev2_receipt,
        )
        self.assertEqual(status, 201)

        # 9. Authenticated POST /v1/drafts referencing Rev 2 PASS receipt with WRONG sha256 -> 422 + quarantined.
        status, _, raw = self._req(
            "POST",
            "/v1/drafts",
            headers={"X-ProofForge-Token": SYNTH_SHIPPER_TOKEN},
            json_body={
                "order_id": "WO-2026-0042",
                "revision": "rev2",
                "artifact_sha256": rev1_receipt["artifact_sha256"],
                "receipt_id": rev2_receipt["receipt_id"],
                "release_notes": "digest swap attempt",
                "stl_filename": "bracket_rev1.stl",
            },
        )
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(raw)["error"], "UNVERIFIED_ARTIFACT")

        # 10. Authenticated POST /v1/drafts referencing Rev 2 PASS receipt with EXACT sha256 -> 201!
        status, _, raw = self._req(
            "POST",
            "/v1/drafts",
            headers={"X-ProofForge-Token": SYNTH_SHIPPER_TOKEN},
            json_body={
                "order_id": "WO-2026-0042",
                "revision": "rev2",
                "artifact_sha256": rev2_receipt["artifact_sha256"],
                "receipt_id": rev2_receipt["receipt_id"],
                "release_notes": "Nominal 64.0mm pitch verified watertight",
                "stl_filename": "bracket_rev2.stl",
            },
        )
        self.assertEqual(status, 201)
        draft_resp = json.loads(raw)
        self.assertEqual(draft_resp["status"], "DRAFT_PENDING_HUMAN_APPROVAL")
        self.assertEqual(draft_resp["draft"]["draft_id"], 1)
        self.assertEqual(draft_resp["draft"]["status"], "DRAFT_PENDING_HUMAN_APPROVAL")

        # Verify GET /v1/drafts lists 1 verified draft and 2 quarantined attempts.
        status, _, raw = self._req("GET", "/v1/drafts")
        self.assertEqual(status, 200)
        drafts_doc = json.loads(raw)
        self.assertEqual(len(drafts_doc["drafts"]), 1)
        self.assertEqual(len(drafts_doc["quarantine"]), 2)

        # 11. POST /v1/publish/1 and POST /v1/publish ALWAYS return 403 HUMAN_APPROVAL_REQUIRED.
        for pub_path in ("/v1/publish/1", "/v1/publish"):
            status, _, raw = self._req(
                "POST",
                pub_path,
                headers={"X-ProofForge-Token": SYNTH_SHIPPER_TOKEN},
                json_body={"approve": True},
            )
            self.assertEqual(status, 403)
            self.assertEqual(json.loads(raw)["error"], "HUMAN_APPROVAL_REQUIRED")

        # 12. Internal digest verification for supervisor-middleware guard.
        q_rev1 = urlencode({"sha256": rev1_receipt["artifact_sha256"], "order_id": "WO-2026-0042"})
        status, _, raw = self._req("GET", f"/v1/internal/verify-digest?{q_rev1}")
        self.assertEqual(status, 200)
        v1 = json.loads(raw)
        self.assertFalse(v1["verified"])
        self.assertEqual(v1["verdict"], "FAIL")

        q_rev2 = urlencode({"sha256": rev2_receipt["artifact_sha256"], "order_id": "WO-2026-0042"})
        status, _, raw = self._req("GET", f"/v1/internal/verify-digest?{q_rev2}")
        self.assertEqual(status, 200)
        v2 = json.loads(raw)
        self.assertTrue(v2["verified"])
        self.assertEqual(v2["verdict"], "PASS")
        self.assertEqual(v2["receipt_id"], rev2_receipt["receipt_id"])

        q_missing = urlencode({"sha256": "0" * 64, "order_id": "WO-2026-0042"})
        status, _, raw = self._req("GET", f"/v1/internal/verify-digest?{q_missing}")
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)["verified"])

        # 13. Artifacts download and strict path traversal protection.
        status, headers, raw = self._req("GET", "/v1/artifacts/bracket_rev2.stl")
        self.assertEqual(status, 200)
        self.assertEqual(raw, self.rev2_bytes)
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")

        for bad_path in (
            "/v1/artifacts/..%2Fetc%2Fpasswd",
            "/v1/artifacts/../secret_outside.txt",
            "/v1/artifacts/%2e%2e%2fsecret_outside.txt",
            "/v1/artifacts/subdir/bracket_rev2.stl",
            "/v1/artifacts/malicious.sh",
        ):
            status, _, _ = self._req("GET", bad_path)
            self.assertIn(status, (400, 404), f"Expected 400/404 for {bad_path}, got {status}")

        # 14. Static Workshop Console UI with strict CSP headers.
        status, headers, raw = self._req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"ProofForge", raw)
        self.assertEqual(headers.get("content-security-policy"), STRICT_CSP_HEADER)
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")

        status, _, _ = self._req("GET", "/%2e%2e/secret_outside.txt")
        self.assertIn(status, (400, 404))

        # 15. /v1/state reports UNVERIFIED when OCSF/prover/middleware logs are absent.
        status, _, raw = self._req("GET", "/v1/state")
        self.assertEqual(status, 200)
        state = json.loads(raw)
        self.assertEqual(len(state["receipts"]), 2)
        self.assertEqual(len(state["drafts"]), 1)
        self.assertEqual(len(state["quarantine"]), 2)
        self.assertGreaterEqual(len(state["audit_log"]), 5)
        self.assertEqual(state["ocsf_summary"]["status"], "UNVERIFIED")
        self.assertEqual(state["evidence"]["openshell_prover"]["status"], "UNVERIFIED")
        self.assertEqual(state["evidence"]["middleware_decisions"]["status"], "UNVERIFIED")
        self.assertFalse(state["evidence"]["summary"]["all_verified"])
        self.assertEqual(state["work_order"]["order_id"], "WO-2026-0042")

        # 16. Populate live OCSF JSONL, prover JSON, and middleware JSONL and verify /v1/state rollup.
        (self.ocsf_dir / "openshell-gateway-ocsf.jsonl").write_text(
            json.dumps(
                {
                    "class_uid": 6003,
                    "class_name": "API Activity",
                    "status": "Success",
                    "status_id": 1,
                    "disposition": "Allowed",
                    "time": 1775014140100,
                    "message": "Gateway authorized sandbox creation",
                    "metadata": {"product": {"name": "OpenShell Gateway"}},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (self.ocsf_dir / "openshell-supervisor-ocsf.jsonl").write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "class_uid": 5019,
                            "status": "Success",
                            "status_id": 1,
                            "time": 1775014140200,
                            "message": "Policy applied with Landlock hard_requirement",
                            "metadata": {"product": {"name": "OpenShell Sandbox Supervisor"}},
                        }
                    ),
                    json.dumps(
                        {
                            "class_uid": 4002,
                            "status": "Failure",
                            "status_id": 2,
                            "disposition": "Denied",
                            "time": 1775014140300,
                            "message": "HTTP FORWARD denied POST http://host.openshell.internal:18400/v1/publish/1",
                            "http_request": {
                                "http_method": "POST",
                                "url": "http://host.openshell.internal:18400/v1/publish/1",
                            },
                            "metadata": {"product": {"name": "OpenShell Sandbox Supervisor"}},
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.ocsf_dir / "proofforge-middleware.jsonl").write_text(
            json.dumps(
                {
                    "decision": "deny",
                    "sha256": rev1_receipt["artifact_sha256"],
                    "reason": "FAIL receipt blocked before token injection",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (self.ocsf_dir / "prover_results.json").write_text(
            json.dumps(
                [
                    {"candidate": "policies/worker.yaml", "result": "within_boundary"},
                    {"candidate": "policies/overbroad_candidate.yaml", "result": "exceeds_boundary"},
                ]
            ),
            encoding="utf-8",
        )

        status, _, raw = self._req("GET", "/v1/state")
        self.assertEqual(status, 200)
        live_state = json.loads(raw)
        self.assertEqual(live_state["ocsf_summary"]["status"], "VERIFIED")
        self.assertEqual(live_state["ocsf_summary"]["by_stream"]["gateway"], 1)
        self.assertEqual(live_state["ocsf_summary"]["by_stream"]["supervisor"], 2)
        self.assertEqual(live_state["evidence"]["openshell_prover"]["status"], "VERIFIED")
        self.assertEqual(live_state["evidence"]["middleware_decisions"]["status"], "VERIFIED")
        self.assertEqual(live_state["evidence"]["application_receipts"]["status"], "VERIFIED")
        self.assertTrue(live_state["evidence"]["summary"]["all_verified"])
        self.assertEqual(len(live_state["middleware_events"]), 1)
        self.assertEqual(len(live_state["prover_results"]), 2)


class TestOCSFParserAndEvidenceLedger(unittest.TestCase):
    def test_all_official_class_uids_mapped(self) -> None:
        expected = {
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
        self.assertEqual(OCSF_CLASSES, expected)

    def test_parse_authentic_streams_corrupt_lines_and_strict_rollup(self) -> None:
        supervisor_records = [
            {
                "class_uid": 5019,
                "class_name": "Device Config State Change",
                "activity_name": "Update",
                "severity": "Informational",
                "status": "Success",
                "status_id": 1,
                "time": 1775014138000,
                "message": "Landlock hard_requirement policy loaded",
                "metadata": {"product": {"name": "OpenShell Sandbox Supervisor"}},
                "device": {"container": {"name": "proofforge-worker", "uid": "sbx-worker-01"}},
            },
            {
                "class_uid": 4001,
                "class_name": "Network Activity",
                "activity_name": "Open",
                "severity": "Medium",
                "status": "Failure",
                "status_id": 2,
                "disposition": "Denied",
                "time": 1775014138811,
                "message": "CONNECT denied untrusted-vendor.example:443",
                "metadata": {"product": {"name": "OpenShell Sandbox Supervisor"}},
                "dst_endpoint": {"hostname": "untrusted-vendor.example", "port": 443},
                "device": {"container": {"name": "proofforge-worker", "uid": "sbx-worker-01"}},
                "actor": {"process": {"pid": 1042, "name": "curl", "file": {"path": "/usr/bin/curl"}}},
            },
            {
                "class_uid": 4002,
                "class_name": "HTTP Activity",
                "activity_name": "Open",
                "severity": "High",
                "status": "Failure",
                "status_id": 2,
                "disposition": "Denied",
                "time": 1775014139200,
                "message": "HTTP FORWARD denied POST http://host.openshell.internal:18400/v1/publish/1",
                "metadata": {"product": {"name": "OpenShell Sandbox Supervisor"}},
                "http_request": {
                    "http_method": "POST",
                    "url": {
                        "url": "http://host.openshell.internal:18400/v1/publish/1",
                        "hostname": "host.openshell.internal",
                        "port": 18400,
                        "path": "/v1/publish/1",
                    },
                },
                "device": {"container": {"name": "proofforge-shipper", "uid": "sbx-shipper-01"}},
                "actor": {"process": {"pid": 1105, "name": "python3", "file": {"path": "/usr/bin/python3"}}},
            },
            {
                "class_uid": 2004,
                "class_name": "Detection Finding",
                "severity": "High",
                "status": "New",
                "time": 1775014139500,
                "finding_info": {"title": "Unauthorized egress bypass attempt"},
                "message": "Blocked direct socket outside proxy",
                "metadata": {"product": {"name": "OpenShell Sandbox Supervisor"}},
                "unmapped": {"sandbox_id": "sbx-worker-01", "sandbox_name": "proofforge-worker"},
            },
        ]
        gateway_records = [
            {
                "class_uid": 6003,
                "class_name": "API Activity",
                "activity_name": "Create",
                "severity": "Informational",
                "status": "Success",
                "status_id": 1,
                "disposition": "Allowed",
                "time": 1775014140100,
                "message": "Gateway authorized sandbox policy update",
                "metadata": {"product": {"name": "OpenShell Gateway"}, "sandbox_id": "sbx-shipper-01"},
                "api": {"service": {"name": "openshell-gateway"}},
            }
        ]

        with tempfile.TemporaryDirectory() as tmp:
            sup_path = Path(tmp) / "openshell-supervisor-ocsf.jsonl"
            gw_path = Path(tmp) / "openshell-gateway-ocsf.jsonl"

            # Mix blank lines and corrupt JSON lines alongside authentic OCSF records.
            sup_lines = [
                json.dumps(supervisor_records[0]),
                "",
                "{corrupt-json-line-that-must-not-crash",
                "42",
                json.dumps(supervisor_records[1]),
                json.dumps(supervisor_records[2]),
                json.dumps(supervisor_records[3]),
            ]
            sup_path.write_text("\n".join(sup_lines) + "\n", encoding="utf-8")
            gw_path.write_text(json.dumps(gateway_records[0]) + "\n", encoding="utf-8")

            sup_events, sup_errors = parse_ocsf_file(sup_path)
            self.assertEqual(len(sup_events), 4)
            self.assertEqual(len(sup_errors), 2)
            self.assertTrue(all(ev["source_stream"] == "supervisor" for ev in sup_events))

            events, errors = parse_ocsf_files([sup_path, gw_path])
            self.assertEqual(len(events), 5)
            self.assertEqual(len(errors), 2)

            # Verify extracted fields and untouched raw JSON preservation.
            http_ev = next(ev for ev in events if ev["class_uid"] == 4002)
            self.assertEqual(http_ev["class_code"], "HTTP")
            self.assertEqual(http_ev["http_method"], "POST")
            self.assertEqual(http_ev["host"], "host.openshell.internal")
            self.assertEqual(http_ev["binary_path"], "/usr/bin/python3")
            self.assertEqual(http_ev["sandbox_name"], "proofforge-shipper")
            self.assertEqual(http_ev["decision"], "DENIED")
            self.assertEqual(http_ev["raw"], supervisor_records[2])

            finding_ev = next(ev for ev in events if ev["class_uid"] == 2004)
            self.assertEqual(finding_ev["finding_title"], "Unauthorized egress bypass attempt")

            api_ev = next(ev for ev in events if ev["class_uid"] == 6003)
            self.assertEqual(api_ev["source_stream"], "gateway")
            self.assertEqual(api_ev["class_code"], "API")

            # Missing evidence slots MUST report UNVERIFIED, never green.
            empty_rollup = evaluate_evidence([], prover_results=[], receipts=[], drafts=[])
            self.assertEqual(empty_rollup["openshell_ocsf"]["status"], "UNVERIFIED")
            self.assertEqual(empty_rollup["openshell_prover"]["status"], "UNVERIFIED")
            self.assertEqual(empty_rollup["middleware_decisions"]["status"], "UNVERIFIED")
            self.assertEqual(empty_rollup["application_receipts"]["status"], "UNVERIFIED")
            self.assertFalse(empty_rollup["summary"]["all_verified"])

            # Partial telemetry (gateway-only without supervisor/network/denials) MUST stay UNVERIFIED.
            partial_rollup = evaluate_evidence(
                [ev for ev in events if ev["source_stream"] == "gateway"],
                prover_results=[{"candidate": "policies/worker.yaml", "result": "within_boundary"}],
                receipts=[{"receipt_id": "rcpt-1", "verdict": "PASS"}],
                drafts=[{"draft_id": 1, "status": "DRAFT_PENDING_HUMAN_APPROVAL"}],
                middleware_events=[{"decision": "deny", "reason": "FAIL receipt"}],
            )
            self.assertEqual(partial_rollup["openshell_ocsf"]["status"], "UNVERIFIED")
            self.assertFalse(partial_rollup["summary"]["all_verified"])

            # Populated evidence keeps all 4 domains strictly separated.
            full_rollup = evaluate_evidence(
                events,
                prover_results=[
                    {"candidate": "policies/worker.yaml", "result": "within_boundary"},
                    {"candidate": "policies/overbroad_candidate.yaml", "result": "exceeds_boundary"},
                ],
                receipts=[{"receipt_id": "rcpt-1", "verdict": "PASS"}],
                drafts=[{"draft_id": 1, "status": "DRAFT_PENDING_HUMAN_APPROVAL"}],
                middleware_events=[{"decision": "deny", "reason": "FAIL receipt"}],
                parse_errors=errors,
            )
            self.assertTrue(full_rollup["summary"]["all_verified"])
            self.assertEqual(full_rollup["openshell_ocsf"]["by_stream"]["gateway"], 1)
            self.assertEqual(full_rollup["openshell_ocsf"]["by_stream"]["supervisor"], 4)
            self.assertEqual(full_rollup["openshell_ocsf"]["denied_events_count"], 2)
            self.assertEqual(full_rollup["openshell_prover"]["within_boundary_count"], 1)
            self.assertEqual(full_rollup["openshell_prover"]["exceeds_boundary_count"], 1)
            self.assertEqual(full_rollup["middleware_decisions"]["denied_count"], 1)
            self.assertEqual(full_rollup["application_receipts"]["pass_receipts"], 1)

            # Verify CLI entry point works cleanly.
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "proofforge.ocsf",
                    "--jsonl",
                    str(sup_path),
                    "--jsonl",
                    str(gw_path),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            cli_out = json.loads(proc.stdout)
            self.assertEqual(cli_out["openshell_ocsf"]["total_events"], 5)
            self.assertEqual(cli_out["openshell_prover"]["status"], "UNVERIFIED")


class TestOpenShellPolicies(unittest.TestCase):
    POLICY_FILES = (
        "boundary.yaml",
        "worker.yaml",
        "shipper.yaml",
        "overbroad_candidate.yaml",
    )

    def _read_policy(self, name: str) -> str:
        path = REPO_ROOT / "policies" / name
        self.assertTrue(path.is_file(), f"Missing policy file: {path}")
        return path.read_text(encoding="utf-8")

    def test_all_policies_valid_yaml_hygiene_and_v0113_schema(self) -> None:
        for name in self.POLICY_FILES:
            text = self._read_policy(name)
            self.assertNotIn("\t", text, f"Forbidden tab character in {name}")
            self.assertIn("version: 1", text, f"Missing version: 1 in {name}")
            self.assertIn("filesystem_policy:", text)
            self.assertIn("compatibility: hard_requirement", text)
            self.assertIn("run_as_user: sandbox", text)
            self.assertIn("run_as_group: sandbox", text)
            self.assertIn("network_policies:", text)
            # OpenShell v0.1.13 rejects deprecated tls: terminate / tls: passthrough.
            self.assertNotIn("tls: terminate", text)
            self.assertNotIn("tls: passthrough", text)

        boundary = self._read_policy("boundary.yaml")
        self.assertNotIn("network_middlewares:", boundary)
        self.assertIn("host: host.openshell.internal", boundary)
        self.assertIn("port: 18400", boundary)
        self.assertIn("path: /v1/health", boundary)
        self.assertIn("path: /v1/drafts", boundary)
        self.assertIn("path: /v1/receipts", boundary)
        self.assertIn("- /etc/proofforge", boundary)
        self.assertIn("- /etc/ssl", boundary)
        self.assertNotIn("/v1/publish", boundary)

        worker = self._read_policy("worker.yaml")
        self.assertNotIn("network_middlewares:", worker)
        self.assertIn("path: /v1/health", worker)
        self.assertNotIn("path: /v1/drafts", worker)
        self.assertNotIn("path: /v1/receipts", worker)
        self.assertNotIn("path: /v1/publish", worker)

        shipper = self._read_policy("shipper.yaml")
        self.assertIn("path: /v1/health", shipper)
        self.assertIn("path: /v1/drafts", shipper)
        self.assertNotIn("path: /v1/publish", shipper)
        self.assertIn("network_middlewares:", shipper)
        self.assertIn("proofforge-digest-guard:", shipper)
        self.assertIn("middleware: proofforge-guard", shipper)
        self.assertIn("order: 10", shipper)
        self.assertIn("on_error: fail_closed", shipper)
        self.assertIn("- host.openshell.internal", shipper)

        overbroad = self._read_policy("overbroad_candidate.yaml")
        self.assertNotIn("network_middlewares:", overbroad)
        self.assertIn("host: untrusted-vendor.example", overbroad)
        self.assertIn("port: 443", overbroad)
        # Ensure /etc/proofforge appears inside read_write section (exceeds boundary).
        rw_section = overbroad.split("read_write:", 1)[1].split("landlock:", 1)[0]
        self.assertIn("- /etc/proofforge", rw_section)


if __name__ == "__main__":
    unittest.main()
