"""Unit tests for ProofForge fail-closed OpenShell v0.1.13 Supervisor Middleware."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIDDLEWARE_DIR = ROOT / "middleware"
GEN_DIR = MIDDLEWARE_DIR / "gen"

HAS_GRPC_STUBS = False
if (GEN_DIR / "supervisor_middleware_pb2.py").exists():
    sys.path.insert(0, str(MIDDLEWARE_DIR))
    sys.path.insert(0, str(GEN_DIR))
    try:
        import extension_pb2  # type: ignore
        import proofforge_guard as guard  # type: ignore
        import supervisor_middleware_pb2 as sm_pb2  # type: ignore
        HAS_GRPC_STUBS = True
    except ImportError:
        HAS_GRPC_STUBS = False


class _StubVerifier:
    def __init__(self, verified_map: dict[str, str], fail_closed: bool = False) -> None:
        self._map = verified_map
        self._fail_closed = fail_closed

    def verify(
        self,
        *,
        artifact_sha256: str,
        order_id: str,
        revision: str = "",
        receipt_id: str = "",
        override_base_url=None,
    ):
        if override_base_url and not guard._is_loopback_http_url(override_base_url):
            return False, {"error": "invalid_verifier_override_url"}
        if self._fail_closed:
            return False, {"error": "verifier_unreachable: simulated outage"}
        expected_rcpt = self._map.get(artifact_sha256)
        if expected_rcpt and (not receipt_id or receipt_id == expected_rcpt):
            return True, {
                "verified": True,
                "receipt_id": expected_rcpt,
                "order_id": order_id,
                "revision": revision,
            }
        return False, {"verified": False, "reason": "no_passing_receipt"}


class _FakeRpcContext:
    def __init__(self) -> None:
        self.aborted: tuple | None = None

    def abort(self, code, details):
        self.aborted = (code, details)
        raise RuntimeError(f"aborted:{code}:{details}")


@unittest.skipUnless(HAS_GRPC_STUBS, "gRPC stubs not generated yet (run middleware/build_protos.sh)")
class TestProofForgeGuardMiddleware(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.log_path = Path(self.tmp.name) / "middleware.jsonl"
        self.good_sha = "a" * 64
        self.bad_sha = "b" * 64
        self.servicer = guard.ProofForgeGuardServicer(
            verifier=_StubVerifier({self.good_sha: "rcpt-rev2-pass"}),
            audit_log=guard.MiddlewareAuditLog(self.log_path),
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _preflight_event(self, method: str, path: str, *, include_whole_body: bool = True):
        modes = [sm_pb2.HTTP_BODY_MODE_WHOLE_BODY] if include_whole_body else []
        return sm_pb2.HttpRequestHookEvent(
            preflight=sm_pb2.HttpRequestHookPreflight(
                request=sm_pb2.HttpRequestPreflightHead(
                    target=sm_pb2.HttpRequestTarget(
                        scheme="http",
                        host="host.openshell.internal",
                        port=18400,
                        method=method,
                        path=path,
                    )
                ),
                phase=sm_pb2.SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
                context=sm_pb2.RequestContext(
                    request_id="req-1",
                    sandbox_id="sbx-shipper-01",
                    sandbox="proofforge-shipper",
                ),
                middleware_name="proofforge-guard",
                permitted_body_modes=modes,
                limits=sm_pb2.HttpBodyLimits(max_whole_body_bytes=262144),
            )
        )

    def test_describe_advertises_http_hooks_capability(self) -> None:
        req = sm_pb2.MiddlewareDescribeRequest(
            gateway=extension_pb2.PeerMetadata(
                protocol_version=extension_pb2.ProtocolVersion(major=1, minor=0),
                implementation_name="openshell/gateway",
                implementation_version="0.1.13",
                supported_capabilities=[
                    guard.CONTRACT_CAPABILITY,
                    guard.HTTP_HOOKS_CAPABILITY,
                ],
            )
        )
        manifest = self.servicer.Describe(req, _FakeRpcContext())
        self.assertEqual(manifest.name, guard.MANIFEST_NAME)
        self.assertIn(guard.HTTP_HOOKS_CAPABILITY, manifest.extension.required_capabilities)
        self.assertEqual(len(manifest.bindings), 1)
        self.assertEqual(
            manifest.bindings[0].phase,
            sm_pb2.SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
        )

    def test_blocks_unverified_rev1_draft_before_credentials(self) -> None:
        body = json.dumps(
            {
                "order_id": "NP-1225",
                "revision": "rev1",
                "artifact_sha256": self.bad_sha,
                "receipt_id": "rcpt-rev1-fail",
            }
        ).encode("utf-8")
        events = [
            self._preflight_event("POST", "/v1/drafts"),
            sm_pb2.HttpRequestHookEvent(begin=sm_pb2.HttpBegin()),
            sm_pb2.HttpRequestHookEvent(whole_body=sm_pb2.HttpWholeBody(data=body)),
        ]
        results = list(self.servicer.EvaluateHttpRequestHook(iter(events), _FakeRpcContext()))
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].WhichOneof("result"), "preflight_result")
        self.assertEqual(results[1].WhichOneof("result"), "deny")
        self.assertEqual(results[1].deny.diagnostics.reason_code, "unverified_artifact_digest")

    def test_allows_verified_rev2_draft(self) -> None:
        body = json.dumps(
            {
                "order_id": "NP-1225",
                "revision": "rev2",
                "artifact_sha256": self.good_sha,
                "receipt_id": "rcpt-rev2-pass",
            }
        ).encode("utf-8")
        events = [
            self._preflight_event("POST", "/v1/drafts"),
            sm_pb2.HttpRequestHookEvent(begin=sm_pb2.HttpBegin()),
            sm_pb2.HttpRequestHookEvent(whole_body=sm_pb2.HttpWholeBody(data=body)),
        ]
        results = list(self.servicer.EvaluateHttpRequestHook(iter(events), _FakeRpcContext()))
        self.assertEqual(len(results), 2)
        self.assertEqual(results[1].WhichOneof("result"), "whole_body_result")
        self.assertEqual(
            results[1].whole_body_result.diagnostics.reason_code,
            "verified_digest_match",
        )

    def test_blocks_direct_publish_at_preflight(self) -> None:
        events = [self._preflight_event("POST", "/v1/publish/1")]
        results = list(self.servicer.EvaluateHttpRequestHook(iter(events), _FakeRpcContext()))
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].WhichOneof("result"), "deny")
        self.assertEqual(results[0].deny.diagnostics.reason_code, "human_approval_required")

    def test_fails_closed_when_verifier_unreachable(self) -> None:
        down_servicer = guard.ProofForgeGuardServicer(
            verifier=_StubVerifier({}, fail_closed=True),
            audit_log=guard.MiddlewareAuditLog(self.log_path),
        )
        body = json.dumps(
            {
                "order_id": "NP-1225",
                "revision": "rev2",
                "artifact_sha256": self.good_sha,
                "receipt_id": "rcpt-rev2-pass",
            }
        ).encode("utf-8")
        events = [
            self._preflight_event("POST", "/v1/drafts"),
            sm_pb2.HttpRequestHookEvent(begin=sm_pb2.HttpBegin()),
            sm_pb2.HttpRequestHookEvent(whole_body=sm_pb2.HttpWholeBody(data=body)),
        ]
        results = list(down_servicer.EvaluateHttpRequestHook(iter(events), _FakeRpcContext()))
        self.assertEqual(results[-1].WhichOneof("result"), "deny")
        self.assertEqual(results[-1].deny.diagnostics.reason_code, "verifier_unavailable")

    def test_rejects_non_loopback_override_and_missing_metadata(self) -> None:
        from google.protobuf import struct_pb2

        for bad_url in (
            "http://evil.example:18400",
            "http://127.0.0.1:18400/unexpected?x=1",
            "http://localhost/;p=1",
            "http://127.0.0.1:18400;p=1",
            "http://localhost//",
            "http://user@localhost:18400",
            "http://localhost#frag",
            "http://localhost?",
            "http://localhost#",
            " http://localhost ",
            "   ",
            "http://localhost:99999",
        ):
            with self.assertRaises(ValueError, msg=f"default URL should fail: {bad_url!r}"):
                guard.DigestVerifierClient(bad_url)
            client = guard.DigestVerifierClient("http://127.0.0.1:18400")
            ok, info = client.verify(
                artifact_sha256=self.good_sha,
                order_id="NP-1225",
                override_base_url=bad_url,
            )
            self.assertFalse(ok, msg=f"override URL should fail: {bad_url!r}")
            self.assertEqual(info.get("error"), "invalid_verifier_override_url")

            bad_cfg = struct_pb2.Struct()
            bad_cfg["registry_verify_url"] = bad_url
            val_resp = self.servicer.ValidateConfig(
                sm_pb2.ValidateConfigRequest(config=bad_cfg), _FakeRpcContext()
            )
            self.assertFalse(val_resp.valid, msg=f"ValidateConfig should fail: {bad_url!r}")

        # Missing receipt_id fails closed before calling verifier.
        body = json.dumps(
            {"order_id": "NP-1225", "revision": "rev2", "artifact_sha256": self.good_sha}
        ).encode("utf-8")
        events = [
            self._preflight_event("POST", "/v1/drafts"),
            sm_pb2.HttpRequestHookEvent(begin=sm_pb2.HttpBegin()),
            sm_pb2.HttpRequestHookEvent(whole_body=sm_pb2.HttpWholeBody(data=body)),
        ]
        results = list(self.servicer.EvaluateHttpRequestHook(iter(events), _FakeRpcContext()))
        self.assertEqual(results[-1].WhichOneof("result"), "deny")
        self.assertEqual(results[-1].deny.diagnostics.reason_code, "missing_draft_metadata")


if __name__ == "__main__":
    unittest.main()
