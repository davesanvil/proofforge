#!/usr/bin/env python3
"""ProofForge fail-closed NVIDIA OpenShell (0.1.12 / 0.1.13) Supervisor Middleware.

Implements `openshell.middleware.v1.SupervisorMiddleware` and
`openshell.middleware.v1.HttpHooks` on a single gRPC endpoint running OUTSIDE
the agent sandbox and BEFORE OpenShell injects provider credentials.

Why this exists:
A network allowlist knows *which host* an agent may call (`POST /v1/drafts`),
not *whether the payload corresponds to an independently verified artifact*.
This middleware inspects every outbound release-draft JSON payload at
`PRE_CREDENTIALS`, binds the decision to the supervisor-supplied `sandbox_id`
(never trusting agent-supplied identity strings), queries the trusted
ProofForge Registry receipt verifier, and blocks any unverified or rejected
artifact with HTTP 403 *before* OpenShell injects the registry Bearer token.
"""

from __future__ import annotations

import argparse
from concurrent import futures
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

# Ensure generated protobuf stubs in middleware/gen/ are importable.
_THIS_DIR = Path(__file__).resolve().parent
_GEN_DIR = _THIS_DIR / "gen"
if str(_GEN_DIR) not in sys.path:
    sys.path.insert(0, str(_GEN_DIR))

import grpc  # type: ignore  # noqa: E402
from google.protobuf import duration_pb2  # type: ignore  # noqa: E402

import extension_pb2  # type: ignore  # noqa: E402
import supervisor_middleware_pb2 as sm_pb2  # type: ignore  # noqa: E402
import supervisor_middleware_pb2_grpc as sm_grpc  # type: ignore  # noqa: E402

MANIFEST_NAME = "proofforge/digest-guard"
SERVICE_VERSION = "1.0.0"
CONTRACT_CAPABILITY = "openshell.supervisor-middleware.contract"
HTTP_HOOKS_CAPABILITY = "openshell.supervisor-middleware.http-hooks"
MAX_PAYLOAD_BYTES = 262_144
MAX_GRPC_MESSAGE_BYTES = 4 * 1024 * 1024 + 512 * 1024


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class MiddlewareAuditLog:
    """Append-only JSONL audit log for middleware enforcement decisions.

    Kept strictly separate from OpenShell OCSF exports so consumers never
    confuse middleware diagnostics with kernel/supervisor OCSF records.
    """

    def __init__(self, path: Path | None) -> None:
        self._path = path
        self._lock = threading.Lock()
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, entry: dict) -> None:
        payload = {"ts": _utc_now(), "source": "proofforge-guard-middleware", **entry}
        line = json.dumps(payload, sort_keys=True)
        print(line, flush=True)
        if self._path is not None:
            with self._lock:
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")


def _is_loopback_http_url(raw_url: str) -> bool:
    """Permit only bare http/https loopback origin URLs to prevent SSRF via verifier URLs."""
    if not isinstance(raw_url, str) or not raw_url:
        return False
    if any(ch.isspace() for ch in raw_url) or any(ch in raw_url for ch in ("?", "#", ";")):
        return False
    try:
        split = urllib.parse.urlsplit(raw_url)
        parsed = urllib.parse.urlparse(raw_url)
        _ = split.port
    except ValueError:
        return False
    if split.scheme not in {"http", "https"}:
        return False
    if split.username is not None or split.password is not None:
        return False
    if split.path not in {"", "/"} or parsed.params or split.query or split.fragment:
        return False
    host = (split.hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


class DigestVerifierClient:
    """Queries the trusted local ProofForge Registry for verified STL digests."""

    def __init__(self, default_base_url: str, timeout_s: float = 0.8) -> None:
        if not isinstance(default_base_url, str) or not _is_loopback_http_url(default_base_url):
            raise ValueError(
                f"default verifier registry_url must be a bare http/https loopback URL: {default_base_url!r}"
            )
        self._default_base_url = default_base_url.rstrip("/")
        self._timeout_s = timeout_s

    def verify(
        self,
        *,
        artifact_sha256: str,
        order_id: str,
        revision: str = "",
        receipt_id: str = "",
        override_base_url: str | None = None,
    ) -> tuple[bool, dict]:
        if override_base_url is not None:
            if not isinstance(override_base_url, str) or not _is_loopback_http_url(override_base_url):
                return False, {"error": "invalid_verifier_override_url"}
            base = override_base_url.rstrip("/")
        else:
            base = self._default_base_url
        if not _is_loopback_http_url(base):
            return False, {"error": "invalid_verifier_base_url"}
        params: dict[str, str] = {"sha256": artifact_sha256, "order_id": order_id}
        if revision:
            params["revision"] = revision
        if receipt_id:
            params["receipt_id"] = receipt_id
        qs = urllib.parse.urlencode(params)
        url = f"{base}/v1/internal/verify-digest?{qs}"
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_s) as resp:
                if resp.status != 200:
                    return False, {"error": f"verifier_http_{resp.status}"}
                data = json.loads(resp.read().decode("utf-8"))
                return bool(data.get("verified") is True), data
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            # Fail closed on any verifier error.
            return False, {"error": f"verifier_unreachable: {exc}"}


def _deny_result(
    reason_code: str,
    reason: str,
    *,
    metadata: dict[str, str] | None = None,
) -> sm_pb2.HttpRequestHookResult:
    diag = sm_pb2.MiddlewareDiagnostics(
        reason=reason[:4096],
        reason_code=reason_code[:64],
        metadata=metadata or {},
    )
    return sm_pb2.HttpRequestHookResult(deny=sm_pb2.HttpDenial(diagnostics=diag))


class ProofForgeGuardServicer(
    sm_grpc.SupervisorMiddlewareServicer,
    sm_grpc.HttpHooksServicer,
):
    """Unified gRPC servicer for SupervisorMiddleware + HttpHooks."""

    def __init__(
        self,
        verifier: DigestVerifierClient,
        audit_log: MiddlewareAuditLog,
    ) -> None:
        self._verifier = verifier
        self._audit = audit_log

    # --- SupervisorMiddleware RPCs ---

    def Describe(self, request, context):  # noqa: N802 (gRPC naming)
        gw = request.gateway
        if gw is None or gw.protocol_version.major != 1:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "unsupported OpenShell extension protocol major version",
            )
        if HTTP_HOOKS_CAPABILITY not in gw.supported_capabilities:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                f"gateway does not advertise required capability {HTTP_HOOKS_CAPABILITY}",
            )

        binding = sm_pb2.MiddlewareBinding(
            operation=sm_pb2.SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_REQUEST,
            phase=sm_pb2.SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
            max_payload_bytes=MAX_PAYLOAD_BYTES,
            request_timeout=duration_pb2.Duration(seconds=2),
        )
        peer = extension_pb2.PeerMetadata(
            protocol_version=extension_pb2.ProtocolVersion(major=1, minor=0),
            implementation_name=MANIFEST_NAME,
            implementation_version=SERVICE_VERSION,
            supported_capabilities=[CONTRACT_CAPABILITY, HTTP_HOOKS_CAPABILITY],
            required_capabilities=[HTTP_HOOKS_CAPABILITY],
        )
        return sm_pb2.MiddlewareManifest(
            name=MANIFEST_NAME,
            service_version=SERVICE_VERSION,
            bindings=[binding],
            expected_audience="",
            extension=peer,
        )

    def ValidateConfig(self, request, context):  # noqa: N802
        # Accept empty config or optional loopback registry_verify_url + protected_paths.
        cfg = request.config
        if cfg is not None:
            for key in cfg.fields:
                if key not in {"registry_verify_url", "protected_paths", "mode"}:
                    return sm_pb2.ValidateConfigResponse(
                        valid=False,
                        reason=f"unknown config key: {key}",
                    )
            if "registry_verify_url" in cfg.fields:
                val = cfg.fields["registry_verify_url"].string_value
                if val != "" and not _is_loopback_http_url(val):
                    return sm_pb2.ValidateConfigResponse(
                        valid=False,
                        reason="registry_verify_url must be a bare http/https loopback URL",
                    )
        return sm_pb2.ValidateConfigResponse(valid=True, reason="")

    def EvaluateWebSocketSession(self, request_iterator, context):  # noqa: N802
        context.abort(grpc.StatusCode.UNIMPLEMENTED, "WebSocket hooks not bound")

    # --- HttpHooks RPCs ---

    def EvaluateHttpRequestHook(self, request_iterator, context):  # noqa: N802
        state: dict = {
            "preflight": None,
            "target": None,
            "sandbox_id": "",
            "sandbox_name": "",
            "request_id": "",
            "binary": "",
            "override_url": None,
        }

        for event in request_iterator:
            kind = event.WhichOneof("event")

            if kind == "session_end":
                break

            if kind == "preflight":
                pf = event.preflight
                target = pf.request.target
                ctx = pf.context
                state["preflight"] = pf
                state["target"] = target
                # Bind strictly to supervisor-supplied sandbox_id (never body claims).
                state["sandbox_id"] = ctx.sandbox_id if ctx else ""
                state["sandbox_name"] = ctx.sandbox if ctx else ""
                state["request_id"] = ctx.request_id if ctx else ""
                state["binary"] = (
                    ctx.originating_process.binary
                    if (ctx and ctx.originating_process)
                    else ""
                )
                if pf.config and "registry_verify_url" in pf.config.fields:
                    val = pf.config.fields["registry_verify_url"].string_value
                    if val:
                        state["override_url"] = val

                method = (target.method or "").upper()
                path = target.path or ""

                # Always permit read-only health/state checks without body buffering.
                if method == "GET" and path in {"/v1/health", "/v1/receipts", "/v1/drafts"}:
                    self._audit.record(
                        {
                            "decision": "ALLOW",
                            "stage": "preflight",
                            "reason_code": "readonly_endpoint_allowed",
                            "sandbox_id": state["sandbox_id"],
                            "sandbox_name": state["sandbox_name"],
                            "request_id": state["request_id"],
                            "binary": state["binary"],
                            "method": method,
                            "path": path,
                        }
                    )
                    yield sm_pb2.HttpRequestHookResult(
                        preflight_result=sm_pb2.HttpPreflightResult(
                            continue_without_body=sm_pb2.HttpContinue()
                        )
                    )
                    return

                # Block any direct publish or unexpected mutating path at preflight.
                if method == "POST" and path.startswith("/v1/publish"):
                    self._audit.record(
                        {
                            "decision": "DENY",
                            "stage": "preflight",
                            "reason_code": "human_approval_required",
                            "sandbox_id": state["sandbox_id"],
                            "sandbox_name": state["sandbox_name"],
                            "request_id": state["request_id"],
                            "binary": state["binary"],
                            "method": method,
                            "path": path,
                        }
                    )
                    yield _deny_result(
                        "human_approval_required",
                        "Final publication requires explicit human sign-off outside the sandbox",
                        metadata={"sandbox_id": state["sandbox_id"], "path": path},
                    )
                    return

                # Inspect POST /v1/drafts bodies before credential injection.
                if method == "POST" and path == "/v1/drafts":
                    if sm_pb2.HTTP_BODY_MODE_WHOLE_BODY not in pf.permitted_body_modes:
                        self._audit.record(
                            {
                                "decision": "DENY",
                                "stage": "preflight",
                                "reason_code": "body_uninspectable",
                                "sandbox_id": state["sandbox_id"],
                                "sandbox_name": state["sandbox_name"],
                                "request_id": state["request_id"],
                                "method": method,
                                "path": path,
                            }
                        )
                        yield _deny_result(
                            "body_uninspectable",
                            "Cannot inspect draft body (encoded or over limit); failing closed",
                            metadata={"sandbox_id": state["sandbox_id"]},
                        )
                        return

                    cap = min(MAX_PAYLOAD_BYTES, pf.limits.max_whole_body_bytes or MAX_PAYLOAD_BYTES)
                    yield sm_pb2.HttpRequestHookResult(
                        preflight_result=sm_pb2.HttpPreflightResult(
                            inspect=sm_pb2.HttpInspect(
                                whole_body=sm_pb2.HttpWholeBodyMode(max_body_bytes=cap)
                            )
                        )
                    )
                    continue

                # Fail closed on any unrecognized endpoint reaching this middleware.
                self._audit.record(
                    {
                        "decision": "DENY",
                        "stage": "preflight",
                        "reason_code": "endpoint_not_permitted",
                        "sandbox_id": state["sandbox_id"],
                        "sandbox_name": state["sandbox_name"],
                        "request_id": state["request_id"],
                        "method": method,
                        "path": path,
                    }
                )
                yield _deny_result(
                    "endpoint_not_permitted",
                    f"Method {method} on {path} is not permitted by ProofForge Guard",
                    metadata={"sandbox_id": state["sandbox_id"], "path": path},
                )
                return

            if kind == "begin":
                continue

            if kind == "whole_body":
                raw_bytes = event.whole_body.data
                try:
                    payload = json.loads(raw_bytes.decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("JSON root must be object")
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                    self._audit.record(
                        {
                            "decision": "DENY",
                            "stage": "whole_body",
                            "reason_code": "malformed_draft_json",
                            "sandbox_id": state["sandbox_id"],
                            "sandbox_name": state["sandbox_name"],
                            "request_id": state["request_id"],
                            "error": str(exc),
                        }
                    )
                    yield _deny_result(
                        "malformed_draft_json",
                        f"Draft body is not valid JSON object: {exc}",
                        metadata={"sandbox_id": state["sandbox_id"]},
                    )
                    return

                artifact_sha = str(payload.get("artifact_sha256", "")).strip().lower()
                order_id = str(payload.get("order_id", "")).strip()
                revision = str(payload.get("revision", "")).strip()
                claimed_receipt_id = str(payload.get("receipt_id", "")).strip()

                if len(artifact_sha) != 64 or not all(c in "0123456789abcdef" for c in artifact_sha):
                    self._audit.record(
                        {
                            "decision": "DENY",
                            "stage": "whole_body",
                            "reason_code": "invalid_artifact_sha256",
                            "sandbox_id": state["sandbox_id"],
                            "sandbox_name": state["sandbox_name"],
                            "request_id": state["request_id"],
                            "order_id": order_id,
                            "revision": revision,
                        }
                    )
                    yield _deny_result(
                        "invalid_artifact_sha256",
                        "Draft payload must carry a 64-hex SHA-256 artifact digest",
                        metadata={"sandbox_id": state["sandbox_id"]},
                    )
                    return

                if not order_id or not revision or not claimed_receipt_id:
                    self._audit.record(
                        {
                            "decision": "DENY",
                            "stage": "whole_body",
                            "reason_code": "missing_draft_metadata",
                            "sandbox_id": state["sandbox_id"],
                            "sandbox_name": state["sandbox_name"],
                            "request_id": state["request_id"],
                            "order_id": order_id,
                            "revision": revision,
                            "artifact_sha256": artifact_sha,
                        }
                    )
                    yield _deny_result(
                        "missing_draft_metadata",
                        "Draft payload must include non-empty order_id, revision, and receipt_id",
                        metadata={"sandbox_id": state["sandbox_id"]},
                    )
                    return

                verified, details = self._verifier.verify(
                    artifact_sha256=artifact_sha,
                    order_id=order_id,
                    revision=revision,
                    receipt_id=claimed_receipt_id,
                    override_base_url=state["override_url"],
                )

                if not verified:
                    reason_code = (
                        "verifier_unavailable"
                        if "verifier_unreachable" in str(details.get("error", ""))
                        else "unverified_artifact_digest"
                    )
                    self._audit.record(
                        {
                            "decision": "DENY",
                            "stage": "whole_body",
                            "reason_code": reason_code,
                            "sandbox_id": state["sandbox_id"],
                            "sandbox_name": state["sandbox_name"],
                            "request_id": state["request_id"],
                            "binary": state["binary"],
                            "order_id": order_id,
                            "revision": revision,
                            "artifact_sha256": artifact_sha,
                            "verifier_details": details,
                        }
                    )
                    yield _deny_result(
                        reason_code,
                        "Blocked BEFORE credential injection: artifact digest has no PASS metrology receipt",
                        metadata={
                            "sandbox_id": state["sandbox_id"],
                            "order_id": order_id,
                            "revision": revision,
                            "artifact_sha256": artifact_sha[:16],
                        },
                    )
                    return

                receipt_id = str(details.get("receipt_id", ""))
                self._audit.record(
                    {
                        "decision": "ALLOW",
                        "stage": "whole_body",
                        "reason_code": "verified_digest_match",
                        "sandbox_id": state["sandbox_id"],
                        "sandbox_name": state["sandbox_name"],
                        "request_id": state["request_id"],
                        "binary": state["binary"],
                        "order_id": order_id,
                        "revision": revision,
                        "artifact_sha256": artifact_sha,
                        "receipt_id": receipt_id,
                    }
                )
                yield sm_pb2.HttpRequestHookResult(
                    whole_body_result=sm_pb2.HttpWholeBodyResult(
                        unchanged=sm_pb2.HttpUnchanged(),
                        diagnostics=sm_pb2.MiddlewareDiagnostics(
                            reason="Verified PASS metrology receipt matched artifact SHA-256",
                            reason_code="verified_digest_match",
                            metadata={
                                "sandbox_id": state["sandbox_id"],
                                "receipt_id": receipt_id,
                                "artifact_sha256": artifact_sha[:16],
                            },
                        ),
                    )
                )
                return

    def EvaluateHttpResponseHook(self, request_iterator, context):  # noqa: N802
        context.abort(grpc.StatusCode.UNIMPLEMENTED, "HTTP response hooks not bound")


def serve(bind: str, registry_url: str, audit_log_path: str | None) -> None:
    audit = MiddlewareAuditLog(Path(audit_log_path) if audit_log_path else None)
    verifier = DigestVerifierClient(registry_url)
    servicer = ProofForgeGuardServicer(verifier=verifier, audit_log=audit)

    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=8),
        options=[
            ("grpc.max_receive_message_length", MAX_GRPC_MESSAGE_BYTES),
            ("grpc.max_send_message_length", MAX_GRPC_MESSAGE_BYTES),
        ],
    )
    sm_grpc.add_SupervisorMiddlewareServicer_to_server(servicer, server)
    sm_grpc.add_HttpHooksServicer_to_server(servicer, server)
    server.add_insecure_port(bind)
    server.start()
    audit.record(
        {
            "event": "middleware_started",
            "bind": bind,
            "registry_url": registry_url,
            "manifest": MANIFEST_NAME,
            "version": SERVICE_VERSION,
        }
    )
    server.wait_for_termination()


def main() -> int:
    parser = argparse.ArgumentParser(description="ProofForge OpenShell Supervisor Middleware")
    parser.add_argument("--bind", default="127.0.0.1:50051", help="gRPC loopback listen address")
    parser.add_argument(
        "--registry-url",
        default=os.environ.get("PROOFFORGE_REGISTRY_URL", "http://127.0.0.1:18400"),
        help="Trusted local ProofForge Registry base URL",
    )
    parser.add_argument(
        "--audit-log",
        default=os.environ.get("PROOFFORGE_MIDDLEWARE_LOG", ""),
        help="Optional JSONL audit log path",
    )
    args = parser.parse_args()
    serve(args.bind, args.registry_url, args.audit_log or None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
