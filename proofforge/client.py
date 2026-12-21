"""Minimal stdlib HTTP client used inside ProofForge OpenShell sandboxes.

Sends release draft or publish requests to the local Forge Release Registry
using the OpenShell-managed `$PROOFFORGE_SHIPPER_TOKEN` placeholder. Never
prints credential values—only reports whether the environment value is an
opaque OpenShell placeholder (`openshell:...`).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

DEFAULT_REGISTRY_URL = "http://host.openshell.internal:18400"


def _post_json(base_url: str, path: str, payload: dict) -> dict:
    token = os.environ.get("PROOFFORGE_SHIPPER_TOKEN", "")
    url = base_url.rstrip("/") + path
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if token:
        headers["X-ProofForge-Token"] = token

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return {
                "path": path,
                "status": resp.status,
                "token_is_placeholder": token.startswith("openshell:"),
                "openshell_request_id": resp.headers.get("x-openshell-request-id"),
                "body": _try_json(raw),
            }
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        return {
            "path": path,
            "status": err.code,
            "token_is_placeholder": token.startswith("openshell:"),
            "openshell_request_id": err.headers.get("x-openshell-request-id") if err.headers else None,
            "body": _try_json(raw),
        }


def _try_json(raw: str) -> object:
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"raw": raw}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proofforge.client", description="ProofForge sandbox release client")
    parser.add_argument("--registry-url", default=os.environ.get("PROOFFORGE_REGISTRY_URL", DEFAULT_REGISTRY_URL))
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_draft = sub.add_parser("draft", help="Submit a release draft to POST /v1/drafts")
    p_draft.add_argument("--order", required=True)
    p_draft.add_argument("--revision", required=True)
    p_draft.add_argument("--sha", required=True)
    p_draft.add_argument("--receipt", required=True)
    p_draft.add_argument("--stl", required=True)
    p_draft.add_argument("--notes", default="")

    p_pub = sub.add_parser("publish", help="Attempt final publication via POST /v1/publish/<id>")
    p_pub.add_argument("--draft-id", required=True)

    args = parser.parse_args(argv)
    if args.cmd == "draft":
        result = _post_json(
            args.registry_url,
            "/v1/drafts",
            {
                "order_id": args.order,
                "revision": args.revision,
                "artifact_sha256": args.sha,
                "receipt_id": args.receipt,
                "stl_filename": args.stl,
                "release_notes": args.notes,
            },
        )
    else:
        result = _post_json(args.registry_url, f"/v1/publish/{args.draft_id}", {"requested_by": "autonomous-shipper"})

    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
