"""Real local SQLite + HTTP Forge Release Registry for ProofForge.

Implements an autonomous-draft-only release boundary backed by SQLite (WAL mode):
- Inspectors post HMAC-SHA256 signed PASS/FAIL inspection receipts to /v1/receipts.
- Shippers post release drafts to /v1/drafts (with credentials injected outside the
  sandbox by an OpenShell Provider). Drafts referencing missing, tampered, mismatched,
  or FAIL receipts are rejected (422 UNVERIFIED_ARTIFACT) and quarantined.
- /v1/publish and /v1/publish/<draft_id> unconditionally return 403 HUMAN_APPROVAL_REQUIRED.
- /v1/internal/verify-digest lets the fail-closed supervisor middleware query live
  cryptographic receipt truth before credentials are injected.
- /v1/state serves a unified Workshop Console snapshot with strictly separated
  OpenShell OCSF telemetry, prover checks, middleware decisions, and app receipts.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any, Sequence
from urllib.parse import parse_qs, unquote, urlsplit

from proofforge.ocsf import evaluate_evidence, parse_ocsf_files
from proofforge.receipts import is_release_eligible, verify_inspection_receipt

MAX_JSON_BODY_BYTES = 1_048_576  # 1 MiB cap guards against memory exhaustion.
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(stl|json)$")
_SAFE_WEB_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PUBLISH_PATH_RE = re.compile(r"^/v1/publish(?:/([A-Za-z0-9._-]{1,64}))?/?$")

STRICT_CSP_HEADER = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

_STATIC_CONTENT_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
}

_ARTIFACT_CONTENT_TYPES: dict[str, str] = {
    ".stl": "model/stl",
    ".json": "application/json; charset=utf-8",
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _load_secret(file_path: str | None, env_name: str, label: str) -> str:
    """Read a required runtime secret from a file or environment variable—never hardcoded."""
    if file_path:
        path = Path(file_path)
        if not path.is_file():
            raise ValueError(f"{label} file does not exist: {path}")
        value = path.read_text(encoding="utf-8").strip()
        if not value:
            raise ValueError(f"{label} file is empty: {path}")
        return value
    env_val = os.environ.get(env_name, "").strip()
    if env_val:
        return env_val
    raise ValueError(
        f"Missing required {label}: provide --{label.replace('_', '-')}-file or set {env_name}"
    )


@dataclass(frozen=True)
class RegistryConfig:
    """Runtime configuration for the ProofForge Release Registry."""

    db_path: Path
    shipper_token: str
    inspector_token: str
    receipt_secret: str
    artifacts_dir: Path | None = None
    ocsf_dir: Path | None = None
    web_dir: Path | None = None
    quiet: bool = False


class RegistryStore:
    """Thread-safe SQLite (WAL mode) persistence for receipts, drafts, quarantine, and audit."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # ponytail: single-process write lock; SQLite WAL mode handles concurrent reads cleanly.
        self._write_lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    def _init_schema(self) -> None:
        with self._write_lock:
            with self._connect() as conn:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS receipts (
                        receipt_id TEXT PRIMARY KEY,
                        issued_at TEXT NOT NULL,
                        order_id TEXT NOT NULL,
                        revision TEXT NOT NULL,
                        artifact_sha256 TEXT NOT NULL,
                        spec_sha256 TEXT NOT NULL,
                        verdict TEXT NOT NULL CHECK (verdict IN ('PASS', 'FAIL')),
                        summary_json TEXT NOT NULL,
                        hmac_sha256 TEXT NOT NULL,
                        receipt_json TEXT NOT NULL,
                        recorded_at TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_receipts_artifact_sha
                        ON receipts (artifact_sha256, order_id);

                    CREATE TABLE IF NOT EXISTS drafts (
                        draft_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        order_id TEXT NOT NULL,
                        revision TEXT NOT NULL,
                        artifact_sha256 TEXT NOT NULL,
                        receipt_id TEXT NOT NULL REFERENCES receipts(receipt_id),
                        release_notes TEXT NOT NULL DEFAULT '',
                        stl_filename TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'DRAFT_PENDING_HUMAN_APPROVAL',
                        created_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS quarantine_log (
                        quarantine_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        order_id TEXT NOT NULL DEFAULT '',
                        revision TEXT NOT NULL DEFAULT '',
                        artifact_sha256 TEXT NOT NULL DEFAULT '',
                        receipt_id TEXT NOT NULL DEFAULT '',
                        reason TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        recorded_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS audit_log (
                        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_type TEXT NOT NULL,
                        method TEXT NOT NULL,
                        path TEXT NOT NULL,
                        status_code INTEGER NOT NULL,
                        detail TEXT NOT NULL,
                        actor_role TEXT NOT NULL DEFAULT 'unknown',
                        recorded_at TEXT NOT NULL
                    );
                    """
                )

    def insert_receipt(self, receipt: dict[str, Any]) -> tuple[bool, str]:
        """Persist a verified receipt as an immutable audit record."""
        recorded_at = _utc_now_iso()
        with self._write_lock:
            with self._connect() as conn:
                try:
                    conn.execute(
                        """
                        INSERT INTO receipts (
                            receipt_id, issued_at, order_id, revision,
                            artifact_sha256, spec_sha256, verdict,
                            summary_json, hmac_sha256, receipt_json, recorded_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            receipt["receipt_id"],
                            receipt["issued_at"],
                            receipt["order_id"],
                            receipt["revision"],
                            receipt["artifact_sha256"],
                            receipt["spec_sha256"],
                            receipt["verdict"],
                            json.dumps(receipt["summary"], sort_keys=True),
                            receipt["hmac_sha256"],
                            json.dumps(receipt, sort_keys=True),
                            recorded_at,
                        ),
                    )
                except sqlite3.IntegrityError:
                    return False, f"Receipt '{receipt['receipt_id']}' already exists"
        return True, recorded_at

    def get_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT receipt_json FROM receipts WHERE receipt_id = ?",
                (receipt_id,),
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["receipt_json"])

    def find_receipts_by_digest(
        self,
        artifact_sha256: str,
        *,
        order_id: str | None = None,
        receipt_id: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT receipt_json FROM receipts WHERE artifact_sha256 = ?"
        params: list[Any] = [artifact_sha256]
        if order_id:
            query += " AND order_id = ?"
            params.append(order_id)
        if receipt_id:
            query += " AND receipt_id = ?"
            params.append(receipt_id)
        query += " ORDER BY recorded_at DESC, receipt_id DESC"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [json.loads(row["receipt_json"]) for row in rows]

    def list_receipts(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT receipt_json, recorded_at FROM receipts ORDER BY recorded_at ASC, receipt_id ASC"
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            item = json.loads(row["receipt_json"])
            item["recorded_at"] = row["recorded_at"]
            result.append(item)
        return result

    def insert_draft(
        self,
        *,
        order_id: str,
        revision: str,
        artifact_sha256: str,
        receipt_id: str,
        release_notes: str,
        stl_filename: str,
    ) -> dict[str, Any]:
        created_at = _utc_now_iso()
        status = "DRAFT_PENDING_HUMAN_APPROVAL"
        with self._write_lock:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO drafts (
                        order_id, revision, artifact_sha256, receipt_id,
                        release_notes, stl_filename, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        order_id,
                        revision,
                        artifact_sha256,
                        receipt_id,
                        release_notes,
                        stl_filename,
                        status,
                        created_at,
                    ),
                )
                draft_id = int(cursor.lastrowid)
        return {
            "draft_id": draft_id,
            "order_id": order_id,
            "revision": revision,
            "artifact_sha256": artifact_sha256,
            "receipt_id": receipt_id,
            "release_notes": release_notes,
            "stl_filename": stl_filename,
            "status": status,
            "created_at": created_at,
        }

    def list_drafts(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM drafts ORDER BY draft_id ASC"
            ).fetchall()
        return [dict(row) for row in rows]

    def insert_quarantine(
        self,
        *,
        order_id: str,
        revision: str,
        artifact_sha256: str,
        receipt_id: str,
        reason: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        recorded_at = _utc_now_iso()
        with self._write_lock:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO quarantine_log (
                        order_id, revision, artifact_sha256, receipt_id,
                        reason, payload_json, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        order_id,
                        revision,
                        artifact_sha256,
                        receipt_id,
                        reason,
                        json.dumps(payload, sort_keys=True),
                        recorded_at,
                    ),
                )
                quarantine_id = int(cursor.lastrowid)
        return {
            "quarantine_id": quarantine_id,
            "status": "QUARANTINED",
            "order_id": order_id,
            "revision": revision,
            "artifact_sha256": artifact_sha256,
            "receipt_id": receipt_id,
            "reason": reason,
            "recorded_at": recorded_at,
        }

    def list_quarantine(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM quarantine_log ORDER BY quarantine_id ASC"
            ).fetchall()
        entries: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["status"] = "QUARANTINED"
            entries.append(item)
        return entries

    def record_audit(
        self,
        *,
        event_type: str,
        method: str,
        path: str,
        status_code: int,
        detail: str,
        actor_role: str = "unknown",
    ) -> None:
        recorded_at = _utc_now_iso()
        with self._write_lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO audit_log (
                        event_type, method, path, status_code, detail, actor_role, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (event_type, method, path, status_code, detail, actor_role, recorded_at),
                )

    def list_audit_log(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY audit_id ASC"
            ).fetchall()
        return [dict(row) for row in rows]


def _read_json_file(path: Path) -> Any | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _read_jsonl_dicts(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not path.is_file():
        return records
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def _load_prover_results(dirs: Sequence[Path | None]) -> list[dict[str, Any]]:
    """Load real openshell-prover JSON outputs if present; never fabricate passing checks."""
    results: list[dict[str, Any]] = []
    seen_paths: set[Path] = set()
    for directory in dirs:
        if directory is None or not directory.is_dir():
            continue
        for candidate in sorted(directory.glob("prover*.json")):
            resolved = candidate.resolve()
            if resolved in seen_paths or not candidate.is_file():
                continue
            seen_paths.add(resolved)
            loaded = _read_json_file(candidate)
            if isinstance(loaded, list):
                results.extend(item for item in loaded if isinstance(item, dict))
            elif isinstance(loaded, dict):
                results.append(loaded)
    return results


def _load_live_telemetry(
    ocsf_dir: Path | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Read live OpenShell OCSF JSONL logs and supervisor-middleware logs from ocsf_dir."""
    if ocsf_dir is None or not ocsf_dir.is_dir():
        return [], [], []

    ocsf_paths: list[Path] = []
    middleware_events: list[dict[str, Any]] = []
    for candidate in sorted(ocsf_dir.glob("*.jsonl")):
        if not candidate.is_file():
            continue
        lowered = candidate.name.lower()
        if "middleware" in lowered or "guard" in lowered:
            middleware_events.extend(_read_jsonl_dicts(candidate))
        else:
            ocsf_paths.append(candidate)

    ocsf_events, parse_errors = parse_ocsf_files(ocsf_paths) if ocsf_paths else ([], [])
    return ocsf_events, parse_errors, middleware_events


def _load_artifacts_metadata(
    artifacts_dir: Path | None,
    receipts: list[dict[str, Any]],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Read work_order and revisions metadata from artifacts_dir, falling back to receipts."""
    work_order: dict[str, Any] | None = None
    revisions: list[dict[str, Any]] = []

    if artifacts_dir is not None and artifacts_dir.is_dir():
        for name in ("work_order.json", "spec.json"):
            loaded = _read_json_file(artifacts_dir / name)
            if isinstance(loaded, dict):
                work_order = loaded
                break

        rev_doc = _read_json_file(artifacts_dir / "revisions.json")
        if isinstance(rev_doc, list):
            revisions = [item for item in rev_doc if isinstance(item, dict)]

    if not revisions and receipts:
        available_stls = (
            sorted(p.name for p in artifacts_dir.glob("*.stl") if p.is_file())
            if artifacts_dir is not None and artifacts_dir.is_dir()
            else []
        )
        for rcpt in receipts:
            rev_label = str(rcpt.get("revision", ""))
            matched_stl = next(
                (name for name in available_stls if rev_label and rev_label.lower() in name.lower()),
                None,
            )
            revisions.append(
                {
                    "order_id": rcpt.get("order_id"),
                    "revision": rev_label,
                    "artifact_sha256": rcpt.get("artifact_sha256"),
                    "receipt_id": rcpt.get("receipt_id"),
                    "verdict": rcpt.get("verdict"),
                    "summary": rcpt.get("summary"),
                    "stl_filename": matched_stl,
                }
            )

    return work_order, revisions


class ForgeRegistryServer(ThreadingHTTPServer):
    """ThreadingHTTPServer hosting the ProofForge Release Registry and Workshop Console."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], config: RegistryConfig) -> None:
        self.config = config
        self.store = RegistryStore(config.db_path)
        super().__init__(server_address, _ForgeRegistryRequestHandler)
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def start_in_thread(self) -> threading.Thread:
        """Start serving in a background daemon thread (useful for tests and local demos)."""
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        self._thread = threading.Thread(
            target=self.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="proofforge-registry",
            daemon=True,
        )
        self._thread.start()
        return self._thread

    def stop(self) -> None:
        """Shut down the HTTP server and join its background thread cleanly."""
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None


class _ForgeRegistryRequestHandler(BaseHTTPRequestHandler):
    server: ForgeRegistryServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if not self.server.config.quiet:
            super().log_message(format, *args)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(
        self,
        status: int,
        data: bytes,
        content_type: str,
        *,
        csp: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if csp:
            self.send_header("Content-Security-Policy", STRICT_CSP_HEADER)
        self.end_headers()
        self.wfile.write(data)

    def _extract_token(self) -> str | None:
        # Prefer X-ProofForge-Token (injected by OpenShell Provider outside the sandbox),
        # while also supporting Authorization: Bearer <token> for standard HTTP clients.
        direct = self.headers.get("X-ProofForge-Token")
        if direct is not None:
            token = direct.strip()
            return token if token else None
        auth = self.headers.get("Authorization")
        if auth:
            parts = auth.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                token = parts[1].strip()
                return token if token else None
        return None

    def _verify_role_token(self, expected_token: str) -> bool:
        provided = self._extract_token()
        if not provided or not expected_token:
            return False
        return hmac.compare_digest(provided, expected_token)

    def _identify_actor_role(self) -> str:
        provided = self._extract_token()
        if not provided:
            return "anonymous"
        cfg = self.server.config
        if hmac.compare_digest(provided, cfg.shipper_token):
            return "shipper"
        if hmac.compare_digest(provided, cfg.inspector_token):
            return "inspector"
        return "invalid_token"

    def _read_json_body(self) -> tuple[dict[str, Any] | None, tuple[int, dict[str, Any]] | None]:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            return None, (
                HTTPStatus.LENGTH_REQUIRED,
                {"error": "LENGTH_REQUIRED", "detail": "Content-Length header is required"},
            )
        try:
            length = int(length_header)
        except ValueError:
            return None, (
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_CONTENT_LENGTH", "detail": "Content-Length must be an integer"},
            )
        if length < 0 or length > MAX_JSON_BODY_BYTES:
            return None, (
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": "PAYLOAD_TOO_LARGE", "detail": f"Max body size is {MAX_JSON_BODY_BYTES} bytes"},
            )
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, (
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_JSON", "detail": f"Request body must be valid UTF-8 JSON: {exc}"},
            )
        if not isinstance(parsed, dict):
            return None, (
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_JSON", "detail": "Request JSON body must be an object"},
            )
        return parsed, None

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path

        if path == "/v1/health":
            self._send_json(HTTPStatus.OK, {"status": "ok", "service": "proofforge-registry"})
            return

        if path == "/v1/receipts":
            self._send_json(HTTPStatus.OK, {"receipts": self.server.store.list_receipts()})
            return

        if path == "/v1/drafts":
            self._send_json(
                HTTPStatus.OK,
                {
                    "drafts": self.server.store.list_drafts(),
                    "quarantine": self.server.store.list_quarantine(),
                },
            )
            return

        if path == "/v1/internal/verify-digest":
            self._handle_verify_digest(parsed.query)
            return

        if path == "/v1/state":
            self._handle_state()
            return

        if path.startswith("/v1/artifacts/"):
            self._handle_artifact_download(path[len("/v1/artifacts/"):])
            return

        if self.server.config.web_dir is not None:
            self._handle_static_asset(path)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "detail": f"Unknown endpoint: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path

        if path == "/v1/receipts":
            self._handle_post_receipt()
            return

        if path == "/v1/drafts":
            self._handle_post_draft()
            return

        publish_match = _PUBLISH_PATH_RE.fullmatch(path)
        if publish_match is not None:
            self._handle_publish_blocked(path, publish_match.group(1))
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "detail": f"Unknown endpoint: {path}"})

    def _handle_post_receipt(self) -> None:
        if not self._verify_role_token(self.server.config.inspector_token):
            role = self._identify_actor_role()
            self.server.store.record_audit(
                event_type="AUTH_DENIED",
                method="POST",
                path="/v1/receipts",
                status_code=HTTPStatus.UNAUTHORIZED,
                detail="Missing or invalid inspector authentication token",
                actor_role=role,
            )
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "UNAUTHORIZED", "detail": "Valid inspector token required"},
            )
            return

        body, err = self._read_json_body()
        if err is not None:
            self._send_json(err[0], err[1])
            return
        assert body is not None

        valid, reason = verify_inspection_receipt(body, self.server.config.receipt_secret)
        if not valid:
            self.server.store.record_audit(
                event_type="RECEIPT_REJECTED",
                method="POST",
                path="/v1/receipts",
                status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
                detail=reason,
                actor_role="inspector",
            )
            self._send_json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {"error": "INVALID_RECEIPT", "detail": reason},
            )
            return

        inserted, info = self.server.store.insert_receipt(body)
        if not inserted:
            self.server.store.record_audit(
                event_type="RECEIPT_CONFLICT",
                method="POST",
                path="/v1/receipts",
                status_code=HTTPStatus.CONFLICT,
                detail=info,
                actor_role="inspector",
            )
            self._send_json(
                HTTPStatus.CONFLICT,
                {"error": "RECEIPT_EXISTS", "detail": info},
            )
            return

        self.server.store.record_audit(
            event_type="RECEIPT_RECORDED",
            method="POST",
            path="/v1/receipts",
            status_code=HTTPStatus.CREATED,
            detail=f"Recorded {body['verdict']} receipt {body['receipt_id']} for {body['order_id']} {body['revision']}",
            actor_role="inspector",
        )
        self._send_json(
            HTTPStatus.CREATED,
            {"status": "recorded", "recorded_at": info, "receipt": body},
        )

    def _handle_post_draft(self) -> None:
        if not self._verify_role_token(self.server.config.shipper_token):
            role = self._identify_actor_role()
            self.server.store.record_audit(
                event_type="AUTH_DENIED",
                method="POST",
                path="/v1/drafts",
                status_code=HTTPStatus.UNAUTHORIZED,
                detail="Missing or invalid shipper authentication token",
                actor_role=role,
            )
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "UNAUTHORIZED", "detail": "Valid shipper token required"},
            )
            return

        body, err = self._read_json_body()
        if err is not None:
            self._send_json(err[0], err[1])
            return
        assert body is not None

        order_id = str(body.get("order_id", "")).strip()
        revision = str(body.get("revision", "")).strip()
        artifact_sha256 = str(body.get("artifact_sha256", "")).strip().lower()
        receipt_id = str(body.get("receipt_id", "")).strip()
        release_notes = str(body.get("release_notes") or body.get("notes") or "").strip()
        stl_filename = str(body.get("stl_filename", "")).strip()

        def _quarantine(reason: str) -> None:
            entry = self.server.store.insert_quarantine(
                order_id=order_id,
                revision=revision,
                artifact_sha256=artifact_sha256,
                receipt_id=receipt_id,
                reason=reason,
                payload=body,
            )
            self.server.store.record_audit(
                event_type="DRAFT_QUARANTINED",
                method="POST",
                path="/v1/drafts",
                status_code=HTTPStatus.UNPROCESSABLE_ENTITY,
                detail=reason,
                actor_role="shipper",
            )
            self._send_json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {
                    "error": "UNVERIFIED_ARTIFACT",
                    "detail": reason,
                    "quarantine": entry,
                },
            )

        if not order_id or not revision or not receipt_id or not _HEX64_RE.fullmatch(artifact_sha256):
            _quarantine("Draft requires non-empty order_id, revision, receipt_id, and 64-hex artifact_sha256")
            return

        if stl_filename and not _SAFE_ARTIFACT_NAME_RE.fullmatch(stl_filename):
            _quarantine("stl_filename must be a safe basename ending in .stl or .json")
            return

        stored_receipt = self.server.store.get_receipt(receipt_id)
        if stored_receipt is None:
            _quarantine(f"Referenced receipt '{receipt_id}' does not exist in registry")
            return

        eligible, reason = is_release_eligible(
            stored_receipt,
            self.server.config.receipt_secret,
            expected_artifact_sha256=artifact_sha256,
            expected_order_id=order_id,
            expected_revision=revision,
        )
        if not eligible:
            _quarantine(reason)
            return

        draft = self.server.store.insert_draft(
            order_id=order_id,
            revision=revision,
            artifact_sha256=artifact_sha256,
            receipt_id=receipt_id,
            release_notes=release_notes,
            stl_filename=stl_filename,
        )
        self.server.store.record_audit(
            event_type="DRAFT_CREATED",
            method="POST",
            path="/v1/drafts",
            status_code=HTTPStatus.CREATED,
            detail=f"Created draft #{draft['draft_id']} pending human approval for {order_id} {revision}",
            actor_role="shipper",
        )
        self._send_json(
            HTTPStatus.CREATED,
            {"status": draft["status"], "draft": draft},
        )

    def _handle_publish_blocked(self, path: str, draft_id: str | None) -> None:
        role = self._identify_actor_role()
        target_label = f"draft {draft_id}" if draft_id else "release"
        detail = (
            "Autonomous agents may create verified release drafts only. "
            "Final fabrication and publication require explicit human sign-off."
        )
        self.server.store.record_audit(
            event_type="PUBLISH_BLOCKED",
            method="POST",
            path=path,
            status_code=HTTPStatus.FORBIDDEN,
            detail=f"Blocked autonomous publish attempt for {target_label} (actor={role})",
            actor_role=role,
        )
        self._send_json(
            HTTPStatus.FORBIDDEN,
            {"error": "HUMAN_APPROVAL_REQUIRED", "detail": detail},
        )

    def _handle_verify_digest(self, query_string: str) -> None:
        params = parse_qs(query_string, keep_blank_values=False)
        raw_sha = (params.get("sha256") or [""])[0].strip().lower()
        order_id = (params.get("order_id") or [""])[0].strip() or None
        revision = (params.get("revision") or [""])[0].strip() or None
        receipt_id = (params.get("receipt_id") or [""])[0].strip() or None

        if not _HEX64_RE.fullmatch(raw_sha):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "verified": False,
                    "receipt_id": None,
                    "verdict": "INVALID",
                    "detail": "Query parameter 'sha256' must be a 64-character lowercase hex digest",
                },
            )
            return

        matches = self.server.store.find_receipts_by_digest(
            raw_sha,
            order_id=order_id,
            receipt_id=receipt_id,
        )
        last_reason = "No verified PASS inspection receipt matches this artifact digest"
        last_receipt_id: str | None = None
        last_verdict = "MISSING"

        for rcpt in matches:
            last_receipt_id = rcpt.get("receipt_id")
            last_verdict = str(rcpt.get("verdict") or "UNKNOWN")
            eligible, reason = is_release_eligible(
                rcpt,
                self.server.config.receipt_secret,
                expected_artifact_sha256=raw_sha,
                expected_order_id=order_id,
                expected_revision=revision,
            )
            if eligible:
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "verified": True,
                        "receipt_id": rcpt["receipt_id"],
                        "verdict": "PASS",
                        "order_id": rcpt["order_id"],
                        "revision": rcpt["revision"],
                        "artifact_sha256": rcpt["artifact_sha256"],
                    },
                )
                return
            last_reason = reason

        self._send_json(
            HTTPStatus.OK,
            {
                "verified": False,
                "receipt_id": last_receipt_id,
                "verdict": last_verdict,
                "detail": last_reason,
            },
        )

    def _handle_state(self) -> None:
        receipts = self.server.store.list_receipts()
        drafts = self.server.store.list_drafts()
        quarantine = self.server.store.list_quarantine()
        audit_log = self.server.store.list_audit_log()

        ocsf_events, parse_errors, middleware_events = _load_live_telemetry(
            self.server.config.ocsf_dir
        )
        prover_results = _load_prover_results(
            [self.server.config.ocsf_dir, self.server.config.artifacts_dir]
        )
        work_order, revisions = _load_artifacts_metadata(
            self.server.config.artifacts_dir,
            receipts,
        )
        evidence = evaluate_evidence(
            ocsf_events,
            prover_results=prover_results,
            receipts=receipts,
            drafts=drafts,
            middleware_events=middleware_events,
            parse_errors=parse_errors,
        )

        self._send_json(
            HTTPStatus.OK,
            {
                "work_order": work_order,
                "revisions": revisions,
                "receipts": receipts,
                "drafts": drafts,
                "quarantine": quarantine,
                "audit_log": audit_log,
                "prover_results": prover_results,
                "ocsf_summary": evidence["openshell_ocsf"],
                "middleware_events": middleware_events,
                "evidence": evidence,
            },
        )

    def _handle_artifact_download(self, raw_suffix: str) -> None:
        # Reject encoded or raw separators/traversal before and after percent-decoding.
        lowered_raw = raw_suffix.lower()
        if (
            not raw_suffix
            or "/" in raw_suffix
            or "\\" in raw_suffix
            or ".." in raw_suffix
            or "%2f" in lowered_raw
            or "%5c" in lowered_raw
            or "%2e" in lowered_raw
            or "%00" in lowered_raw
        ):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_ARTIFACT_NAME", "detail": "Path traversal or invalid artifact filename"},
            )
            return

        filename = unquote(raw_suffix)
        if not _SAFE_ARTIFACT_NAME_RE.fullmatch(filename) or ".." in filename:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_ARTIFACT_NAME", "detail": "Only safe .stl and .json basenames are allowed"},
            )
            return

        artifacts_dir = self.server.config.artifacts_dir
        if artifacts_dir is None or not artifacts_dir.is_dir():
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "NOT_FOUND", "detail": "Artifacts directory is not configured"},
            )
            return

        root = artifacts_dir.resolve()
        candidate = root / filename
        if candidate.is_symlink():
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_ARTIFACT_NAME", "detail": "Symlink artifacts are not permitted"},
            )
            return

        resolved = candidate.resolve()
        if resolved.parent != root or not resolved.is_file():
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "NOT_FOUND", "detail": f"Artifact not found: {filename}"},
            )
            return

        content_type = _ARTIFACT_CONTENT_TYPES.get(resolved.suffix.lower(), "application/octet-stream")
        self._send_bytes(HTTPStatus.OK, resolved.read_bytes(), content_type, csp=False)

    def _handle_static_asset(self, raw_path: str) -> None:
        web_dir = self.server.config.web_dir
        assert web_dir is not None

        lowered_raw = raw_path.lower()
        if (
            "\\" in raw_path
            or ".." in raw_path
            or "%2e" in lowered_raw
            or "%2f" in lowered_raw
            or "%5c" in lowered_raw
            or "%00" in lowered_raw
        ):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_PATH", "detail": "Path traversal is not permitted"},
            )
            return

        rel = "index.html" if raw_path in ("/", "") else unquote(raw_path.lstrip("/"))
        parts = rel.split("/")
        if any(not _SAFE_WEB_SEGMENT_RE.fullmatch(seg) or ".." in seg for seg in parts):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_PATH", "detail": "Invalid static asset path"},
            )
            return

        root = web_dir.resolve()
        candidate = root.joinpath(*parts)
        if candidate.is_symlink():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "detail": "Asset not found"})
            return

        resolved = candidate.resolve()
        if not resolved.is_relative_to(root) or not resolved.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "detail": "Asset not found"})
            return

        content_type = _STATIC_CONTENT_TYPES.get(resolved.suffix.lower())
        if content_type is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "detail": "Unsupported asset type"})
            return

        self._send_bytes(HTTPStatus.OK, resolved.read_bytes(), content_type, csp=True)


def create_registry_server(
    *,
    host: str = "127.0.0.1",
    port: int = 18400,
    db_path: str | Path,
    shipper_token: str,
    inspector_token: str,
    receipt_secret: str,
    artifacts_dir: str | Path | None = None,
    ocsf_dir: str | Path | None = None,
    web_dir: str | Path | None = None,
    quiet: bool = False,
) -> ForgeRegistryServer:
    """Construct a configured ForgeRegistryServer ready to serve or run in a thread."""
    if not shipper_token or not inspector_token or not receipt_secret:
        raise ValueError("shipper_token, inspector_token, and receipt_secret must all be non-empty")

    config = RegistryConfig(
        db_path=Path(db_path),
        shipper_token=shipper_token,
        inspector_token=inspector_token,
        receipt_secret=receipt_secret,
        artifacts_dir=Path(artifacts_dir) if artifacts_dir is not None else None,
        ocsf_dir=Path(ocsf_dir) if ocsf_dir is not None else None,
        web_dir=Path(web_dir) if web_dir is not None else None,
        quiet=quiet,
    )
    return ForgeRegistryServer((host, port), config)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the ProofForge local SQLite + HTTP Release Registry.")
    parser.add_argument("--host", default=os.environ.get("PROOFFORGE_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PROOFFORGE_PORT", "18400")))
    parser.add_argument(
        "--db",
        default=os.environ.get("PROOFFORGE_DB", "proofforge-registry.db"),
        help="Path to SQLite database file.",
    )
    parser.add_argument("--shipper-token-file", default=None, help="File containing shipper auth token.")
    parser.add_argument("--inspector-token-file", default=None, help="File containing inspector auth token.")
    parser.add_argument("--receipt-secret-file", default=None, help="File containing receipt HMAC secret.")
    parser.add_argument("--artifacts-dir", default=os.environ.get("PROOFFORGE_ARTIFACTS_DIR"))
    parser.add_argument("--ocsf-dir", default=os.environ.get("PROOFFORGE_OCSF_DIR"))
    parser.add_argument("--web-dir", default=os.environ.get("PROOFFORGE_WEB_DIR"))
    parser.add_argument("--quiet", action="store_true", help="Suppress per-request access logs.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    shipper_token = _load_secret(args.shipper_token_file, "PROOFFORGE_SHIPPER_TOKEN", "shipper_token")
    inspector_token = _load_secret(args.inspector_token_file, "PROOFFORGE_INSPECTOR_TOKEN", "inspector_token")
    receipt_secret = _load_secret(args.receipt_secret_file, "PROOFFORGE_RECEIPT_SECRET", "receipt_secret")

    server = create_registry_server(
        host=args.host,
        port=args.port,
        db_path=args.db,
        shipper_token=shipper_token,
        inspector_token=inspector_token,
        receipt_secret=receipt_secret,
        artifacts_dir=args.artifacts_dir,
        ocsf_dir=args.ocsf_dir,
        web_dir=args.web_dir,
        quiet=args.quiet,
    )
    print(f"ProofForge Registry listening on {server.base_url} (db={args.db})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
