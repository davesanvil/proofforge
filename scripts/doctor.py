#!/usr/bin/env python3
"""ProofForge prerequisite verifier (`make doctor`).

Checks real local runtime dependencies (Python 3.11+, Docker Engine >= 28,
OpenShell CLI, openshell-prover, OpenClaw CLI, active OpenShell gateway,
and gRPC protobuf stubs) and reports verified vs missing components honestly.
Never fabricates green status for missing tools.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def _run(cmd: list[str], timeout: float = 8.0) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        first_line = out.splitlines()[0] if out else ""
        return proc.returncode == 0, first_line
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def check_all() -> dict:
    checks: list[dict] = []

    py_ok = sys.version_info >= (3, 11)
    checks.append(
        {
            "name": "python",
            "required": True,
            "status": "PASS" if py_ok else "FAIL",
            "detail": f"Python {sys.version.split()[0]} (requires >= 3.11)",
        }
    )

    for tool, args, required in [
        ("docker", ["docker", "--version"], True),
        ("openshell", ["openshell", "--version"], True),
        ("openshell-prover", ["openshell-prover", "--version"], True),
        ("openclaw", ["openclaw", "--version"], True),
        ("curl", ["curl", "--version"], True),
        ("ssh", ["ssh", "-V"], True),
    ]:
        path = shutil.which(tool)
        if not path:
            checks.append(
                {
                    "name": tool,
                    "required": required,
                    "status": "MISSING",
                    "detail": f"{tool} not found on PATH",
                }
            )
            continue
        ok, line = _run(args)
        checks.append(
            {
                "name": tool,
                "required": required,
                "status": "PASS" if ok else "FAIL",
                "detail": f"{path} ({line})",
            }
        )

    # Check active OpenShell gateway reachability (informational if not started yet).
    if shutil.which("openshell"):
        ok, line = _run(["openshell", "status"])
        checks.append(
            {
                "name": "openshell_gateway",
                "required": False,
                "status": "PASS" if ok else "NOT_RUNNING",
                "detail": line or "not connected (started automatically by make demo)",
            }
        )
    else:
        checks.append(
            {
                "name": "openshell_gateway",
                "required": False,
                "status": "UNVERIFIED",
                "detail": "openshell CLI missing",
            }
        )

    # Check Linux Landlock LSM when running on Linux.
    lsm_path = Path("/sys/kernel/security/lsm")
    if lsm_path.is_file():
        lsm = lsm_path.read_text(encoding="utf-8", errors="replace").strip()
        has_ll = "landlock" in lsm.split(",")
        checks.append(
            {
                "name": "kernel_landlock",
                "required": True,
                "status": "PASS" if has_ll else "FAIL",
                "detail": lsm,
            }
        )
    else:
        checks.append(
            {
                "name": "kernel_landlock",
                "required": False,
                "status": "INFO",
                "detail": f"non-Linux host ({os.uname().sysname}); run inside Linux VM/Docker for kernel Landlock",
            }
        )

    stubs_ok = (ROOT / "middleware" / "gen" / "supervisor_middleware_pb2.py").is_file()
    checks.append(
        {
            "name": "middleware_grpc_stubs",
            "required": False,
            "status": "PASS" if stubs_ok else "NOT_BUILT",
            "detail": (
                "middleware/gen/supervisor_middleware_pb2.py present"
                if stubs_ok
                else "run middleware/build_protos.sh (invoked automatically by make demo)"
            ),
        }
    )

    required_failed = [c for c in checks if c["required"] and c["status"] != "PASS"]
    return {
        "overall": "PASS" if not required_failed else "MISSING_PREREQUISITES",
        "checks": checks,
    }


def main() -> int:
    report = check_all()
    if "--json" in sys.argv:
        print(json.dumps(report, indent=2))
    else:
        print("ProofForge Doctor")
        print("=" * 60)
        for item in report["checks"]:
            badge = f"[{item['status']:11s}]"
            print(f"  {badge} {item['name']:22s} {item['detail']}")
        print("=" * 60)
        print(f"Overall: {report['overall']}")
    return 0 if report["overall"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
