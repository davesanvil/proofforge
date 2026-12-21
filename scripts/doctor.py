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

    # Check Docker Engine reachability and minimum version (>= 28).
    docker_path = shutil.which("docker")
    if not docker_path:
        checks.append(
            {
                "name": "docker_engine",
                "required": True,
                "status": "MISSING",
                "detail": "docker CLI not found on PATH",
            }
        )
    else:
        ok_info, ver_str = _run(["docker", "info", "--format", "{{.ServerVersion}}"])
        if not ok_info:
            ok_info, ver_str = _run(["sg", "docker", "-c", "docker info --format '{{.ServerVersion}}'"])
        major = 0
        if ok_info and ver_str:
            try:
                major = int(ver_str.strip().split(".")[0])
            except ValueError:
                major = 0
        checks.append(
            {
                "name": "docker_engine",
                "required": True,
                "status": "PASS" if (ok_info and major >= 28) else "FAIL",
                "detail": (
                    f"{docker_path} (Engine {ver_str}, requires >= 28)"
                    if ok_info
                    else f"Docker daemon unreachable ({ver_str or 'check docker service/group'})"
                ),
            }
        )

    for tool, args, required in [
        ("openshell", ["openshell", "--version"], True),
        ("openshell-gateway", ["openshell-gateway", "--version"], True),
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

    # Check openshell-driver-docker (on PATH or /usr/libexec/openshell/).
    driver_path = shutil.which("openshell-driver-docker")
    if not driver_path and Path("/usr/libexec/openshell/openshell-driver-docker").is_file():
        driver_path = "/usr/libexec/openshell/openshell-driver-docker"
    checks.append(
        {
            "name": "openshell_docker_driver",
            "required": True,
            "status": "PASS" if driver_path else "MISSING",
            "detail": driver_path or "openshell-driver-docker not found on PATH or /usr/libexec/openshell/",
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
    grpc_ok = False
    grpc_detail = "missing (pip install -r middleware/requirements.txt or set PROOFFORGE_VENV_PYTHON)"
    probe_expr = (
        "import grpc, google.protobuf; print(grpc.__version__)"
        if stubs_ok
        else "import grpc, google.protobuf, grpc_tools.protoc; print(grpc.__version__)"
    )
    for cand in [
        os.environ.get("PROOFFORGE_VENV_PYTHON", ""),
        str(Path.home() / "proofforge-venv" / "bin" / "python"),
        str(ROOT / ".venv" / "bin" / "python"),
        sys.executable,
    ]:
        if not cand or not Path(cand).is_file():
            continue
        ok_g, ver_g = _run([cand, "-c", probe_expr])
        if ok_g:
            grpc_ok = True
            grpc_detail = f"grpcio {ver_g} ({cand})" + ("" if stubs_ok else " + grpc_tools.protoc")
            break
    checks.append(
        {
            "name": "middleware_grpc_deps",
            "required": True,
            "status": "PASS" if grpc_ok else "MISSING",
            "detail": grpc_detail,
        }
    )

    checks.append(
        {
            "name": "middleware_grpc_stubs",
            "required": False,
            "status": "PASS" if stubs_ok else "NOT_BUILT",
            "detail": (
                "middleware/gen/supervisor_middleware_pb2.py present"
                if stubs_ok
                else "run middleware/build_protos.sh (invoked automatically by make test / make demo)"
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
