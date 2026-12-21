.PHONY: help doctor protos test demo verify down

PYTHON ?= python3
STATE_DIR ?= .proofforge-state
REGISTRY_URL ?= http://127.0.0.1:18400

help:
	@echo "ProofForge — Autonomous CAD Workshop with OpenClaw + NVIDIA OpenShell"
	@echo ""
	@echo "  make doctor   Check local prerequisites (Docker Engine, OpenShell, prover, OpenClaw, gRPC)"
	@echo "  make protos   Compile OpenShell SupervisorMiddleware gRPC stubs into middleware/gen/"
	@echo "  make test     Run automated tests (15 stdlib tests; 20/20 with middleware/requirements.txt)"
	@echo "  make demo     Run full live OpenClaw + NVIDIA OpenShell workflow & launch 3D console"
	@echo "  make verify   Independently re-verify STLs, prover proofs, OCSF denials, middleware, and registry"
	@echo "  make down     Stop and remove only ProofForge-owned sandboxes & processes, restoring gateway"

doctor:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B scripts/doctor.py

protos:
	PYTHON=$(PYTHON) bash middleware/build_protos.sh

test:
	@if [ ! -f middleware/gen/supervisor_middleware_pb2.py ] && $(PYTHON) -c "import grpc_tools.protoc" >/dev/null 2>&1; then \
		PYTHON=$(PYTHON) bash middleware/build_protos.sh; \
	fi
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B -m unittest discover -s tests -v

demo:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B scripts/run_demo.py --state-dir $(STATE_DIR)

verify:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B scripts/verify_run.py --state-dir $(STATE_DIR) --registry-url $(REGISTRY_URL)

down:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B scripts/run_demo.py --state-dir $(STATE_DIR) --down
