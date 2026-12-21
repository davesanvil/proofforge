.PHONY: help doctor test demo verify down

PYTHON ?= python3
STATE_DIR ?= .proofforge-state
REGISTRY_URL ?= http://127.0.0.1:18400

help:
	@echo "ProofForge — Autonomous CAD Workshop with OpenClaw + NVIDIA OpenShell"
	@echo ""
	@echo "  make doctor   Check local prerequisites (Docker, OpenShell, prover, OpenClaw)"
	@echo "  make test     Run zero-dependency unit tests (CAD, metrology, registry, OCSF, middleware)"
	@echo "  make demo     Run full live OpenClaw + NVIDIA OpenShell workflow & launch 3D console"
	@echo "  make verify   Independently re-verify STLs, prover proofs, OCSF denials, middleware, and registry"
	@echo "  make down     Stop and remove only ProofForge-owned disposable sandboxes & processes"

doctor:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B scripts/doctor.py

test:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B -m unittest discover -s tests -v

demo:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B scripts/run_demo.py --state-dir $(STATE_DIR)

verify:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B scripts/verify_run.py --state-dir $(STATE_DIR) --registry-url $(REGISTRY_URL)

down:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B scripts/run_demo.py --state-dir $(STATE_DIR) --down
