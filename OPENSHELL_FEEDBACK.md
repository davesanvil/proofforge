# NVIDIA OpenShell Feedback — ProofForge (`davesanvil`)

First-hand engineering feedback from building and running **ProofForge** on **NVIDIA OpenShell `0.1.12` / `0.1.13`** and **OpenClaw `2026.12.16`** (`@openclaw/openshell-sandbox`) on ARM64 Linux (`Ubuntu 24.04.5 LTS`, Linux `7.0.0`, Landlock LSM active, Docker Engine `29.10.2`).

## What Worked Particularly Well

1. **`openshell-prover` standalone SMT formal policy verification (`0.1.12` & `0.1.13`):**
   - Checking `policies/worker.yaml` against `policies/boundary.yaml` with `--output json` runs in milliseconds without needing a live gateway, covers `filesystem`, `network_l4`, `network_rest`, `process`, and `landlock`, and produces a concrete SMT counterexample (`host`, `port`, `protocol`, `method`, `path`) when a candidate policy exceeds its boundary.
   - Making formal boundary proofs runnable as a simple CI / pre-flight CLI step is a huge differentiator over ad-hoc YAML linters.

2. **Pre-Credentials Supervisor Middleware (`HttpHooks.EvaluateHttpRequestHook`) + Provider Placeholder Injection:**
   - Having `SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS` execute *outside* the sandbox and *before* OpenShell substitutes `openshell:resolve:env:...` credential placeholders is the exact architectural seam autonomous agents need for application-level authorization.
   - Our `proofforge-guard` gRPC service intercepted `POST /v1/drafts`, bound the decision to the supervisor-supplied `sandbox_id`, verified the submitted binary `.stl` SHA-256 against the independent Inspector's HMAC receipt ledger, and returned `403 middleware_denied:unverified_artifact_digest` for defective Rev 1 *before* the registry Bearer token was ever injected—while verified Rev 2 flowed through cleanly with zero real credentials ever exposed inside the sandbox environment.

3. **OCSF v1.8.0 Telemetry (`[openshell.gateway.ocsf_log]` + `ocsf_json_enabled=true`):**
   - Both the gateway and sandbox supervisors emitted clean, correlated OCSF v1.8.0 records (`class_uid` `4001`, `4002`, `5019`, `1007`, `3002`, `6003`) whose `metadata.correlation_uid` matched `x-openshell-request-id` end-to-end.
   - Clear separation between L7 policy denials (`engine: l7`, `reason: policy_denied`), middleware denials (`engine: middleware`, `reason: middleware_denied:<stage>:<reason_code>`), and process/config events made building an honest, zero-mock evidence rail straightforward.

4. **Fast ARM64 Docker sandbox startup (`~0.4–0.5s`) and strict kernel Landlock (`hard_requirement`):**
   - Creating isolated non-root `sandbox` containers with read-only `/etc/proofforge/spec.json` and read-write `/sandbox/work` booted in under a second and deterministically rejected tamper attempts at the kernel boundary.

## Real Friction Encountered & Suggested Improvements

1. **`v0.1.13` Linux packaging transition & container gateway driver gap:**
   - In `v0.1.13`, `.deb`/`.rpm` packages and `openshell-driver-docker` tarballs were removed from core release assets, while `ai-openshell/packages` currently publishes prerelease `0.1.14~pre.2` (`openshelld`) and `quay.io/ai-openshell/gateway:0.1.13` exits on startup with `compute driver binary openshell-driver-docker not found` when `compute_driver = "docker"` is configured.
   - **Suggestion:** Ship a matching stable `openshell-driver-docker` inside `quay.io/ai-openshell/gateway:<version>` (or publish a clear matched-version matrix on the release page) so container-first Linux users don't have to pin back to `v0.1.12`.

2. **`container-deployment.mdx` supervisor binary path mismatch:**
   - The container deployment guide shows `docker cp tmp-supervisor:/openshell-sandbox`, whereas `quay.io/ai-openshell/supervisor:0.1.13` has entrypoint `/openshell-supervisor` and does not contain `/openshell-sandbox` at root.
   - **Suggestion:** Update `container-deployment.mdx` to match the `0.1.13` image layout (or clarify when `supervisor_image` in `gateway.toml` supersedes host binary extraction).

3. **`openshell-gateway config preflight` diagnostics vs. startup diagnostics:**
   - When `gateway.toml` contained `database_url` (which must be passed via `OPENSHELL_DB_URL`) or a bare IP without port in `bind_address`, `openshell-gateway config preflight` reported only `category=malformed detected_version=2` linking to the v1→v2 migration guide, whereas running `openshell-gateway --config` printed the exact line, column, and expected field list.
   - **Suggestion:** Surface the exact TOML parse error and field hint directly inside `config preflight`.

4. **`openshell provider profile lint` category enum hint:**
   - Linting a custom provider profile with `category: custom` failed with `unsupported provider profile category: custom` without listing valid category enum values.
   - **Suggestion:** Include the accepted `category` values in the lint error output and add a minimal custom HTTP API provider profile example under `providers/`.

5. **Per-agent OpenShell policies & providers in OpenClaw (`@openclaw/openshell-sandbox`):**
   - Today, `plugins.entries.openshell.config` configures one `policy` path and `providers` list per plugin instance rather than per-agent overrides under `agents.entries.<id>.sandbox`.
   - **Suggestion:** Supporting per-agent `policy` and `providers` overrides in `@openclaw/openshell-sandbox` would let multi-agent OpenClaw workflows (e.g., Machinist with zero registry access vs. Shipper with `POST /v1/drafts` + middleware) enforce distinct least-privilege sandboxes natively from one `openclaw.json`.

6. **Sandbox name length limit (`<= 19` chars):**
   - `openshell sandbox create --name proofforge-machinist` failed with `name exceeds maximum length (20 > 19)`. Documenting this limit next to workspace-name rules in the CLI quickstart would save automation script retries.

7. **Strict operator-ownership check on policy parent directories vs. Ubuntu default `umask 0002`:**
   - `@openclaw/openshell-sandbox` rightly refuses any policy file whose parent directory is writable by another user or group (`parent directory "..." is writable by another user`). On Ubuntu Linux, default `umask 0002` creates directories as `0775` (group-writable), causing first-run `exec` calls to fail until the policy directory is explicitly `chmod 0700` / `0755`.
   - **Suggestion:** Keep this strong security check—it prevents agent/peer policy tampering—and mention `chmod 0700` on the policy directory in the OpenClaw + OpenShell quickstart docs.

8. **Canonical executable paths vs. symlinks in `network_policies.<name>.binaries`:**
   - Allowing `- path: /usr/bin/python3` in a network policy denied outbound `urllib` connections with `Errno 13 Permission denied` on Ubuntu 24.04 because `/usr/bin/python3` is a symlink to `/usr/bin/python3.12`, whereas `/usr/bin/curl` (a direct binary) succeeded immediately. Adding `/usr/bin/python3.12` resolved it cleanly.
   - **Suggestion:** Document clearly that `binaries[].path` matches the resolved executable path (e.g., `/usr/bin/python3.12`), or warn during `openshell policy validate` when a binary path looks like a common interpreter symlink.


