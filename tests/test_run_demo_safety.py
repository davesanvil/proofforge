"""Unit tests for ProofForge runner ownership, redaction, OCSF scoping, and teardown guards."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import run_demo


class TestRunDemoSafety(unittest.TestCase):
    def test_redacts_secrets_before_truncation_and_on_return(self) -> None:
        secret = "SYNTHETIC_SECRET_TOKEN_12345"
        cmd = ["openshell", "provider", "create", "--credential", f"TOK={secret}"]
        # Place the secret right across the 1200-char tail truncation boundary.
        payload = secret + ("." * (1201 - len(secret)))

        for mode in ("failure", "timeout"):
            with mock.patch.object(run_demo.subprocess, "run") as m_run:
                if mode == "timeout":
                    m_run.side_effect = subprocess.TimeoutExpired(
                        cmd, 2.0, output=payload.encode(), stderr=payload.encode()
                    )
                else:
                    m_run.return_value = subprocess.CompletedProcess(cmd, 1, payload, payload)
                with self.assertRaises(RuntimeError) as ctx:
                    run_demo._run(cmd, redact_values=[secret])
                msg = str(ctx.exception)
                self.assertNotIn(secret, msg)
                self.assertNotIn(secret[1:], msg)
                self.assertIn("<REDACTED>", msg)

        with mock.patch.object(run_demo.subprocess, "run") as m_run:
            m_run.return_value = subprocess.CompletedProcess(cmd, 0, f"ok {secret}", f"warn {secret}")
            res = run_demo._run(cmd, redact_values=[secret], check=False)
            self.assertNotIn(secret, res.stdout)
            self.assertNotIn(secret, res.stderr)
            self.assertTrue(all(secret not in str(a) for a in res.args))
            self.assertIn("<REDACTED>", res.stdout)

    def test_ownership_and_ocsf_export_require_exact_openshell_labels(self) -> None:
        run_label = "proofforge-deadbeef"
        spoofed_item = {
            "Id": "cid-spoof",
            "Name": "/openshell-default--oc-alpha-beta-123-supervisor",
            "Config": {
                "Labels": {
                    "description": run_label,
                    "custom": "oc-alpha",
                }
            },
        }
        wrong_name_item = {
            "Id": "cid-other",
            "Name": "/openshell-default--oc-alpha-beta-456-supervisor",
            "Config": {
                "Labels": {
                    "openshell.ai/managed-by": "openshell",
                    "openshell.ai/sandbox-namespace": run_label,
                    "openshell.ai/isolation-role": "supervisor",
                    "openshell.ai/sandbox-name": "oc-alpha-beta",
                }
            },
        }
        valid_item = {
            "Id": "cid-valid",
            "Name": "/openshell-default--oc-alpha-789-supervisor",
            "Config": {
                "Labels": {
                    "openshell.ai/managed-by": "openshell",
                    "openshell.ai/sandbox-namespace": run_label,
                    "openshell.ai/isolation-role": "supervisor",
                    "openshell.ai/sandbox-name": "oc-alpha",
                }
            },
        }

        calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[:2] == ["ps", "-q"]:
                return subprocess.CompletedProcess(cmd, 0, "cid-spoof\ncid-other\ncid-valid\n", "")
            if cmd[:1] == ["inspect"]:
                return subprocess.CompletedProcess(
                    cmd, 0, json.dumps([spoofed_item, wrong_name_item, valid_item]), ""
                )
            if cmd[:1] == ["logs"]:
                return subprocess.CompletedProcess(cmd, 0, 'OCSF-JSON {"class_uid":4001}\n', "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch.object(run_demo, "_docker_cmd", side_effect=lambda x: x),
            mock.patch.object(run_demo, "_run", side_effect=fake_run),
        ):
            adopted = run_demo._extract_run_owned_oc_sandboxes(run_label)
            self.assertEqual(adopted, {"oc-alpha", "oc-alpha-beta"})
            self.assertIn("label=openshell.ai/managed-by=openshell", calls[0])
            self.assertIn(f"label=openshell.ai/sandbox-namespace={run_label}", calls[0])

            calls.clear()
            with tempfile.TemporaryDirectory() as td:
                counts = run_demo._export_supervisor_ocsf(Path(td), run_label, ["oc-alpha"])
                self.assertEqual(len(counts), 1)
                self.assertIn("label=openshell.ai/isolation-role=supervisor", calls[0])
                log_calls = [c for c in calls if c[:1] == ["logs"]]
                self.assertEqual(log_calls, [["logs", "cid-valid"]])

    def test_terminate_proc_entry_fails_closed_on_pgid_or_cmd_mismatch(self) -> None:
        with (
            mock.patch.object(run_demo, "_read_proc_cmdline", return_value="python3 -m proofforge.registry"),
            mock.patch.object(run_demo.os, "getpgid", return_value=9999),
            mock.patch.object(run_demo.os, "killpg") as m_killpg,
            mock.patch.object(run_demo.os, "kill") as m_kill,
        ):
            # PGID mismatch must fail closed and NEVER fall back to os.kill(pid).
            self.assertFalse(
                run_demo._terminate_proc_entry({"pid": 1234, "pgid": 1234, "cmd_hint": "proofforge.registry"})
            )
            # Missing pgid must fail closed.
            self.assertFalse(
                run_demo._terminate_proc_entry({"pid": 1234, "pgid": None, "cmd_hint": "proofforge.registry"})
            )
            # Missing cmd_hint must fail closed.
            self.assertFalse(
                run_demo._terminate_proc_entry({"pid": 1234, "pgid": 1234, "cmd_hint": ""})
            )
            m_killpg.assert_not_called()
            m_kill.assert_not_called()

        with (
            mock.patch.object(run_demo, "_read_proc_cmdline", return_value="python3 -m proofforge.registry"),
            mock.patch.object(run_demo.os, "getpgid", return_value=1234),
            mock.patch.object(run_demo.os, "killpg") as m_killpg,
            mock.patch.object(run_demo.os, "kill", side_effect=ProcessLookupError),
        ):
            self.assertTrue(
                run_demo._terminate_proc_entry({"pid": 1234, "pgid": 1234, "cmd_hint": "proofforge.registry"})
            )
            m_killpg.assert_called_once()


if __name__ == "__main__":
    unittest.main()
