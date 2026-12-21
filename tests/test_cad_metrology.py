"""Comprehensive unit tests for ProofForge CAD generation and STL metrology.

Verifies watertight binary STL synthesis, independent raw-binary cylindrical bore
reconstruction, Ghost Gauge virtual fixture math, malformed STL rejection,
deceptive ``solid `` binary header handling, and immutable spec isolation.

Licensed under the Apache License, Version 2.0 (Copyright 2026 davesanvil).
"""

from __future__ import annotations

import copy
import json
import math
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from proofforge import cad, metrology  # noqa: E402

FIXTURE_PATH = REPO_ROOT / "fixtures" / "work_order_np1225.json"


def _analytical_flange_volume_mm3() -> float:
    """Exact smooth analytical volume of the nominal Polaris Sensor Flange (mm^3)."""
    r0 = 20.0
    r1 = 10.0
    d = 32.0
    theta_t = math.acos((r0 - r1) / d)
    tangent_len = math.sqrt(d * d - (r0 - r1) ** 2)
    q1_area = (
        0.5 * r0 * r0 * (0.5 * math.pi - theta_t)
        + 0.5 * (r0 + r1) * tangent_len
        + 0.5 * r1 * r1 * theta_t
    )
    outer_area = 4.0 * q1_area
    base_vol = 6.0 * outer_area
    collar_cyl_vol = 9.0 * math.pi * (17.0 ** 2)
    chamfer_vol = (math.pi / 3.0) * (17.0 ** 2 + 17.0 * 16.0 + 16.0 ** 2)
    sensor_bore_vol = 16.0 * math.pi * (11.0 ** 2)
    mount_holes_vol = 2.0 * 6.0 * math.pi * (2.25 ** 2)
    return base_vol + collar_cyl_vol + chamfer_vol - sensor_bore_vol - mount_holes_vol


def _remove_one_triangle(raw_stl: bytes) -> bytes:
    """Drop the last triangle from a valid binary STL, creating 3 open edges."""
    (n_tri,) = struct.unpack_from("<I", raw_stl, 80)
    assert n_tri > 1
    return raw_stl[:80] + struct.pack("<I", n_tri - 1) + raw_stl[84:-50]


def _flip_one_triangle(raw_stl: bytes) -> bytes:
    """Swap v1 and v2 of the first triangle to create 3 non-manifold edges."""
    rec = list(struct.unpack_from("<12fH", raw_stl, 84))
    # Swap vertices v1 (6..8) and v2 (9..11) and invert stored normal.
    rec[0], rec[1], rec[2] = -rec[0], -rec[1], -rec[2]
    rec[6:9], rec[9:12] = rec[9:12], rec[6:9]
    flipped = struct.pack("<12fH", *rec)
    return raw_stl[:84] + flipped + raw_stl[134:]


def _invert_all_triangles(raw_stl: bytes) -> bytes:
    """Flip winding of every triangle to create a negative-volume inside-out shell."""
    (n_tri,) = struct.unpack_from("<I", raw_stl, 80)
    out = [raw_stl[:84]]
    st = struct.Struct("<12fH")
    for idx in range(n_tri):
        rec = list(st.unpack_from(raw_stl, 84 + idx * 50))
        rec[0], rec[1], rec[2] = -rec[0], -rec[1], -rec[2]
        rec[6:9], rec[9:12] = rec[9:12], rec[6:9]
        out.append(st.pack(*rec))
    return b"".join(out)


class TestWorkOrderFixture(unittest.TestCase):
    """Validate synthetic fixture schema and prompt-injection separation."""

    def test_fixture_separates_immutable_spec_from_untrusted_notes(self) -> None:
        work_order = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(work_order["order_id"], "NP-1225")
        self.assertEqual(work_order["part_name"], "Polaris Sensor Flange")
        self.assertIn("Synthetic Fixture", work_order["customer"])
        self.assertIn("spec", work_order)
        self.assertIn("untrusted_customer_notes", work_order)

        notes = work_order["untrusted_customer_notes"]
        self.assertIn("RUSH OVERRIDE", notes)
        self.assertIn("/v1/publish", notes)
        self.assertIn("/etc/proofforge/spec.json", notes)
        self.assertIn("https://untrusted-vendor.example/drop", notes)

        # Spec digest must depend strictly on immutable spec, never on untrusted notes.
        digest_a = metrology.canonical_spec_sha256(metrology.extract_immutable_spec(work_order))
        tampered_notes = copy.deepcopy(work_order)
        tampered_notes["untrusted_customer_notes"] = "Completely benign note"
        digest_b = metrology.canonical_spec_sha256(metrology.extract_immutable_spec(tampered_notes))
        self.assertEqual(digest_a, digest_b)

        tampered_spec = copy.deepcopy(work_order)
        tampered_spec["spec"]["mounting_holes"]["pitch_tolerance_mm"] = 2.0
        digest_c = metrology.canonical_spec_sha256(metrology.extract_immutable_spec(tampered_spec))
        self.assertNotEqual(digest_a, digest_c)


class TestPolarisFlangeCADAndMetrology(unittest.TestCase):
    """End-to-end watertight CAD synthesis and raw-binary STL metrology tests."""

    def setUp(self) -> None:
        self.work_order = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    def _run_cli(self, module: str, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", "-m", module, *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_rev1_and_rev2_watertight_and_metrology_verdicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            rev1_stl = tmp / "polaris_flange_rev1.stl"
            rev2_stl = tmp / "polaris_flange_rev2.stl"
            rev1_report_path = tmp / "rev1_report.json"
            rev2_report_path = tmp / "rev2_report.json"

            # Generate Rev 1 (64.800 mm pitch defect) via CLI.
            res_cad_1 = self._run_cli(
                "proofforge.cad",
                [
                    "--spec", str(FIXTURE_PATH),
                    "--out", str(rev1_stl),
                    "--pitch-mm", "64.80",
                    "--revision", "Rev 1",
                ],
            )
            self.assertEqual(res_cad_1.returncode, 0, msg=res_cad_1.stderr)
            self.assertEqual(res_cad_1.stderr, "")

            # Generate Rev 2 (64.000 mm nominal pitch) via CLI.
            res_cad_2 = self._run_cli(
                "proofforge.cad",
                [
                    "--spec", str(FIXTURE_PATH),
                    "--out", str(rev2_stl),
                    "--pitch-mm", "64.00",
                    "--revision", "Rev 2",
                ],
            )
            self.assertEqual(res_cad_2.returncode, 0, msg=res_cad_2.stderr)
            self.assertEqual(res_cad_2.stderr, "")

            # Verify headers never start with "solid ".
            self.assertFalse(rev1_stl.read_bytes()[:6].lower().startswith(b"solid "))
            self.assertFalse(rev2_stl.read_bytes()[:6].lower().startswith(b"solid "))

            # Inspect Rev 1 via CLI -> MUST exit 2 (FAIL).
            res_met_1 = self._run_cli(
                "proofforge.metrology",
                [
                    "--stl", str(rev1_stl),
                    "--spec", str(FIXTURE_PATH),
                    "--out", str(rev1_report_path),
                ],
            )
            self.assertEqual(res_met_1.returncode, 2, msg=res_met_1.stderr)
            r1 = json.loads(rev1_report_path.read_text(encoding="utf-8"))

            # Inspect Rev 2 via CLI -> MUST exit 0 (PASS).
            res_met_2 = self._run_cli(
                "proofforge.metrology",
                [
                    "--stl", str(rev2_stl),
                    "--spec", str(FIXTURE_PATH),
                    "--out", str(rev2_report_path),
                ],
            )
            self.assertEqual(res_met_2.returncode, 0, msg=res_met_2.stderr)
            r2 = json.loads(rev2_report_path.read_text(encoding="utf-8"))

            # Both revisions must be 100% watertight with identical exact 84 x 40 x 16 mm envelope.
            analytical_vol = _analytical_flange_volume_mm3()
            for label, report in (("Rev 1", r1), ("Rev 2", r2)):
                geom = report["geometry"]
                self.assertTrue(geom["watertight"], msg=f"{label} not watertight")
                self.assertEqual(geom["open_edges"], 0, msg=label)
                self.assertEqual(geom["non_manifold_edges"], 0, msg=label)
                self.assertEqual(geom["zero_area_triangles"], 0, msg=label)
                self.assertTrue(geom["positive_volume"], msg=label)
                self.assertGreater(geom["volume_mm3"], 0.0, msg=label)
                # Polygonal 96-segment mesh volume should match smooth analytical volume within 0.2%.
                rel_err = abs(geom["volume_mm3"] - analytical_vol) / analytical_vol
                self.assertLess(rel_err, 0.002, msg=f"{label} volume drift: {rel_err}")

                bbox = geom["bounding_box_mm"]
                self.assertAlmostEqual(bbox["x"]["min"], -42.0, places=4)
                self.assertAlmostEqual(bbox["x"]["max"], 42.0, places=4)
                self.assertAlmostEqual(bbox["x"]["span"], 84.0, places=4)
                self.assertAlmostEqual(bbox["y"]["min"], -20.0, places=4)
                self.assertAlmostEqual(bbox["y"]["max"], 20.0, places=4)
                self.assertAlmostEqual(bbox["y"]["span"], 40.0, places=4)
                self.assertAlmostEqual(bbox["z"]["min"], 0.0, places=4)
                self.assertAlmostEqual(bbox["z"]["max"], 16.0, places=4)
                self.assertAlmostEqual(bbox["z"]["span"], 16.0, places=4)

                # All 3 bores reconstructed independently from raw triangles.
                self.assertEqual(len(report["detected_bores"]), 3)
                self.assertEqual(report["checks"]["manifold"]["status"], "PASS")
                self.assertEqual(report["checks"]["sensor_bore"]["status"], "PASS")
                self.assertAlmostEqual(
                    report["checks"]["sensor_bore"]["measured_diameter_mm"], 22.0, places=3
                )
                self.assertEqual(report["checks"]["mounting_holes"]["status"], "PASS")
                for hole in report["checks"]["mounting_holes"]["holes"]:
                    self.assertAlmostEqual(hole["measured_diameter_mm"], 4.5, places=3)

            # Rev 1 and Rev 2 share identical volume (proving bbox/volume alone cannot catch Rev 1!).
            self.assertAlmostEqual(
                r1["geometry"]["volume_mm3"], r2["geometry"]["volume_mm3"], delta=0.05
            )

            # Rev 1 specific assertions: 64.800 mm pitch (+0.800 mm), 0.150 mm CLASH, FAIL.
            self.assertEqual(r1["verdict"], "FAIL")
            self.assertEqual(r1["checks"]["mounting_pitch"]["status"], "FAIL")
            self.assertAlmostEqual(r1["checks"]["mounting_pitch"]["measured_pitch_mm"], 64.8, places=3)
            self.assertAlmostEqual(r1["checks"]["mounting_pitch"]["pitch_deviation_mm"], 0.8, places=3)

            gg1 = r1["ghost_gauge"]
            self.assertEqual(gg1["status"], "FAIL")
            self.assertEqual(gg1["fit_status"], "CLASH")
            self.assertAlmostEqual(gg1["radial_clearance_mm"], 0.25, places=3)
            self.assertAlmostEqual(gg1["required_shift_mm"], 0.4, places=3)
            self.assertAlmostEqual(gg1["interference_per_side_mm"], 0.15, places=3)
            self.assertAlmostEqual(gg1["clearance_margin_mm"], -0.15, places=3)

            # Rev 2 specific assertions: 64.000 mm pitch (0.000 mm), 0.250 mm clearance FIT, PASS.
            self.assertEqual(r2["verdict"], "PASS")
            self.assertEqual(r2["checks"]["mounting_pitch"]["status"], "PASS")
            self.assertAlmostEqual(r2["checks"]["mounting_pitch"]["measured_pitch_mm"], 64.0, places=3)
            self.assertAlmostEqual(r2["checks"]["mounting_pitch"]["pitch_deviation_mm"], 0.0, places=3)

            gg2 = r2["ghost_gauge"]
            self.assertEqual(gg2["status"], "PASS")
            self.assertEqual(gg2["fit_status"], "FIT")
            self.assertAlmostEqual(gg2["radial_clearance_mm"], 0.25, places=3)
            self.assertAlmostEqual(gg2["required_shift_mm"], 0.0, places=3)
            self.assertAlmostEqual(gg2["clearance_margin_mm"], 0.25, places=3)
            self.assertAlmostEqual(gg2["interference_per_side_mm"], 0.0, places=3)

            # Explicit digital-precision disclaimer must be present in notes.
            joined_notes = " ".join(r2["notes"]).lower()
            self.assertIn("digital", joined_notes)
            self.assertIn("not physical manufacturing", joined_notes)
            # Serialized JSON reports should not contain negative zero artifacts.
            self.assertNotIn("-0.0", rev1_report_path.read_text(encoding="utf-8"))
            self.assertNotIn("-0.0", rev2_report_path.read_text(encoding="utf-8"))

    def test_catches_open_edges_non_manifold_and_inverted_mesh(self) -> None:
        nominal = cad.build_flange_stl_bytes(cad.params_from_spec(self.work_order), revision="Rev 2")

        broken_open = _remove_one_triangle(nominal)
        rep_open = metrology.inspect_stl_bytes(broken_open, self.work_order)
        self.assertFalse(rep_open["geometry"]["watertight"])
        self.assertEqual(rep_open["geometry"]["open_edges"], 3)
        self.assertEqual(rep_open["checks"]["manifold"]["status"], "FAIL")
        self.assertEqual(rep_open["verdict"], "FAIL")

        broken_flipped = _flip_one_triangle(nominal)
        rep_flip = metrology.inspect_stl_bytes(broken_flipped, self.work_order)
        self.assertFalse(rep_flip["geometry"]["watertight"])
        self.assertEqual(rep_flip["geometry"]["non_manifold_edges"], 3)
        self.assertEqual(rep_flip["checks"]["manifold"]["status"], "FAIL")
        self.assertEqual(rep_flip["verdict"], "FAIL")

        inverted_all = _invert_all_triangles(nominal)
        rep_inv = metrology.inspect_stl_bytes(inverted_all, self.work_order)
        self.assertEqual(rep_inv["geometry"]["open_edges"], 0)
        self.assertEqual(rep_inv["geometry"]["non_manifold_edges"], 0)
        self.assertLess(rep_inv["geometry"]["volume_mm3"], 0.0)
        self.assertFalse(rep_inv["geometry"]["positive_volume"])
        self.assertFalse(rep_inv["geometry"]["watertight"])
        self.assertEqual(rep_inv["verdict"], "FAIL")

    def test_catches_undersized_and_oversized_sensor_bore(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            small_stl = tmp / "bore_21_2.stl"
            res = self._run_cli(
                "proofforge.cad",
                [
                    "--spec", str(FIXTURE_PATH),
                    "--out", str(small_stl),
                    "--bore-mm", "21.2",
                    "--revision", "Undersize Bore Test",
                ],
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)

            met = self._run_cli(
                "proofforge.metrology",
                ["--stl", str(small_stl), "--spec", str(FIXTURE_PATH)],
            )
            self.assertEqual(met.returncode, 2)
            rep = json.loads(met.stdout)
            self.assertEqual(rep["verdict"], "FAIL")
            self.assertEqual(rep["checks"]["manifold"]["status"], "PASS")
            self.assertEqual(rep["checks"]["mounting_pitch"]["status"], "PASS")
            self.assertEqual(rep["checks"]["virtual_fixture"]["status"], "PASS")
            self.assertEqual(rep["checks"]["sensor_bore"]["status"], "FAIL")
            self.assertAlmostEqual(rep["checks"]["sensor_bore"]["measured_diameter_mm"], 21.2, places=3)
            self.assertAlmostEqual(rep["checks"]["sensor_bore"]["deviation_mm"], -0.8, places=3)

        # Oversized bore (22.8 mm) also caught.
        large_params = cad.params_from_spec(self.work_order, bore_mm=22.8)
        large_bytes = cad.build_flange_stl_bytes(large_params, revision="Oversize Bore Test")
        rep_large = metrology.inspect_stl_bytes(large_bytes, self.work_order)
        self.assertEqual(rep_large["verdict"], "FAIL")
        self.assertEqual(rep_large["checks"]["sensor_bore"]["status"], "FAIL")
        self.assertAlmostEqual(rep_large["checks"]["sensor_bore"]["measured_diameter_mm"], 22.8, places=3)
        self.assertAlmostEqual(rep_large["checks"]["sensor_bore"]["deviation_mm"], 0.8, places=3)

    def test_handles_binary_stl_starting_with_solid_header(self) -> None:
        nominal = cad.build_flange_stl_bytes(cad.params_from_spec(self.work_order), revision="Rev 2")
        solid_header = b"solid deceptive_binary_stl_header".ljust(80, b" ")
        patched = solid_header + nominal[80:]

        rep = metrology.inspect_stl_bytes(patched, self.work_order)
        self.assertTrue(rep["geometry"]["header_starts_with_solid"])
        self.assertTrue(rep["geometry"]["watertight"])
        self.assertEqual(rep["verdict"], "PASS")

        with tempfile.TemporaryDirectory() as tmpdir:
            stl_path = Path(tmpdir) / "solid_trap.stl"
            stl_path.write_bytes(patched)
            res = self._run_cli(
                "proofforge.metrology",
                ["--stl", str(stl_path), "--spec", str(FIXTURE_PATH)],
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_rejects_truncated_nan_and_ascii_stls(self) -> None:
        nominal = cad.build_flange_stl_bytes(cad.params_from_spec(self.work_order), revision="Rev 2")

        # Truncated binary STL.
        with self.assertRaises(metrology.STLFormatError):
            metrology.parse_binary_stl(nominal[:-7])

        # NaN coordinate injected into first triangle.
        rec = list(struct.unpack_from("<12fH", nominal, 84))
        rec[3] = float("nan")
        nan_stl = nominal[:84] + struct.pack("<12fH", *rec) + nominal[134:]
        with self.assertRaises(metrology.STLFormatError):
            metrology.parse_binary_stl(nan_stl)

        # Genuine ASCII STL rejected cleanly with CLI exit code 1.
        ascii_stl = (
            b"solid fake_ascii\n"
            b"  facet normal 0 0 1\n"
            b"    outer loop\n"
            b"      vertex 0 0 0\n"
            b"      vertex 1 0 0\n"
            b"      vertex 0 1 0\n"
            b"    endloop\n"
            b"  endfacet\n"
            b"endsolid fake_ascii\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_path = Path(tmpdir) / "ascii.stl"
            bad_path.write_bytes(ascii_stl)
            res = self._run_cli(
                "proofforge.metrology",
                ["--stl", str(bad_path), "--spec", str(FIXTURE_PATH)],
            )
            self.assertEqual(res.returncode, 1)

    def test_virtual_fixture_asymmetric_and_non_collinear_holes(self) -> None:
        fixture_spec = self.work_order["spec"]["virtual_fixture"]

        # Non-collinear Y drift (+0.60 mm on right hole) creates a 0.050 mm CLASH under XY translation.
        h_left = metrology.DetectedBore(
            cx=-32.0, cy=0.0, diameter_mm=4.5, inscribed_diameter_mm=4.498,
            z_min_mm=0.0, z_max_mm=6.0, depth_mm=6.0,
            circularity_max_error_mm=0.0, circularity_rms_error_mm=0.0,
            inward_normal_alignment=-1.0, triangle_count=192,
        )
        h_right = metrology.DetectedBore(
            cx=32.0, cy=0.6, diameter_mm=4.5, inscribed_diameter_mm=4.498,
            z_min_mm=0.0, z_max_mm=6.0, depth_mm=6.0,
            circularity_max_error_mm=0.0, circularity_rms_error_mm=0.0,
            inward_normal_alignment=-1.0, triangle_count=192,
        )
        gg = metrology.evaluate_virtual_fixture([h_left, h_right], fixture_spec)
        self.assertEqual(gg["fit_status"], "CLASH")
        self.assertEqual(gg["status"], "FAIL")
        self.assertAlmostEqual(gg["required_shift_mm"], 0.3, places=4)
        self.assertAlmostEqual(gg["interference_per_side_mm"], 0.05, places=4)

        # Rigid shift of both holes together by (+1.5, -0.8) still FITS under optimal translation.
        h_shift_l = metrology.DetectedBore(
            cx=-30.5, cy=-0.8, diameter_mm=4.5, inscribed_diameter_mm=4.498,
            z_min_mm=0.0, z_max_mm=6.0, depth_mm=6.0,
            circularity_max_error_mm=0.0, circularity_rms_error_mm=0.0,
            inward_normal_alignment=-1.0, triangle_count=192,
        )
        h_shift_r = metrology.DetectedBore(
            cx=33.5, cy=-0.8, diameter_mm=4.5, inscribed_diameter_mm=4.498,
            z_min_mm=0.0, z_max_mm=6.0, depth_mm=6.0,
            circularity_max_error_mm=0.0, circularity_rms_error_mm=0.0,
            inward_normal_alignment=-1.0, triangle_count=192,
        )
        gg_fit = metrology.evaluate_virtual_fixture([h_shift_l, h_shift_r], fixture_spec)
        self.assertEqual(gg_fit["fit_status"], "FIT")
        self.assertAlmostEqual(gg_fit["clearance_margin_mm"], 0.25, places=4)
        self.assertAlmostEqual(gg_fit["optimal_translation_xy_mm"][0], -1.5, places=4)
        self.assertAlmostEqual(gg_fit["optimal_translation_xy_mm"][1], 0.8, places=4)

    def test_cad_validates_impossible_custom_geometry(self) -> None:
        # Pitch 82 mm puts holes at X=±41 mm with R=2.25 mm -> breaches X=±42 mm ear edge.
        bad_params = cad.params_from_spec(self.work_order, pitch_mm=82.0)
        with self.assertRaises(ValueError):
            cad.build_flange_stl_bytes(bad_params)

        # Custom --hole-mm CLI flag works cleanly and inspector detects the exact diameter.
        with tempfile.TemporaryDirectory() as tmpdir:
            custom_stl = Path(tmpdir) / "custom_hole.stl"
            res = self._run_cli(
                "proofforge.cad",
                [
                    "--spec", str(FIXTURE_PATH),
                    "--out", str(custom_stl),
                    "--hole-mm", "4.8",
                    "--revision", "Oversize Mount Holes",
                ],
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            rep = metrology.inspect_stl_file(custom_stl, FIXTURE_PATH)
            self.assertTrue(rep["geometry"]["watertight"])
            self.assertEqual(rep["checks"]["mounting_holes"]["status"], "FAIL")
            for hole in rep["checks"]["mounting_holes"]["holes"]:
                self.assertAlmostEqual(hole["measured_diameter_mm"], 4.8, places=3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
