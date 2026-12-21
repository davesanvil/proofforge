"""Independent raw-binary STL manifold and dimensional metrology inspector.

Parses IEEE-754 binary STL bytes directly via ``struct`` using only the Python
3.11+ standard library. Reconstructs every cylindrical bore strictly from raw
triangle geometry — without reading CAD generator parameters or trusting header
metadata — and evaluates a virtual mating fixture ("Ghost Gauge") interference
check against an immutable engineering specification.

Licensed under the Apache License, Version 2.0 (Copyright 2026 davesanvil).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

Point3D = tuple[float, float, float]
Triangle3D = tuple[Point3D, Point3D, Point3D]

WELD_GRID_MM = 1e-4
WELD_INV = 10_000  # Exact reciprocal of 1e-4 mm for deterministic integer keys.
ZERO_AREA_EPS = 1e-10


class STLFormatError(ValueError):
    """Raised when binary STL bytes are truncated, malformed, or contain non-finite floats."""


@dataclass(frozen=True)
class ParsedBinarySTL:
    """Raw binary STL payload unpacked directly from disk or memory."""

    header_bytes: bytes
    header_ascii: str
    header_starts_with_solid: bool
    byte_length: int
    artifact_sha256: str
    triangles: tuple[Triangle3D, ...]


@dataclass(frozen=True)
class DetectedBore:
    """Cylindrical bore reconstructed directly from raw STL wall triangles."""

    cx: float
    cy: float
    diameter_mm: float
    inscribed_diameter_mm: float
    z_min_mm: float
    z_max_mm: float
    depth_mm: float
    circularity_max_error_mm: float
    circularity_rms_error_mm: float
    inward_normal_alignment: float
    triangle_count: int


def extract_immutable_spec(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract only the immutable ``spec`` object, ignoring untrusted notes."""
    if not isinstance(payload, dict):
        raise ValueError("Specification JSON must be an object")
    spec = payload.get("spec", payload)
    if not isinstance(spec, dict):
        raise ValueError("Specification 'spec' field must be an object")
    return spec


def canonical_spec_sha256(spec: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest of the immutable engineering spec."""
    canonical = json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def parse_binary_stl(raw: bytes) -> ParsedBinarySTL:
    """Strictly parse raw IEEE-754 little-endian binary STL bytes.

    Handles binary STLs whose 80-byte header starts with ``solid `` by validating
    exact byte length ``84 + 50 * n_tri`` rather than sniffing header text.
    """
    if len(raw) < 84:
        raise STLFormatError(
            f"Binary STL too short: {len(raw)} bytes (minimum valid size is 84 bytes)"
        )

    header_bytes = raw[:80]
    (n_tri,) = struct.unpack_from("<I", raw, 80)
    expected_len = 84 + 50 * n_tri
    if len(raw) != expected_len:
        raise STLFormatError(
            f"Binary STL byte length mismatch: expected {expected_len} bytes for "
            f"{n_tri} triangles, got {len(raw)} bytes"
        )
    if n_tri == 0:
        raise STLFormatError("Binary STL contains zero triangles")

    triangles: list[Triangle3D] = []
    record_struct = struct.Struct("<12fH")
    offset = 84
    for idx in range(n_tri):
        vals = record_struct.unpack_from(raw, offset)
        offset += 50
        # Reject NaN/Inf in both stored facet normal and vertex coordinates.
        for fval in vals[:12]:
            if not math.isfinite(fval):
                raise STLFormatError(f"Non-finite IEEE-754 float in triangle {idx}")
        v0 = (vals[3], vals[4], vals[5])
        v1 = (vals[6], vals[7], vals[8])
        v2 = (vals[9], vals[10], vals[11])
        triangles.append((v0, v1, v2))

    header_ascii = "".join(
        chr(b) if 32 <= b <= 126 else " " for b in header_bytes
    ).strip()
    header_starts_with_solid = header_bytes[:6].lower() == b"solid "

    return ParsedBinarySTL(
        header_bytes=header_bytes,
        header_ascii=header_ascii,
        header_starts_with_solid=header_starts_with_solid,
        byte_length=len(raw),
        artifact_sha256=hashlib.sha256(raw).hexdigest(),
        triangles=tuple(triangles),
    )


def _r6(value: float) -> float:
    """Round to 6 decimal places and normalize IEEE negative zero (-0.0 -> 0.0)."""
    rounded = round(value, 6)
    return 0.0 if rounded == 0.0 else rounded


def _quantize_xyz(p: Point3D) -> tuple[int, int, int]:
    return (round(p[0] * WELD_INV), round(p[1] * WELD_INV), round(p[2] * WELD_INV))


def _quantize_xy(x: float, y: float) -> tuple[int, int]:
    return (round(x * WELD_INV), round(y * WELD_INV))


def _solve_linear_3x3(matrix: list[list[float]], rhs: list[float]) -> tuple[float, float, float] | None:
    """Solve a 3x3 linear system via Gaussian elimination with partial pivoting."""
    a = [row[:] + [rhs[i]] for i, row in enumerate(matrix)]
    for col in range(3):
        pivot_row = max(range(col, 3), key=lambda r: abs(a[r][col]))
        if abs(a[pivot_row][col]) < 1e-12:
            return None
        if pivot_row != col:
            a[col], a[pivot_row] = a[pivot_row], a[col]
        piv = a[col][col]
        for j in range(col, 4):
            a[col][j] /= piv
        for r in range(3):
            if r != col:
                factor = a[r][col]
                for j in range(col, 4):
                    a[r][j] -= factor * a[col][j]
    return (a[0][3], a[1][3], a[2][3])


def _fit_circle_kasa(points: Sequence[tuple[float, float]]) -> tuple[float, float, float] | None:
    """Fit an algebraic least-squares circle ``(cx, cy, radius)`` to 2D points.

    Centers coordinates around their mean before forming normal equations for
    numerical stability.
    """
    n = len(points)
    if n < 3:
        return None
    mx = sum(p[0] for p in points) / n
    my = sum(p[1] for p in points) / n

    suu = suv = svv = su = sv = 0.0
    rhs0 = rhs1 = rhs2 = 0.0
    for x, y in points:
        u = x - mx
        v = y - my
        s = u * u + v * v
        suu += u * u
        suv += u * v
        svv += v * v
        su += u
        sv += v
        rhs0 += u * s
        rhs1 += v * s
        rhs2 += s

    # Solve: 2*u*du + 2*v*dv + c = u^2 + v^2 -> let a=2*du, b=2*dv.
    sol = _solve_linear_3x3(
        [
            [suu, suv, su],
            [suv, svv, sv],
            [su, sv, float(n)],
        ],
        [rhs0, rhs1, rhs2],
    )
    if sol is None:
        return None
    a_coef, b_coef, c_coef = sol
    du = 0.5 * a_coef
    dv = 0.5 * b_coef
    r_sq = c_coef + du * du + dv * dv
    if r_sq <= 0.0 or not math.isfinite(r_sq):
        return None
    return (mx + du, my + dv, math.sqrt(r_sq))


def analyze_mesh_and_reconstruct_bores(
    parsed: ParsedBinarySTL,
) -> tuple[dict[str, Any], list[DetectedBore]]:
    """Compute exact mesh manifoldness, volume, bounds, and independent cylindrical bores."""
    x_min = y_min = z_min = math.inf
    x_max = y_max = z_max = -math.inf

    vertex_to_id: dict[tuple[int, int, int], int] = {}
    directed_edges: Counter[tuple[int, int]] = Counter()
    zero_area_triangles = 0
    signed_volume_6x = 0.0

    # Track vertical wall triangles (|nz| < 0.05) and their undirected edge adjacency
    # so disconnected vertical walls cluster cleanly into individual cylinders/perimeters.
    vertical_tris: list[int] = []
    tri_normals: dict[int, Point3D] = {}
    tri_areas: dict[int, float] = {}
    tri_qverts: dict[int, tuple[int, int, int]] = {}
    vert_edge_to_tris: dict[tuple[int, int], list[int]] = defaultdict(list)

    for tri_idx, (v0, v1, v2) in enumerate(parsed.triangles):
        for vx, vy, vz in (v0, v1, v2):
            if vx < x_min:
                x_min = vx
            if vx > x_max:
                x_max = vx
            if vy < y_min:
                y_min = vy
            if vy > y_max:
                y_max = vy
            if vz < z_min:
                z_min = vz
            if vz > z_max:
                z_max = vz

        q0, q1, q2 = _quantize_xyz(v0), _quantize_xyz(v1), _quantize_xyz(v2)
        i0 = vertex_to_id.setdefault(q0, len(vertex_to_id))
        i1 = vertex_to_id.setdefault(q1, len(vertex_to_id))
        i2 = vertex_to_id.setdefault(q2, len(vertex_to_id))

        e1x, e1y, e1z = v1[0] - v0[0], v1[1] - v0[1], v1[2] - v0[2]
        e2x, e2y, e2z = v2[0] - v0[0], v2[1] - v0[1], v2[2] - v0[2]
        cx = e1y * e2z - e1z * e2y
        cy = e1z * e2x - e1x * e2z
        cz = e1x * e2y - e1y * e2x
        cross_mag = math.sqrt(cx * cx + cy * cy + cz * cz)
        area = 0.5 * cross_mag

        # Divergence theorem: signed volume = sum(v0 . (v1 x v2)) / 6.
        signed_volume_6x += (
            v0[0] * (v1[1] * v2[2] - v1[2] * v2[1])
            + v0[1] * (v1[2] * v2[0] - v1[0] * v2[2])
            + v0[2] * (v1[0] * v2[1] - v1[1] * v2[0])
        )

        if i0 == i1 or i1 == i2 or i2 == i0 or area <= ZERO_AREA_EPS:
            zero_area_triangles += 1
        else:
            directed_edges[(i0, i1)] += 1
            directed_edges[(i1, i2)] += 1
            directed_edges[(i2, i0)] += 1

            nx, ny, nz = cx / cross_mag, cy / cross_mag, cz / cross_mag
            if abs(nz) < 0.05:
                vertical_tris.append(tri_idx)
                tri_normals[tri_idx] = (nx, ny, nz)
                tri_areas[tri_idx] = area
                tri_qverts[tri_idx] = (i0, i1, i2)
                for a, b in ((i0, i1), (i1, i2), (i2, i0)):
                    undir = (a, b) if a < b else (b, a)
                    vert_edge_to_tris[undir].append(tri_idx)

    # Evaluate directed half-edge pairing across all unique undirected edges.
    seen_undirected: set[tuple[int, int]] = set()
    open_edges = 0
    non_manifold_edges = 0
    for u, v in directed_edges:
        key = (u, v) if u < v else (v, u)
        if key in seen_undirected:
            continue
        seen_undirected.add(key)
        fwd = directed_edges.get((key[0], key[1]), 0)
        rev = directed_edges.get((key[1], key[0]), 0)
        if fwd == 1 and rev == 1:
            continue
        if fwd + rev == 1:
            open_edges += 1
        else:
            non_manifold_edges += 1

    volume_mm3 = signed_volume_6x / 6.0
    positive_volume = volume_mm3 > 0.0
    watertight = (
        open_edges == 0
        and non_manifold_edges == 0
        and zero_area_triangles == 0
        and positive_volume
    )

    # Cluster connected vertical wall triangles by shared vertical-wall edges.
    visited: set[int] = set()
    bores: list[DetectedBore] = []

    for seed in vertical_tris:
        if seed in visited:
            continue
        comp: list[int] = []
        queue: deque[int] = deque([seed])
        visited.add(seed)
        while queue:
            cur = queue.popleft()
            comp.append(cur)
            i0, i1, i2 = tri_qverts[cur]
            for a, b in ((i0, i1), (i1, i2), (i2, i0)):
                undir = (a, b) if a < b else (b, a)
                for nbr in vert_edge_to_tris[undir]:
                    if nbr not in visited:
                        visited.add(nbr)
                        queue.append(nbr)

        # A closed polygonal cylinder needs at least 12 triangles (6 quads).
        if len(comp) < 12:
            continue

        # Collect unique 2D XY ring vertices (welded on the 1e-4 mm grid) and Z extent.
        xy_acc: dict[tuple[int, int], list[float]] = {}
        comp_z_min = math.inf
        comp_z_max = -math.inf
        for tidx in comp:
            for vx, vy, vz in parsed.triangles[tidx]:
                if vz < comp_z_min:
                    comp_z_min = vz
                if vz > comp_z_max:
                    comp_z_max = vz
                kxy = _quantize_xy(vx, vy)
                bucket = xy_acc.get(kxy)
                if bucket is None:
                    xy_acc[kxy] = [vx, vy, 1.0]
                else:
                    bucket[0] += vx
                    bucket[1] += vy
                    bucket[2] += 1.0

        ring_pts = [(b[0] / b[2], b[1] / b[2]) for b in xy_acc.values()]
        if len(ring_pts) < 6:
            continue

        fit = _fit_circle_kasa(ring_pts)
        if fit is None:
            continue
        cx, cy, radius = fit
        if radius <= 1e-4:
            continue

        # Verify circularity across every vertex of the vertical wall component.
        errors = [abs(math.hypot(px - cx, py - cy) - radius) for px, py in ring_pts]
        max_err = max(errors)
        rms_err = math.sqrt(sum(e * e for e in errors) / len(errors))
        # Reject non-circular walls (such as the outer flange silhouette).
        if max_err > max(0.05, 0.02 * radius):
            continue

        # Verify full 360-degree angular coverage (reject partial fillets/arcs).
        angles = sorted(math.atan2(py - cy, px - cx) for px, py in ring_pts)
        max_gap = max(
            (angles[k + 1] - angles[k] for k in range(len(angles) - 1)),
            default=2.0 * math.pi,
        )
        wrap_gap = (angles[0] + 2.0 * math.pi) - angles[-1]
        if max(max_gap, wrap_gap) > math.radians(45.0):
            continue

        # Distinguish interior cylindrical bores (inward-facing normals) from exterior
        # bosses/collars (outward-facing normals) using area-weighted radial alignment.
        total_area = 0.0
        weighted_dot = 0.0
        inward_area = 0.0
        inscribed_radii: list[float] = []
        for tidx in comp:
            v0, v1, v2 = parsed.triangles[tidx]
            mx = (v0[0] + v1[0] + v2[0]) / 3.0
            my = (v0[1] + v1[1] + v2[1]) / 3.0
            rx, ry = mx - cx, my - cy
            rmag = math.hypot(rx, ry)
            if rmag <= 1e-9:
                continue
            nx, ny, _ = tri_normals[tidx]
            dot = (nx * rx + ny * ry) / rmag
            area = tri_areas[tidx]
            total_area += area
            weighted_dot += dot * area
            if dot < -0.5:
                inward_area += area
            inscribed_radii.append(rmag)

        if total_area <= 0.0:
            continue
        mean_alignment = weighted_dot / total_area
        # Interior bores must point radially inward (mean dot near -1.0).
        if mean_alignment > -0.85 or (inward_area / total_area) < 0.90:
            continue

        inscribed_d = 2.0 * (sum(inscribed_radii) / len(inscribed_radii))
        bores.append(
            DetectedBore(
                cx=cx,
                cy=cy,
                diameter_mm=2.0 * radius,
                inscribed_diameter_mm=inscribed_d,
                z_min_mm=comp_z_min,
                z_max_mm=comp_z_max,
                depth_mm=comp_z_max - comp_z_min,
                circularity_max_error_mm=max_err,
                circularity_rms_error_mm=rms_err,
                inward_normal_alignment=mean_alignment,
                triangle_count=len(comp),
            )
        )

    # Sort deterministically: largest diameter first, then left-to-right in X.
    bores.sort(key=lambda b: (-round(b.diameter_mm, 3), round(b.cx, 3), round(b.cy, 3)))

    geometry = {
        "byte_length": parsed.byte_length,
        "triangle_count": len(parsed.triangles),
        "header_ascii": parsed.header_ascii,
        "header_starts_with_solid": parsed.header_starts_with_solid,
        "weld_grid_mm": WELD_GRID_MM,
        "bounding_box_mm": {
            "x": {"min": _r6(x_min), "max": _r6(x_max), "span": _r6(x_max - x_min)},
            "y": {"min": _r6(y_min), "max": _r6(y_max), "span": _r6(y_max - y_min)},
            "z": {"min": _r6(z_min), "max": _r6(z_max), "span": _r6(z_max - z_min)},
        },
        "volume_mm3": _r6(volume_mm3),
        "positive_volume": positive_volume,
        "open_edges": open_edges,
        "non_manifold_edges": non_manifold_edges,
        "zero_area_triangles": zero_area_triangles,
        "watertight": watertight,
    }
    return geometry, bores


def evaluate_virtual_fixture(
    mounting_holes: Sequence[DetectedBore],
    fixture_spec: dict[str, Any],
) -> dict[str, Any]:
    """Run the Virtual Mating Fixture ("Ghost Gauge") check under optimal XY translation.

    Finds the minimax rigid XY translation ``t*`` maximizing minimum radial clearance
    across both mounting holes against fixed locating pins. When holes are symmetric
    and collinear on Y=0, this reduces identically to:
      radial_clearance = (d_hole - d_pin) / 2
      required_shift   = |measured_pitch - gauge_pitch| / 2
      interference     = max(0, required_shift - radial_clearance)
    while also catching asymmetric diameters or non-collinear Y drift.
    """
    gauge_name = str(fixture_spec.get("name", "Ghost Gauge"))
    pin_diameter = float(fixture_spec.get("pin_diameter_mm", 4.0))
    gauge_pitch = float(fixture_spec.get("pin_pitch_mm", 64.0))
    pin_centers_raw = fixture_spec.get(
        "pin_centers_xy_mm",
        [[-gauge_pitch / 2.0, 0.0], [gauge_pitch / 2.0, 0.0]],
    )
    min_clearance = float(fixture_spec.get("min_clearance_mm", 0.0))

    if len(mounting_holes) != 2 or len(pin_centers_raw) != 2:
        return {
            "status": "FAIL",
            "fit_status": "CLASH",
            "gauge_name": gauge_name,
            "pin_diameter_mm": pin_diameter,
            "gauge_pitch_mm": gauge_pitch,
            "reason": f"Expected 2 mounting holes for virtual fixture, detected {len(mounting_holes)}",
            "radial_clearance_mm": None,
            "required_shift_mm": None,
            "clearance_margin_mm": None,
            "interference_per_side_mm": None,
            "optimal_translation_xy_mm": None,
            "per_hole": [],
        }

    # Pair holes to pins in ascending X order (left-to-right).
    holes_sorted = sorted(mounting_holes, key=lambda h: (h.cx, h.cy))
    pins_sorted = sorted(
        [(float(p[0]), float(p[1])) for p in pin_centers_raw],
        key=lambda p: (p[0], p[1]),
    )

    h1, h2 = holes_sorted
    p1, p2 = pins_sorted
    c1 = 0.5 * (h1.diameter_mm - pin_diameter)
    c2 = 0.5 * (h2.diameter_mm - pin_diameter)

    # Required part translation to center each hole individually on its pin.
    e1 = (p1[0] - h1.cx, p1[1] - h1.cy)
    e2 = (p2[0] - h2.cx, p2[1] - h2.cy)
    dx = e2[0] - e1[0]
    dy = e2[1] - e1[1]
    dist_e = math.hypot(dx, dy)

    if dist_e <= 1e-12:
        tx, ty = e1
    else:
        # Optimal translation along segment e1 -> e2 equalizes margins m1(s) = m2(s).
        s = (dist_e + c1 - c2) / (2.0 * dist_e)
        s = max(0.0, min(1.0, s))
        tx = e1[0] + s * dx
        ty = e1[1] + s * dy

    per_hole: list[dict[str, Any]] = []
    worst_margin = math.inf
    max_interference = 0.0
    max_required_shift = 0.0

    for idx, (hole, pin, radial_clear) in enumerate(((h1, p1, c1), (h2, p2, c2))):
        aligned_x = hole.cx + tx
        aligned_y = hole.cy + ty
        shift = math.hypot(aligned_x - pin[0], aligned_y - pin[1])
        margin = radial_clear - shift
        interference = max(0.0, -margin)
        if margin < worst_margin:
            worst_margin = margin
        if interference > max_interference:
            max_interference = interference
        if shift > max_required_shift:
            max_required_shift = shift
        per_hole.append(
            {
                "hole_index": idx,
                "label": "left" if idx == 0 else "right",
                "pin_center_xy_mm": [_r6(pin[0]), _r6(pin[1])],
                "measured_hole_center_xy_mm": [_r6(hole.cx), _r6(hole.cy)],
                "aligned_hole_center_xy_mm": [_r6(aligned_x), _r6(aligned_y)],
                "measured_hole_diameter_mm": _r6(hole.diameter_mm),
                "radial_clearance_mm": _r6(radial_clear),
                "required_shift_mm": _r6(shift),
                "clearance_margin_mm": _r6(margin),
                "interference_mm": _r6(interference),
                "fit_status": "FIT" if margin >= min_clearance - 1e-9 else "CLASH",
            }
        )

    fits = worst_margin >= (min_clearance - 1e-9)
    return {
        "status": "PASS" if fits else "FAIL",
        "fit_status": "FIT" if fits else "CLASH",
        "gauge_name": gauge_name,
        "pin_diameter_mm": _r6(pin_diameter),
        "gauge_pitch_mm": _r6(gauge_pitch),
        "radial_clearance_mm": _r6(min(c1, c2)),
        "required_shift_mm": _r6(max_required_shift),
        "clearance_margin_mm": _r6(worst_margin),
        "interference_per_side_mm": _r6(max_interference),
        "optimal_translation_xy_mm": [_r6(tx), _r6(ty)],
        "per_hole": per_hole,
    }


def inspect_stl_bytes(
    raw_stl: bytes,
    spec_or_work_order: dict[str, Any],
    *,
    artifact_path: str | None = None,
) -> dict[str, Any]:
    """Run full independent binary STL metrology inspection against an immutable spec."""
    spec = extract_immutable_spec(spec_or_work_order)
    spec_digest = canonical_spec_sha256(spec)
    parsed = parse_binary_stl(raw_stl)
    geometry, bores = analyze_mesh_and_reconstruct_bores(parsed)

    # 1. Manifold & bounding-box check.
    expected_span = [
        float(spec.get("overall_length_mm", 84.0)),
        float(spec.get("overall_width_mm", 40.0)),
        float(spec.get("overall_height_mm", 16.0)),
    ]
    bbox_tol = float(spec.get("bounding_box_tolerance_mm", 0.10))
    bbox = geometry["bounding_box_mm"]
    measured_span = [bbox["x"]["span"], bbox["y"]["span"], bbox["z"]["span"]]
    bbox_span_ok = all(
        abs(m - e) <= bbox_tol for m, e in zip(measured_span, expected_span)
    )
    bbox_base_ok = abs(bbox["z"]["min"] - 0.0) <= bbox_tol
    bbox_center_ok = (
        abs(0.5 * (bbox["x"]["min"] + bbox["x"]["max"])) <= bbox_tol
        and abs(0.5 * (bbox["y"]["min"] + bbox["y"]["max"])) <= bbox_tol
    )
    bounding_box_ok = bbox_span_ok and bbox_base_ok and bbox_center_ok
    manifold_pass = bool(geometry["watertight"] and bounding_box_ok)

    manifold_check = {
        "status": "PASS" if manifold_pass else "FAIL",
        "watertight": geometry["watertight"],
        "positive_volume": geometry["positive_volume"],
        "volume_mm3": geometry["volume_mm3"],
        "open_edges": geometry["open_edges"],
        "non_manifold_edges": geometry["non_manifold_edges"],
        "zero_area_triangles": geometry["zero_area_triangles"],
        "bounding_box_ok": bounding_box_ok,
        "measured_span_mm": measured_span,
        "expected_span_mm": expected_span,
        "tolerance_mm": bbox_tol,
    }

    # 2. Classify independently reconstructed cylindrical bores into sensor bore vs mounting holes.
    sb_spec = spec.get("sensor_bore", {})
    mh_spec = spec.get("mounting_holes", {})
    sb_nom_d = float(sb_spec.get("nominal_diameter_mm", 22.0))
    sb_tol = float(sb_spec.get("tolerance_mm", 0.05))
    sb_nom_xy = sb_spec.get("center_xy_mm", [0.0, 0.0])
    sb_pos_tol = float(sb_spec.get("position_tolerance_mm", 0.05))
    sb_z_min = float(sb_spec.get("z_min_mm", 0.0))
    sb_z_max = float(sb_spec.get("z_max_mm", 16.0))

    mh_count = int(mh_spec.get("count", 2))
    mh_nom_d = float(mh_spec.get("nominal_diameter_mm", 4.5))
    mh_tol = float(mh_spec.get("tolerance_mm", 0.05))
    mh_nom_pitch = float(mh_spec.get("nominal_pitch_mm", 64.0))
    mh_pitch_tol = float(mh_spec.get("pitch_tolerance_mm", 0.10))
    mh_nom_y = float(mh_spec.get("nominal_y_mm", 0.0))
    mh_y_tol = float(mh_spec.get("y_tolerance_mm", 0.05))
    mh_z_min = float(mh_spec.get("z_min_mm", 0.0))
    mh_z_max = float(mh_spec.get("z_max_mm", 6.0))

    # Split detected bores by proximity to nominal sensor vs mounting diameters so
    # out-of-tolerance bores (e.g. an undersized 21.2 mm sensor bore) are still
    # classified accurately and reported with exact deviation.
    diameter_midpoint = 0.5 * (sb_nom_d + mh_nom_d)
    sensor_candidates = [b for b in bores if b.diameter_mm >= diameter_midpoint]
    mount_candidates = sorted(
        [b for b in bores if b.diameter_mm < diameter_midpoint],
        key=lambda b: (b.cx, b.cy),
    )

    # 3. Sensor bore check.
    if len(sensor_candidates) == 1:
        sb = sensor_candidates[0]
        sb_dev = sb.diameter_mm - sb_nom_d
        sb_offset = math.hypot(sb.cx - float(sb_nom_xy[0]), sb.cy - float(sb_nom_xy[1]))
        sb_depth_ok = abs(sb.z_min_mm - sb_z_min) <= 0.05 and abs(sb.z_max_mm - sb_z_max) <= 0.05
        sb_pass = (
            abs(sb_dev) <= sb_tol
            and sb_offset <= sb_pos_tol
            and sb_depth_ok
        )
        sensor_bore_check: dict[str, Any] = {
            "status": "PASS" if sb_pass else "FAIL",
            "detected": True,
            "nominal_diameter_mm": sb_nom_d,
            "measured_diameter_mm": _r6(sb.diameter_mm),
            "deviation_mm": _r6(sb_dev),
            "tolerance_mm": sb_tol,
            "center_xy_mm": [_r6(sb.cx), _r6(sb.cy)],
            "center_offset_mm": _r6(sb_offset),
            "position_tolerance_mm": sb_pos_tol,
            "z_min_mm": _r6(sb.z_min_mm),
            "z_max_mm": _r6(sb.z_max_mm),
            "depth_mm": _r6(sb.depth_mm),
            "expected_depth_mm": _r6(sb_z_max - sb_z_min),
            "depth_ok": sb_depth_ok,
        }
    else:
        sensor_bore_check = {
            "status": "FAIL",
            "detected": False,
            "detected_count": len(sensor_candidates),
            "nominal_diameter_mm": sb_nom_d,
            "tolerance_mm": sb_tol,
            "reason": f"Expected 1 central sensor bore, detected {len(sensor_candidates)}",
        }

    # 4. Mounting holes check.
    mh_entries: list[dict[str, Any]] = []
    mh_all_ok = len(mount_candidates) == mh_count
    for idx, hole in enumerate(mount_candidates):
        d_dev = hole.diameter_mm - mh_nom_d
        y_dev = hole.cy - mh_nom_y
        depth_ok = abs(hole.z_min_mm - mh_z_min) <= 0.05 and abs(hole.z_max_mm - mh_z_max) <= 0.05
        hole_ok = abs(d_dev) <= mh_tol and abs(y_dev) <= mh_y_tol and depth_ok
        if not hole_ok:
            mh_all_ok = False
        mh_entries.append(
            {
                "hole_index": idx,
                "label": "left" if idx == 0 else ("right" if idx == 1 else f"hole_{idx}"),
                "status": "PASS" if hole_ok else "FAIL",
                "measured_diameter_mm": _r6(hole.diameter_mm),
                "deviation_mm": _r6(d_dev),
                "center_xy_mm": [_r6(hole.cx), _r6(hole.cy)],
                "y_deviation_mm": _r6(y_dev),
                "z_min_mm": _r6(hole.z_min_mm),
                "z_max_mm": _r6(hole.z_max_mm),
                "depth_mm": _r6(hole.depth_mm),
                "depth_ok": depth_ok,
            }
        )

    mounting_holes_check = {
        "status": "PASS" if mh_all_ok else "FAIL",
        "expected_count": mh_count,
        "detected_count": len(mount_candidates),
        "nominal_diameter_mm": mh_nom_d,
        "tolerance_mm": mh_tol,
        "y_tolerance_mm": mh_y_tol,
        "holes": mh_entries,
    }

    # 5. Mounting pitch check.
    if len(mount_candidates) == 2:
        h1, h2 = mount_candidates
        measured_pitch = math.hypot(h2.cx - h1.cx, h2.cy - h1.cy)
        pitch_dev = measured_pitch - mh_nom_pitch
        pitch_pass = abs(pitch_dev) <= mh_pitch_tol
        mounting_pitch_check: dict[str, Any] = {
            "status": "PASS" if pitch_pass else "FAIL",
            "nominal_pitch_mm": mh_nom_pitch,
            "measured_pitch_mm": _r6(measured_pitch),
            "pitch_deviation_mm": _r6(pitch_dev),
            "tolerance_mm": mh_pitch_tol,
        }
    else:
        mounting_pitch_check = {
            "status": "FAIL",
            "nominal_pitch_mm": mh_nom_pitch,
            "measured_pitch_mm": None,
            "pitch_deviation_mm": None,
            "tolerance_mm": mh_pitch_tol,
            "reason": f"Cannot compute mounting pitch: expected 2 mounting holes, detected {len(mount_candidates)}",
        }

    # 6. Virtual Mating Fixture ("Ghost Gauge") check.
    ghost_gauge = evaluate_virtual_fixture(mount_candidates, spec.get("virtual_fixture", {}))

    checks = {
        "manifold": manifold_check,
        "sensor_bore": sensor_bore_check,
        "mounting_holes": mounting_holes_check,
        "mounting_pitch": mounting_pitch_check,
        "virtual_fixture": ghost_gauge,
    }
    all_passed = all(c["status"] == "PASS" for c in checks.values())
    verdict = "PASS" if all_passed else "FAIL"

    failed_names = [name for name, chk in checks.items() if chk["status"] != "PASS"]
    if all_passed:
        pitch_str = f"{mounting_pitch_check['measured_pitch_mm']:.3f} mm"
        summary = (
            f"PASS: watertight mesh ({geometry['triangle_count']} tris), "
            f"pitch {pitch_str}, virtual fixture FIT "
            f"(clearance {ghost_gauge['clearance_margin_mm']:.3f} mm)."
        )
    else:
        summary = f"FAIL: checks failed [{', '.join(failed_names)}]."

    detected_bores_out: list[dict[str, Any]] = []
    for b in bores:
        role = "sensor_bore" if b.diameter_mm >= diameter_midpoint else "mounting_hole"
        detected_bores_out.append(
            {
                "role": role,
                "center_xy_mm": [_r6(b.cx), _r6(b.cy)],
                "diameter_mm": _r6(b.diameter_mm),
                "inscribed_diameter_mm": _r6(b.inscribed_diameter_mm),
                "z_min_mm": _r6(b.z_min_mm),
                "z_max_mm": _r6(b.z_max_mm),
                "depth_mm": _r6(b.depth_mm),
                "circularity_max_error_mm": _r6(b.circularity_max_error_mm),
                "circularity_rms_error_mm": _r6(b.circularity_rms_error_mm),
                "inward_normal_alignment": _r6(b.inward_normal_alignment),
                "triangle_count": b.triangle_count,
            }
        )

    return {
        "schema_version": "1.0",
        "inspector": "proofforge.metrology",
        "order_id": str(spec_or_work_order.get("order_id") or spec.get("order_id") or ""),
        "part_name": str(spec.get("part_name", "Unknown Part")),
        "part_number": str(spec.get("part_number", "")),
        "artifact_path": artifact_path,
        "artifact_sha256": parsed.artifact_sha256,
        "spec_sha256": spec_digest,
        "verdict": verdict,
        "summary": summary,
        "geometry": geometry,
        "checks": checks,
        "detected_bores": detected_bores_out,
        "ghost_gauge": ghost_gauge,
        "notes": [
            "Reported deviations such as 0.000 mm represent measured digital mesh deviation at displayed precision (0.001 mm), not physical manufacturing or print-bed accuracy.",
            "All cylindrical bores were reconstructed independently from raw binary STL triangle geometry without reading CAD generator parameters or trusting header metadata.",
        ],
    }


def inspect_stl_file(stl_path: str | Path, spec_path: str | Path) -> dict[str, Any]:
    """Load an STL file and engineering spec JSON from disk and run full inspection."""
    stl_p = Path(stl_path)
    spec_p = Path(spec_path)
    raw_stl = stl_p.read_bytes()
    spec_payload = json.loads(spec_p.read_text(encoding="utf-8"))
    return inspect_stl_bytes(raw_stl, spec_payload, artifact_path=str(stl_p))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m proofforge.metrology",
        description="Inspect a raw binary STL against an immutable engineering specification.",
    )
    parser.add_argument("--stl", type=Path, required=True, help="Path to binary STL artifact.")
    parser.add_argument("--spec", type=Path, required=True, help="Path to work order or engineering spec JSON.")
    parser.add_argument("--out", type=Path, default=None, help="Optional path to write JSON report.")

    args = parser.parse_args(argv)
    try:
        report = inspect_stl_file(args.stl, args.spec)
    except (OSError, ValueError, json.JSONDecodeError, STLFormatError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    rendered = json.dumps(report, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["verdict"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
