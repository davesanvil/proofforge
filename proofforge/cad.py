"""Zero-dependency parametric binary STL generator for the Polaris Sensor Flange.

Generates exact, watertight, positively-oriented IEEE-754 binary STL meshes using
only the Python 3.11+ standard library.

Design notes:
- The outer base silhouette is the exact C1 convex hull of three circles: a central
  hub (R=20 mm at (0, 0)) and two mounting ears (R=10 mm at (±32, 0)), joined by
  analytically computed tangent lines (cos(theta) = (R0 - R1) / d = 10/32).
- To guarantee zero open edges, zero non-manifold edges, and zero T-junctions
  without an external meshing kernel, planar faces with three disjoint circular
  holes are partitioned along two vertical dividers (X = ±x_split) whose vertices
  are baked directly into the shared outer silhouette loop. Each resulting convex
  sub-region contains exactly one circular hole and is triangulated via an O(m+n)
  angular two-pointer ring merge whose half-edges cancel identically.
- Inspired by deterministic verification-first parametric CAD workflows.

Licensed under the Apache License, Version 2.0 (Copyright 2026 davesanvil).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

Point2D = tuple[float, float]
Point3D = tuple[float, float, float]
Triangle3D = tuple[Point3D, Point3D, Point3D]


@dataclass(frozen=True)
class FlangeParams:
    """Immutable geometric parameters for a Polaris Sensor Flange build."""

    part_name: str = "Polaris Sensor Flange"
    base_thickness_mm: float = 6.0
    center_hub_radius_mm: float = 20.0
    end_ear_radius_mm: float = 10.0
    end_ear_center_x_mm: float = 32.0
    collar_outer_diameter_mm: float = 34.0
    collar_height_mm: float = 10.0
    collar_top_chamfer_mm: float = 1.0
    sensor_bore_diameter_mm: float = 22.0
    mounting_hole_diameter_mm: float = 4.5
    mounting_pitch_mm: float = 64.0
    angular_segments: int = 96

    @property
    def overall_height_mm(self) -> float:
        return self.base_thickness_mm + self.collar_height_mm

    @property
    def collar_outer_radius_mm(self) -> float:
        return self.collar_outer_diameter_mm / 2.0

    @property
    def collar_top_radius_mm(self) -> float:
        return self.collar_outer_radius_mm - self.collar_top_chamfer_mm

    @property
    def sensor_bore_radius_mm(self) -> float:
        return self.sensor_bore_diameter_mm / 2.0

    @property
    def mounting_hole_radius_mm(self) -> float:
        return self.mounting_hole_diameter_mm / 2.0

    @property
    def mounting_hole_x_mm(self) -> float:
        return self.mounting_pitch_mm / 2.0


def extract_spec_dict(payload: dict[str, Any]) -> dict[str, Any]:
    """Return the immutable ``spec`` section from a work order or raw spec dict.

    Untrusted fields such as ``untrusted_customer_notes`` are intentionally never
    read or propagated by the CAD generator.
    """
    if not isinstance(payload, dict):
        raise ValueError("Spec payload must be a JSON object")
    spec = payload.get("spec", payload)
    if not isinstance(spec, dict):
        raise ValueError("Spec section must be a JSON object")
    return spec


def params_from_spec(
    spec_or_work_order: dict[str, Any],
    *,
    pitch_mm: float | None = None,
    bore_mm: float | None = None,
    hole_mm: float | None = None,
    segments: int | None = None,
) -> FlangeParams:
    """Build ``FlangeParams`` from a work-order/spec dict plus optional overrides."""
    spec = extract_spec_dict(spec_or_work_order)
    sensor_bore = spec.get("sensor_bore", {})
    mounting_holes = spec.get("mounting_holes", {})

    return FlangeParams(
        part_name=str(spec.get("part_name", "Polaris Sensor Flange")),
        base_thickness_mm=float(spec.get("base_thickness_mm", 6.0)),
        center_hub_radius_mm=float(spec.get("center_hub_radius_mm", 20.0)),
        end_ear_radius_mm=float(spec.get("end_ear_radius_mm", 10.0)),
        end_ear_center_x_mm=float(spec.get("end_ear_center_x_mm", 32.0)),
        collar_outer_diameter_mm=float(spec.get("collar_outer_diameter_mm", 34.0)),
        collar_height_mm=float(spec.get("collar_height_mm", 10.0)),
        collar_top_chamfer_mm=float(spec.get("collar_top_chamfer_mm", 1.0)),
        sensor_bore_diameter_mm=float(
            bore_mm
            if bore_mm is not None
            else sensor_bore.get("nominal_diameter_mm", 22.0)
        ),
        mounting_hole_diameter_mm=float(
            hole_mm
            if hole_mm is not None
            else mounting_holes.get("nominal_diameter_mm", 4.5)
        ),
        mounting_pitch_mm=float(
            pitch_mm
            if pitch_mm is not None
            else mounting_holes.get("nominal_pitch_mm", 64.0)
        ),
        angular_segments=int(
            segments if segments is not None else spec.get("angular_segments", 96)
        ),
    )


def _f32(value: float) -> float:
    """Round a Python float to exact IEEE-754 binary32 precision.

    Snapping vertices to binary32 before triangulation and normal evaluation
    guarantees that every facet normal written to binary STL matches the exact
    on-disk vertex coordinates and prevents post-serialization zero-area faces.
    """
    return struct.unpack("<f", struct.pack("<f", value))[0]


def _orient2d(a: Point2D, b: Point2D, c: Point2D) -> float:
    """Return twice the signed area of 2D triangle (a, b, c); positive if CCW."""
    return (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])


def _compute_tangent_geometry(params: FlangeParams) -> tuple[float, float, float, float, float, float]:
    """Compute exact external common tangent parameters between hub and ear circles.

    Returns ``(theta_t, x0, y0, x1, y1, x_split)`` where:
    - ``theta_t`` is the outward normal angle of the upper-right tangent in (0, pi/2).
    - ``(x0, y0)`` is the Q1 tangency point on the central hub circle.
    - ``(x1, y1)`` is the Q1 tangency point on the right ear circle.
    - ``x_split`` is the vertical partition plane separating center and ear zones.
    """
    r0 = params.center_hub_radius_mm
    r1 = params.end_ear_radius_mm
    d = params.end_ear_center_x_mm

    if r0 <= r1 or d <= (r0 - r1):
        raise ValueError(
            "Invalid flange proportions: require center_hub_radius > end_ear_radius "
            "and end_ear_center_x > center_hub_radius - end_ear_radius"
        )

    cos_t = (r0 - r1) / d
    sin_t = math.sqrt(max(0.0, 1.0 - cos_t * cos_t))
    theta_t = math.acos(cos_t)

    x0 = r0 * cos_t
    y0 = r0 * sin_t
    x1 = d + r1 * cos_t
    y1 = r1 * sin_t

    min_split = max(x0 + 0.5, params.collar_outer_radius_mm + 0.5)
    max_split = min(x1 - 0.5, params.mounting_hole_x_mm - params.mounting_hole_radius_mm - 0.5)
    if min_split >= max_split:
        raise ValueError(
            f"Mounting holes (pitch={params.mounting_pitch_mm} mm, "
            f"diameter={params.mounting_hole_diameter_mm} mm) do not clear the "
            f"central collar (OD={params.collar_outer_diameter_mm} mm) cleanly."
        )
    x_split = 0.5 * (min_split + max_split)
    return theta_t, x0, y0, x1, y1, x_split


def validate_params(params: FlangeParams) -> None:
    """Validate geometric clearances so invalid inputs fail fast instead of self-intersecting."""
    positive_fields = (
        ("base_thickness_mm", params.base_thickness_mm),
        ("center_hub_radius_mm", params.center_hub_radius_mm),
        ("end_ear_radius_mm", params.end_ear_radius_mm),
        ("end_ear_center_x_mm", params.end_ear_center_x_mm),
        ("collar_outer_diameter_mm", params.collar_outer_diameter_mm),
        ("collar_height_mm", params.collar_height_mm),
        ("sensor_bore_diameter_mm", params.sensor_bore_diameter_mm),
        ("mounting_hole_diameter_mm", params.mounting_hole_diameter_mm),
        ("mounting_pitch_mm", params.mounting_pitch_mm),
    )
    for name, val in positive_fields:
        if not math.isfinite(val) or val <= 0.0:
            raise ValueError(f"{name} must be a finite positive number (got {val})")

    if not math.isfinite(params.collar_top_chamfer_mm) or params.collar_top_chamfer_mm < 0.0:
        raise ValueError("collar_top_chamfer_mm must be finite and >= 0")
    if params.collar_top_chamfer_mm >= params.collar_height_mm:
        raise ValueError("collar_top_chamfer_mm must be strictly less than collar_height_mm")
    if params.angular_segments < 16:
        raise ValueError("angular_segments must be at least 16")

    # Ensure collar sits strictly inside the central hub and bore clears the chamfered top.
    if params.collar_outer_radius_mm >= params.center_hub_radius_mm - 0.25:
        raise ValueError("Collar outer radius must stay strictly inside center hub radius")
    if params.sensor_bore_radius_mm >= params.collar_top_radius_mm - 0.25:
        raise ValueError("Sensor bore radius must stay strictly inside chamfered collar top")

    # Ensure tangent separation and mounting hole wall clearance on both ear and tangent sides.
    theta_t, _, _, _, _, _ = _compute_tangent_geometry(params)
    hx = params.mounting_hole_x_mm
    hr = params.mounting_hole_radius_mm
    d = params.end_ear_center_x_mm
    r1 = params.end_ear_radius_mm
    r0 = params.center_hub_radius_mm

    # Distance from hole center (hx, 0) to the right ear outer boundary along +X.
    outer_wall = (d + r1) - (hx + hr)
    if outer_wall < 0.5:
        raise ValueError(
            f"Mounting hole breaches outer ear edge (remaining wall {outer_wall:.3f} mm < 0.5 mm)"
        )

    # Perpendicular distance from (hx, 0) to the upper/lower tangent line: p . u = r0.
    cos_t = math.cos(theta_t)
    tangent_clearance = (r0 - hx * cos_t) - hr
    if tangent_clearance < 0.5:
        raise ValueError(
            f"Mounting hole breaches tangent shoulder (clearance {tangent_clearance:.3f} mm < 0.5 mm)"
        )


def _lerp_segment(a: Point2D, b: Point2D, steps: int, *, include_start: bool, include_end: bool) -> list[Point2D]:
    """Sample a straight 2D line segment into ``steps`` equal intervals."""
    start_idx = 0 if include_start else 1
    end_idx = steps if include_end else steps - 1
    pts: list[Point2D] = []
    for k in range(start_idx, end_idx + 1):
        t = k / steps
        pts.append((a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t))
    return pts


def _sample_arc(
    cx: float,
    cy: float,
    radius: float,
    a0: float,
    a1: float,
    steps: int,
    *,
    include_start: bool,
    include_end: bool,
) -> list[Point2D]:
    """Sample a circular arc from angle ``a0`` to ``a1`` in ``steps`` equal intervals."""
    start_idx = 0 if include_start else 1
    end_idx = steps if include_end else steps - 1
    pts: list[Point2D] = []
    for k in range(start_idx, end_idx + 1):
        ang = a0 + (a1 - a0) * (k / steps)
        pts.append((cx + radius * math.cos(ang), cy + radius * math.sin(ang)))
    return pts


def _circle_ring_ccw(cx: float, cy: float, radius: float, segments: int) -> list[Point2D]:
    """Sample a closed CCW circle ring with exact cardinal points when segments % 4 == 0."""
    return [
        (
            _f32(cx + radius * math.cos(2.0 * math.pi * i / segments)),
            _f32(cy + radius * math.sin(2.0 * math.pi * i / segments)),
        )
        for i in range(segments)
    ]


def _build_flange_zones(
    params: FlangeParams,
) -> tuple[list[Point2D], list[Point2D], list[Point2D], list[Point2D]]:
    """Build the outer silhouette loop and its three exact convex sub-polygons.

    Returns ``(outer_loop, left_zone, center_zone, right_zone)``, all ordered CCW
    with exact shared binary32 vertices along the ``X = ±x_split`` dividers.
    """
    theta_t, x0, y0, x1, y1, x_split = _compute_tangent_geometry(params)
    r0 = params.center_hub_radius_mm
    r1 = params.end_ear_radius_mm
    d = params.end_ear_center_x_mm

    # Interpolate exact Y on the upper-right tangent line at X = x_split.
    t_split = (x_split - x0) / (x1 - x0)
    y_split = y0 + t_split * (y1 - y0)

    # Scale boundary subdivisions proportionally to angular_segments while keeping
    # cardinal extrema (0, pi/2, pi, 3*pi/2) as exact vertices on the silhouette.
    ear_half = max(6, round(params.angular_segments * (theta_t / (2.0 * math.pi))))
    hub_half = max(4, round(params.angular_segments * ((0.5 * math.pi - theta_t) / (2.0 * math.pi))))
    tan_outer_steps = 6
    tan_inner_steps = 8
    divider_steps = 12

    def snap(pts: Sequence[Point2D]) -> list[Point2D]:
        return [(_f32(x), _f32(y)) for x, y in pts]

    # Exact named junction points (snapped once so all zones share bit-identical coordinates).
    p_r_bot_tan = (_f32(x1), _f32(-y1))
    p_r_mid = (_f32(d + r1), _f32(0.0))
    p_r_top_tan = (_f32(x1), _f32(y1))
    p_rs_top = (_f32(x_split), _f32(y_split))
    p_rs_bot = (_f32(x_split), _f32(-y_split))

    p_c_ur_tan = (_f32(x0), _f32(y0))
    p_c_top = (_f32(0.0), _f32(r0))
    p_c_ul_tan = (_f32(-x0), _f32(y0))

    p_ls_top = (_f32(-x_split), _f32(y_split))
    p_ls_bot = (_f32(-x_split), _f32(-y_split))
    p_l_top_tan = (_f32(-x1), _f32(y1))
    p_l_mid = (_f32(-(d + r1)), _f32(0.0))
    p_l_bot_tan = (_f32(-x1), _f32(-y1))

    p_c_ll_tan = (_f32(-x0), _f32(-y0))
    p_c_bot = (_f32(0.0), _f32(-r0))
    p_c_lr_tan = (_f32(x0), _f32(-y0))

    # Build each boundary chain strictly CCW (excluding its final endpoint when concatenating).
    right_ear_lower = [p_r_bot_tan] + snap(
        _sample_arc(d, 0.0, r1, -theta_t, 0.0, ear_half, include_start=False, include_end=False)
    )
    right_ear_upper = [p_r_mid] + snap(
        _sample_arc(d, 0.0, r1, 0.0, theta_t, ear_half, include_start=False, include_end=False)
    )
    ur_tan_outer = [p_r_top_tan] + snap(
        _lerp_segment(p_r_top_tan, p_rs_top, tan_outer_steps, include_start=False, include_end=False)
    )
    ur_tan_inner = [p_rs_top] + snap(
        _lerp_segment(p_rs_top, p_c_ur_tan, tan_inner_steps, include_start=False, include_end=False)
    )

    hub_upper_right = [p_c_ur_tan] + snap(
        _sample_arc(0.0, 0.0, r0, theta_t, 0.5 * math.pi, hub_half, include_start=False, include_end=False)
    )
    hub_upper_left = [p_c_top] + snap(
        _sample_arc(0.0, 0.0, r0, 0.5 * math.pi, math.pi - theta_t, hub_half, include_start=False, include_end=False)
    )
    ul_tan_inner = [p_c_ul_tan] + snap(
        _lerp_segment(p_c_ul_tan, p_ls_top, tan_inner_steps, include_start=False, include_end=False)
    )
    ul_tan_outer = [p_ls_top] + snap(
        _lerp_segment(p_ls_top, p_l_top_tan, tan_outer_steps, include_start=False, include_end=False)
    )

    left_ear_upper = [p_l_top_tan] + snap(
        _sample_arc(-d, 0.0, r1, math.pi - theta_t, math.pi, ear_half, include_start=False, include_end=False)
    )
    left_ear_lower = [p_l_mid] + snap(
        _sample_arc(-d, 0.0, r1, math.pi, math.pi + theta_t, ear_half, include_start=False, include_end=False)
    )
    ll_tan_outer = [p_l_bot_tan] + snap(
        _lerp_segment(p_l_bot_tan, p_ls_bot, tan_outer_steps, include_start=False, include_end=False)
    )
    ll_tan_inner = [p_ls_bot] + snap(
        _lerp_segment(p_ls_bot, p_c_ll_tan, tan_inner_steps, include_start=False, include_end=False)
    )

    hub_lower_left = [p_c_ll_tan] + snap(
        _sample_arc(0.0, 0.0, r0, math.pi + theta_t, 1.5 * math.pi, hub_half, include_start=False, include_end=False)
    )
    hub_lower_right = [p_c_bot] + snap(
        _sample_arc(0.0, 0.0, r0, 1.5 * math.pi, 2.0 * math.pi - theta_t, hub_half, include_start=False, include_end=False)
    )
    lr_tan_inner = [p_c_lr_tan] + snap(
        _lerp_segment(p_c_lr_tan, p_rs_bot, tan_inner_steps, include_start=False, include_end=False)
    )
    lr_tan_outer = [p_rs_bot] + snap(
        _lerp_segment(p_rs_bot, p_r_bot_tan, tan_outer_steps, include_start=False, include_end=False)
    )

    # Shared vertical divider chains (strictly bit-identical in reverse order across zones).
    right_div_up = [p_rs_bot] + snap(
        _lerp_segment(p_rs_bot, p_rs_top, divider_steps, include_start=False, include_end=False)
    )
    right_div_down = [p_rs_top] + list(reversed(right_div_up[1:]))

    left_div_down = [p_ls_top] + snap(
        _lerp_segment(p_ls_top, p_ls_bot, divider_steps, include_start=False, include_end=False)
    )
    left_div_up = [p_ls_bot] + list(reversed(left_div_down[1:]))

    outer_loop = (
        right_ear_lower
        + right_ear_upper
        + ur_tan_outer
        + ur_tan_inner
        + hub_upper_right
        + hub_upper_left
        + ul_tan_inner
        + ul_tan_outer
        + left_ear_upper
        + left_ear_lower
        + ll_tan_outer
        + ll_tan_inner
        + hub_lower_left
        + hub_lower_right
        + lr_tan_inner
        + lr_tan_outer
    )

    right_zone = right_ear_lower + right_ear_upper + ur_tan_outer + right_div_down + lr_tan_outer
    center_zone = (
        right_div_up
        + ur_tan_inner
        + hub_upper_right
        + hub_upper_left
        + ul_tan_inner
        + left_div_down
        + ll_tan_inner
        + hub_lower_left
        + hub_lower_right
        + lr_tan_inner
    )
    left_zone = ul_tan_outer + left_ear_upper + left_ear_lower + ll_tan_outer + left_div_up

    return outer_loop, left_zone, center_zone, right_zone


def _unwrap_angles(points: Sequence[Point2D], cx: float, cy: float) -> list[float]:
    """Return strictly increasing polar angles around ``(cx, cy)`` for a CCW loop."""
    raw = [math.atan2(y - cy, x - cx) for x, y in points]
    unwrapped = [raw[0]]
    for ang in raw[1:]:
        while ang <= unwrapped[-1]:
            ang += 2.0 * math.pi
        unwrapped.append(ang)
    return unwrapped


def _triangulate_convex_annulus(
    outer_ccw: Sequence[Point2D],
    hole_ccw: Sequence[Point2D],
    hole_center: Point2D,
    z: float,
    *,
    flip_normal: bool = False,
) -> list[Triangle3D]:
    """Triangulate the planar region between a convex CCW outer loop and a single CCW circular hole.

    Uses an angular two-pointer midpoint merge around ``hole_center``. Every outer
    edge is emitted once CCW, every inner hole edge is emitted once CW, and every
    internal bridge diagonal is emitted once in each direction, guaranteeing
    manifoldness with zero T-junctions.
    """
    cx, cy = hole_center
    m = len(outer_ccw)
    n = len(hole_ccw)
    p_angles = _unwrap_angles(outer_ccw, cx, cy)
    p_angles.append(p_angles[0] + 2.0 * math.pi)

    # Align the hole's start index to the vertex closest in angle to outer_ccw[0].
    a0 = p_angles[0]
    best_idx = 0
    best_diff = math.inf
    for idx, (hx, hy) in enumerate(hole_ccw):
        ang = math.atan2(hy - cy, hx - cx)
        diff = abs(((ang - a0 + math.pi) % (2.0 * math.pi)) - math.pi)
        if diff < best_diff:
            best_diff = diff
            best_idx = idx

    hole_rot = list(hole_ccw[best_idx:]) + list(hole_ccw[:best_idx])
    h_angles = _unwrap_angles(hole_rot, cx, cy)
    # Shift h_angles by multiples of 2*pi so h_angles[0] sits closest to a0.
    while h_angles[0] - a0 > math.pi:
        h_angles = [a - 2.0 * math.pi for a in h_angles]
    while h_angles[0] - a0 < -math.pi:
        h_angles = [a + 2.0 * math.pi for a in h_angles]
    h_angles.append(h_angles[0] + 2.0 * math.pi)

    zf = _f32(z)
    tris: list[Triangle3D] = []
    pi = 0
    hi = 0

    def emit(a: Point2D, b: Point2D, c: Point2D) -> None:
        if _orient2d(a, b, c) <= 1e-9:
            raise RuntimeError(
                f"Degenerate or inverted planar triangle encountered at z={z}: {a}, {b}, {c}"
            )
        pa = (a[0], a[1], zf)
        pb = (b[0], b[1], zf)
        pc = (c[0], c[1], zf)
        tris.append((pa, pc, pb) if flip_normal else (pa, pb, pc))

    while pi < m or hi < n:
        p_cur = outer_ccw[pi % m]
        h_cur = hole_rot[hi % n]
        if pi == m:
            emit(h_cur, p_cur, hole_rot[(hi + 1) % n])
            hi += 1
        elif hi == n:
            emit(h_cur, p_cur, outer_ccw[(pi + 1) % m])
            pi += 1
        else:
            mid_p = 0.5 * (p_angles[pi] + p_angles[pi + 1])
            mid_h = 0.5 * (h_angles[hi] + h_angles[hi + 1])
            p_next = outer_ccw[(pi + 1) % m]
            h_next = hole_rot[(hi + 1) % n]
            if mid_p <= mid_h:
                emit(h_cur, p_cur, p_next)
                pi += 1
            else:
                # Guard rare wide outer spans: only advance hole when chord faces p_cur.
                if _orient2d(h_cur, p_cur, h_next) > 1e-9:
                    emit(h_cur, p_cur, h_next)
                    hi += 1
                else:
                    emit(h_cur, p_cur, p_next)
                    pi += 1

    return tris


def _stitch_ring_strip(
    lower_ccw: Sequence[Point2D],
    z_lower: float,
    upper_ccw: Sequence[Point2D],
    z_upper: float,
    *,
    inward: bool = False,
) -> list[Triangle3D]:
    """Stitch two equal-length CCW loops into a closed band of triangles.

    - ``inward=False``: outward-facing exterior wall or upward-facing annulus/chamfer.
    - ``inward=True``: inward-facing cylindrical through-bore wall.
    """
    n = len(lower_ccw)
    if len(upper_ccw) != n:
        raise ValueError("Ring strip requires equal-length loops")
    zl = _f32(z_lower)
    zu = _f32(z_upper)
    tris: list[Triangle3D] = []
    for i in range(n):
        j = (i + 1) % n
        b0 = (lower_ccw[i][0], lower_ccw[i][1], zl)
        b1 = (lower_ccw[j][0], lower_ccw[j][1], zl)
        t1 = (upper_ccw[j][0], upper_ccw[j][1], zu)
        t0 = (upper_ccw[i][0], upper_ccw[i][1], zu)
        if inward:
            tris.append((b1, b0, t0))
            tris.append((b1, t0, t1))
        else:
            tris.append((b0, b1, t1))
            tris.append((b0, t1, t0))
    return tris


def _stitch_planar_annulus_up(
    inner_ccw: Sequence[Point2D],
    outer_ccw: Sequence[Point2D],
    z: float,
) -> list[Triangle3D]:
    """Stitch two concentric equal-length CCW rings at height ``z`` with +Z normal."""
    n = len(inner_ccw)
    if len(outer_ccw) != n:
        raise ValueError("Planar annulus requires equal-length rings")
    zf = _f32(z)
    tris: list[Triangle3D] = []
    for i in range(n):
        j = (i + 1) % n
        i0 = (inner_ccw[i][0], inner_ccw[i][1], zf)
        o0 = (outer_ccw[i][0], outer_ccw[i][1], zf)
        o1 = (outer_ccw[j][0], outer_ccw[j][1], zf)
        i1 = (inner_ccw[j][0], inner_ccw[j][1], zf)
        tris.append((i0, o0, o1))
        tris.append((i0, o1, i1))
    return tris


def generate_flange_triangles(params: FlangeParams) -> list[Triangle3D]:
    """Generate the complete watertight triangle mesh for the Polaris Sensor Flange."""
    validate_params(params)

    outer_loop, left_zone, center_zone, right_zone = _build_flange_zones(params)

    seg = params.angular_segments
    hx = params.mounting_hole_x_mm
    z_base = params.base_thickness_mm
    z_top = params.overall_height_mm
    z_chamfer = z_top - params.collar_top_chamfer_mm

    bore_ring = _circle_ring_ccw(0.0, 0.0, params.sensor_bore_radius_mm, seg)
    collar_outer_ring = _circle_ring_ccw(0.0, 0.0, params.collar_outer_radius_mm, seg)
    collar_top_ring = _circle_ring_ccw(0.0, 0.0, params.collar_top_radius_mm, seg)
    left_hole_ring = _circle_ring_ccw(-hx, 0.0, params.mounting_hole_radius_mm, seg)
    right_hole_ring = _circle_ring_ccw(hx, 0.0, params.mounting_hole_radius_mm, seg)

    triangles: list[Triangle3D] = []

    # 1. Outer base perimeter wall (Z = 0 -> Z = base_thickness).
    triangles.extend(_stitch_ring_strip(outer_loop, 0.0, outer_loop, z_base, inward=False))

    # 2. Central collar outer vertical wall (Z = base_thickness -> Z = z_chamfer).
    triangles.extend(
        _stitch_ring_strip(collar_outer_ring, z_base, collar_outer_ring, z_chamfer, inward=False)
    )

    # 3. Collar 45-degree top chamfer (if chamfer > 0) and flat collar top annulus (Z = z_top).
    if params.collar_top_chamfer_mm > 0.0:
        triangles.extend(
            _stitch_ring_strip(collar_outer_ring, z_chamfer, collar_top_ring, z_top, inward=False)
        )
        top_outer_ring = collar_top_ring
    else:
        top_outer_ring = collar_outer_ring

    triangles.extend(_stitch_planar_annulus_up(bore_ring, top_outer_ring, z_top))

    # 4. Interior cylindrical through-bore walls (inward-facing normals).
    triangles.extend(_stitch_ring_strip(bore_ring, 0.0, bore_ring, z_top, inward=True))
    triangles.extend(_stitch_ring_strip(left_hole_ring, 0.0, left_hole_ring, z_base, inward=True))
    triangles.extend(_stitch_ring_strip(right_hole_ring, 0.0, right_hole_ring, z_base, inward=True))

    # 5. Base top planar surface at Z = base_thickness (+Z normal; center hole is collar base).
    triangles.extend(_triangulate_convex_annulus(left_zone, left_hole_ring, (-hx, 0.0), z_base, flip_normal=False))
    triangles.extend(_triangulate_convex_annulus(center_zone, collar_outer_ring, (0.0, 0.0), z_base, flip_normal=False))
    triangles.extend(_triangulate_convex_annulus(right_zone, right_hole_ring, (hx, 0.0), z_base, flip_normal=False))

    # 6. Base bottom planar surface at Z = 0.0 (-Z normal; center hole is sensor bore).
    triangles.extend(_triangulate_convex_annulus(left_zone, left_hole_ring, (-hx, 0.0), 0.0, flip_normal=True))
    triangles.extend(_triangulate_convex_annulus(center_zone, bore_ring, (0.0, 0.0), 0.0, flip_normal=True))
    triangles.extend(_triangulate_convex_annulus(right_zone, right_hole_ring, (hx, 0.0), 0.0, flip_normal=True))

    return triangles


def _triangle_normal(tri: Triangle3D) -> Point3D:
    """Compute unit outward facet normal from triangle vertices."""
    v0, v1, v2 = tri
    e1x, e1y, e1z = v1[0] - v0[0], v1[1] - v0[1], v1[2] - v0[2]
    e2x, e2y, e2z = v2[0] - v0[0], v2[1] - v0[1], v2[2] - v0[2]
    nx = e1y * e2z - e1z * e2y
    ny = e1z * e2x - e1x * e2z
    nz = e1x * e2y - e1y * e2x
    mag = math.sqrt(nx * nx + ny * ny + nz * nz)
    if mag <= 0.0:
        raise ValueError(f"Zero-area triangle encountered during STL serialization: {tri}")
    return (nx / mag, ny / mag, nz / mag)


def encode_binary_stl(triangles: Sequence[Triangle3D], header_text: str) -> bytes:
    """Encode triangles into standard IEEE-754 little-endian binary STL bytes."""
    raw_header = header_text.encode("ascii", errors="replace")[:80]
    # Avoid the classic binary-STL header trap where naive parsers mistake "solid " for ASCII STL.
    if raw_header.lower().startswith(b"solid"):
        raw_header = (b"ProofForge " + raw_header)[:80]
    header = raw_header.ljust(80, b"\x00")

    chunks = [header, struct.pack("<I", len(triangles))]
    pack_tri = struct.Struct("<12fH").pack
    for tri in triangles:
        nx, ny, nz = _triangle_normal(tri)
        v0, v1, v2 = tri
        chunks.append(
            pack_tri(
                nx, ny, nz,
                v0[0], v0[1], v0[2],
                v1[0], v1[1], v1[2],
                v2[0], v2[1], v2[2],
                0,
            )
        )
    return b"".join(chunks)


def build_flange_stl_bytes(params: FlangeParams, *, revision: str = "Rev") -> bytes:
    """Generate binary STL bytes for the given ``FlangeParams``."""
    triangles = generate_flange_triangles(params)
    header = (
        f"ProofForge {params.part_name} ({revision}) | "
        f"pitch={params.mounting_pitch_mm:.3f}mm | units:mm"
    )
    return encode_binary_stl(triangles, header)


def write_flange_stl(
    out_path: str | Path,
    params: FlangeParams,
    *,
    revision: str = "Rev",
) -> dict[str, Any]:
    """Generate and write a binary STL file, returning build summary metadata."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    triangles = generate_flange_triangles(params)
    header = (
        f"ProofForge {params.part_name} ({revision}) | "
        f"pitch={params.mounting_pitch_mm:.3f}mm | units:mm"
    )
    data = encode_binary_stl(triangles, header)
    target.write_bytes(data)
    return {
        "out_path": str(target),
        "revision": revision,
        "byte_length": len(data),
        "triangle_count": len(triangles),
        "sha256": hashlib.sha256(data).hexdigest(),
        "mounting_pitch_mm": params.mounting_pitch_mm,
        "sensor_bore_diameter_mm": params.sensor_bore_diameter_mm,
        "mounting_hole_diameter_mm": params.mounting_hole_diameter_mm,
        "angular_segments": params.angular_segments,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m proofforge.cad",
        description="Generate a parametric binary STL for the Polaris Sensor Flange.",
    )
    parser.add_argument(
        "--spec",
        type=Path,
        default=None,
        help="Path to work order or engineering spec JSON (optional; defaults to nominal flange spec).",
    )
    parser.add_argument("--out", type=Path, required=True, help="Output binary STL path.")
    parser.add_argument("--pitch-mm", type=float, default=None, help="Override mounting hole pitch in mm.")
    parser.add_argument("--bore-mm", type=float, default=None, help="Override central sensor bore diameter in mm.")
    parser.add_argument("--hole-mm", type=float, default=None, help="Override mounting hole diameter in mm.")
    parser.add_argument("--segments", type=int, default=None, help="Override circular segment count.")
    parser.add_argument("--revision", type=str, default="Custom", help="Revision label embedded in STL header.")

    args = parser.parse_args(argv)
    try:
        if args.spec is not None:
            payload = json.loads(args.spec.read_text(encoding="utf-8"))
        else:
            payload = {}
        params = params_from_spec(
            payload,
            pitch_mm=args.pitch_mm,
            bore_mm=args.bore_mm,
            hole_mm=args.hole_mm,
            segments=args.segments,
        )
        summary = write_flange_stl(args.out, params, revision=args.revision)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
