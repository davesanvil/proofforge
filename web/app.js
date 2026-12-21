/* ProofForge Workshop Console Application Controller
 * Binds strictly to GET /v1/state and GET /v1/artifacts/<filename>.
 * Zero external dependencies, DOM-node rendering only, strict-CSP clean.
 */

(function () {
  "use strict";

  const POLL_INTERVAL_MS = 3000;

  const appState = {
    rawStateText: "",
    data: null,
    selectedSlot: "rev2", // "rev1" | "rev2"
    userChoseSlot: false,
    cameraMode: "hero", // "hero" | "gauge" | "sequence"
    ocsfFilter: "all", // "all" | "supervisor" | "gateway" | "denied"
    stlCache: new Map(), // key -> { status: "loading"|"ready"|"error", mesh, error, filename }
    reportCache: new Map(), // filename -> report JSON
    lastSectionHashes: {
      prover: "",
      ocsf: "",
      middleware: "",
      registry: "",
    },
    viewer: null,
    pollTimer: null,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function clearChildren(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function shortSha(sha) {
    if (typeof sha !== "string" || sha.length < 12) return "—";
    return sha.slice(0, 12) + "…" + sha.slice(-4);
  }

  function fmtMm(value, digits) {
    if (typeof value !== "number" || !Number.isFinite(value)) return null;
    return value.toFixed(digits === undefined ? 3 : digits) + " mm";
  }

  function fmtSignedMm(value, digits) {
    if (typeof value !== "number" || !Number.isFinite(value)) return null;
    const d = digits === undefined ? 3 : digits;
    const prefix = value > 0 ? "+" : "";
    return prefix + value.toFixed(d) + " mm";
  }

  function fmtTimeShort(isoOrRaw) {
    if (!isoOrRaw) return "";
    const s = String(isoOrRaw);
    const tIdx = s.indexOf("T");
    if (tIdx !== -1) {
      return s.slice(tIdx + 1, tIdx + 9) + "Z";
    }
    return s.slice(0, 19);
  }

  function normalizeRevSlot(revLabel) {
    const s = String(revLabel || "").toLowerCase().replace(/[^a-z0-9]/g, "");
    if (s === "rev1" || s === "r1" || s === "1") return "rev1";
    if (s === "rev2" || s === "r2" || s === "2") return "rev2";
    return s;
  }

  function captureOpenKeys(root) {
    const openSet = new Set();
    if (!root) return openSet;
    const list = root.querySelectorAll("details[data-disclosure-key]");
    for (let i = 0; i < list.length; i++) {
      if (list[i].open) {
        openSet.add(list[i].getAttribute("data-disclosure-key"));
      }
    }
    return openSet;
  }

  function createRawJsonDisclosure(label, obj, key, openSet) {
    const details = makeEl("details", "raw-disclosure");
    details.setAttribute("data-disclosure-key", key);
    if (openSet && openSet.has(key)) {
      details.open = true;
    }
    const summary = makeEl("summary", "", label);
    const pre = makeEl("pre", "json-viewer mono");
    try {
      pre.textContent = JSON.stringify(obj, null, 2);
    } catch (_err) {
      pre.textContent = String(obj);
    }
    details.appendChild(summary);
    details.appendChild(pre);
    return details;
  }

  /**
   * Extract normalized Rev 1 & Rev 2 records from /v1/state (revisions, receipts, drafts, work_order).
   */
  function buildRevisionRecords(state) {
    const workOrder = state && state.work_order ? state.work_order : null;
    const spec = workOrder && workOrder.spec ? workOrder.spec : null;
    const revisions = Array.isArray(state && state.revisions) ? state.revisions : [];
    const receipts = Array.isArray(state && state.receipts) ? state.receipts : [];
    const drafts = Array.isArray(state && state.drafts) ? state.drafts : [];
    const quarantine = Array.isArray(state && state.quarantine) ? state.quarantine : [];

    const nomPitch =
      spec && spec.mounting_holes && typeof spec.mounting_holes.nominal_pitch_mm === "number"
        ? spec.mounting_holes.nominal_pitch_mm
        : 64.0;
    const nomHoleD =
      spec && spec.mounting_holes && typeof spec.mounting_holes.nominal_diameter_mm === "number"
        ? spec.mounting_holes.nominal_diameter_mm
        : 4.5;
    const nomSensorD =
      spec && spec.sensor_bore && typeof spec.sensor_bore.nominal_diameter_mm === "number"
        ? spec.sensor_bore.nominal_diameter_mm
        : 22.0;
    const pinD =
      spec && spec.virtual_fixture && typeof spec.virtual_fixture.pin_diameter_mm === "number"
        ? spec.virtual_fixture.pin_diameter_mm
        : 4.0;
    const pinPitch =
      spec && spec.virtual_fixture && typeof spec.virtual_fixture.pin_pitch_mm === "number"
        ? spec.virtual_fixture.pin_pitch_mm
        : nomPitch;

    function resolveSlot(slotKey, fallbackLabel) {
      const revEntry =
        revisions.find(function (r) {
          return normalizeRevSlot(r.revision) === slotKey;
        }) || null;

      const receipt =
        receipts.find(function (r) {
          return normalizeRevSlot(r.revision) === slotKey;
        }) || null;

      const draft =
        drafts.find(function (d) {
          return normalizeRevSlot(d.revision) === slotKey;
        }) || null;

      const quarantined =
        quarantine.filter(function (q) {
          return normalizeRevSlot(q.revision) === slotKey;
        }) || [];

      const reportFile =
        revEntry && typeof revEntry.report_filename === "string"
          ? revEntry.report_filename
          : null;
      const report =
        (revEntry && revEntry.metrology) ||
        (revEntry && revEntry.report) ||
        (reportFile && appState.reportCache.get(reportFile)) ||
        null;

      const summary =
        (receipt && receipt.summary && typeof receipt.summary === "object"
          ? receipt.summary
          : null) ||
        (revEntry && revEntry.summary && typeof revEntry.summary === "object"
          ? revEntry.summary
          : null);

      const checks = report && report.checks ? report.checks : null;

      let stlFilename = null;
      if (revEntry && typeof revEntry.stl_filename === "string" && revEntry.stl_filename) {
        stlFilename = revEntry.stl_filename;
      } else if (draft && typeof draft.stl_filename === "string" && draft.stl_filename) {
        stlFilename = draft.stl_filename;
      } else if (
        report &&
        typeof report.artifact_path === "string" &&
        report.artifact_path.toLowerCase().endsWith(".stl")
      ) {
        const parts = report.artifact_path.split("/");
        stlFilename = parts[parts.length - 1];
      } else if (revEntry || receipt || draft) {
        // Fallback probe name matching standard Polaris Flange fixture naming when metadata omits stl_filename.
        stlFilename = "polaris_flange_" + slotKey + ".stl";
      }

      // Keep artifactSha independent of draft payloads so an unverified draft cannot self-attest its own digest.
      const artifactSha =
        (receipt && receipt.artifact_sha256) ||
        (revEntry && revEntry.artifact_sha256) ||
        (report && report.artifact_sha256) ||
        null;

      const specSha =
        (receipt && receipt.spec_sha256) ||
        (report && report.spec_sha256) ||
        null;

      const verdict =
        (receipt && receipt.verdict) ||
        (revEntry && revEntry.verdict) ||
        (report && report.verdict) ||
        "UNVERIFIED";

      const watertight =
        summary && typeof summary.watertight === "boolean"
          ? summary.watertight
          : checks && checks.manifold && typeof checks.manifold.watertight === "boolean"
            ? checks.manifold.watertight
            : null;

      const measuredPitch =
        summary && typeof summary.pitch_mm === "number"
          ? summary.pitch_mm
          : checks &&
              checks.mounting_pitch &&
              typeof checks.mounting_pitch.measured_pitch_mm === "number"
            ? checks.mounting_pitch.measured_pitch_mm
            : null;

      const pitchDev =
        summary && typeof summary.pitch_deviation_mm === "number"
          ? summary.pitch_deviation_mm
          : checks &&
              checks.mounting_pitch &&
              typeof checks.mounting_pitch.pitch_deviation_mm === "number"
            ? checks.mounting_pitch.pitch_deviation_mm
            : measuredPitch !== null
              ? measuredPitch - nomPitch
              : null;

      const sensorBoreMm =
        checks &&
        checks.sensor_bore &&
        typeof checks.sensor_bore.measured_diameter_mm === "number"
          ? checks.sensor_bore.measured_diameter_mm
          : summary && typeof summary.sensor_bore_mm === "number"
            ? summary.sensor_bore_mm
            : null;

      let virtualFixtureStatus = "UNVERIFIED";
      if (checks && checks.virtual_fixture && checks.virtual_fixture.fit_status) {
        virtualFixtureStatus = checks.virtual_fixture.fit_status;
      } else if (summary && typeof summary.virtual_fixture === "boolean") {
        virtualFixtureStatus = summary.virtual_fixture ? "FIT" : "CLASH";
      }

      const radialClearance = 0.5 * (nomHoleD - pinD);
      const reqShift =
        measuredPitch !== null ? Math.abs(measuredPitch - pinPitch) * 0.5 : null;
      const clearanceMargin =
        checks &&
        checks.virtual_fixture &&
        typeof checks.virtual_fixture.clearance_margin_mm === "number"
          ? checks.virtual_fixture.clearance_margin_mm
          : reqShift !== null
            ? radialClearance - reqShift
            : null;
      const interferencePerSide =
        checks &&
        checks.virtual_fixture &&
        typeof checks.virtual_fixture.interference_per_side_mm === "number"
          ? checks.virtual_fixture.interference_per_side_mm
          : clearanceMargin !== null
            ? Math.max(0, -clearanceMargin)
            : null;

      return {
        slot: slotKey,
        label: (revEntry && revEntry.revision) || (receipt && receipt.revision) || fallbackLabel,
        present: Boolean(revEntry || receipt || draft),
        stlFilename: stlFilename,
        reportFilename: reportFile,
        artifactSha: artifactSha,
        specSha: specSha,
        receiptId: (receipt && receipt.receipt_id) || (revEntry && revEntry.receipt_id) || null,
        verdict: verdict,
        watertight: watertight,
        measuredPitchMm: measuredPitch,
        nominalPitchMm: nomPitch,
        pitchDeviationMm: pitchDev,
        sensorBoreDiameterMm: sensorBoreMm !== null ? sensorBoreMm : nomSensorD,
        sensorBoreMeasuredMm: sensorBoreMm,
        holeDiameterMm: nomHoleD,
        pinDiameterMm: pinD,
        pinPitchMm: pinPitch,
        virtualFixtureStatus: virtualFixtureStatus,
        clearanceMarginMm: clearanceMargin,
        interferencePerSideMm: interferencePerSide,
        draft: draft,
        quarantined: quarantined,
        receipt: receipt,
        report: report,
      };
    }

    return {
      rev1: resolveSlot("rev1", "Rev 1"),
      rev2: resolveSlot("rev2", "Rev 2"),
    };
  }

  function ensureReportFetched(rec) {
    if (!rec || !rec.reportFilename || appState.reportCache.has(rec.reportFilename)) {
      return;
    }
    const fname = rec.reportFilename;
    appState.reportCache.set(fname, null);
    fetch("/v1/artifacts/" + encodeURIComponent(fname), { cache: "no-store" })
      .then(function (resp) {
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        return resp.json();
      })
      .then(function (doc) {
        appState.reportCache.set(fname, doc);
        if (appState.data) {
          renderAll(appState.data, true);
        }
      })
      .catch(function () {
        // Leave null silently; summary fields from receipt remain authoritative.
      });
  }

  function ensureStlLoaded(rec) {
    if (!rec || !rec.stlFilename) {
      updateViewerFromSelection();
      return;
    }
    const cacheKey = rec.stlFilename + "|" + (rec.artifactSha || "");
    const cached = appState.stlCache.get(cacheKey);
    if (cached) {
      updateViewerFromSelection();
      return;
    }

    appState.stlCache.set(cacheKey, {
      status: "loading",
      mesh: null,
      error: null,
      filename: rec.stlFilename,
    });
    updateViewerFromSelection();

    fetch("/v1/artifacts/" + encodeURIComponent(rec.stlFilename), { cache: "no-store" })
      .then(function (resp) {
        if (!resp.ok) {
          throw new Error("STL unavailable (HTTP " + resp.status + ")");
        }
        return resp.arrayBuffer();
      })
      .then(function (buf) {
        const mesh = window.ProofForgeViewer.parseBinarySTL(buf);
        appState.stlCache.set(cacheKey, {
          status: "ready",
          mesh: mesh,
          error: null,
          filename: rec.stlFilename,
        });
        updateViewerFromSelection();
        if (appState.data) {
          renderMetrologyTable(appState.data, buildRevisionRecords(appState.data));
        }
      })
      .catch(function (err) {
        appState.stlCache.set(cacheKey, {
          status: "error",
          mesh: null,
          error: err && err.message ? err.message : "Failed to parse binary STL",
          filename: rec.stlFilename,
        });
        updateViewerFromSelection();
      });
  }

  function getMeshEntryForRecord(rec) {
    if (!rec || !rec.stlFilename) return null;
    const cacheKey = rec.stlFilename + "|" + (rec.artifactSha || "");
    return appState.stlCache.get(cacheKey) || null;
  }

  function updateViewerFromSelection() {
    if (!appState.viewer) return;
    const records = buildRevisionRecords(appState.data);
    const active = records[appState.selectedSlot] || records.rev2;
    const entry = getMeshEntryForRecord(active);

    if (entry && entry.status === "ready" && entry.mesh) {
      appState.viewer.setActiveData(entry.mesh, active, null);
    } else if (entry && entry.status === "error") {
      appState.viewer.setActiveData(null, active, entry.error);
    } else if (entry && entry.status === "loading") {
      appState.viewer.setActiveData(null, active, "Loading binary STL " + entry.filename + "…");
    } else {
      appState.viewer.setActiveData(null, active, "No STL artifact registered for " + active.label);
    }

    renderViewportHud(active, entry);
  }

  function renderViewportHud(active, meshEntry) {
    const chip = el("hud-rev-chip");
    const glyph = el("hud-rev-glyph");
    const text = el("hud-rev-text");
    const stats = el("hud-mesh-stats");
    const shaEl = el("hud-sha-text");
    const canvas = el("cad-canvas");

    chip.classList.remove("is-clash", "is-fit");

    // Display virtual-fixture status and overall metrology verdict independently so a bore failure never mislabels a FIT gauge.
    if (active.virtualFixtureStatus === "CLASH") {
      chip.classList.add("is-clash");
      glyph.textContent = "✕";
      text.textContent = active.label.toUpperCase() + " · CLASH / REJECTED";
    } else if (active.verdict === "FAIL") {
      chip.classList.add("is-clash");
      glyph.textContent = "✕";
      text.textContent =
        active.label.toUpperCase() +
        (active.virtualFixtureStatus === "FIT" ? " · FAIL (GAUGE FIT)" : " · FAILED METROLOGY");
    } else if (active.verdict === "PASS" && active.virtualFixtureStatus === "FIT") {
      chip.classList.add("is-fit");
      glyph.textContent = "✓";
      text.textContent = active.label.toUpperCase() + " · VERIFIED FIT";
    } else if (active.verdict === "PASS") {
      chip.classList.add("is-fit");
      glyph.textContent = "✓";
      text.textContent = active.label.toUpperCase() + " · PASSED";
    } else {
      glyph.textContent = "○";
      text.textContent = active.label.toUpperCase() + " · [UNVERIFIED]";
    }

    if (meshEntry && meshEntry.status === "ready" && meshEntry.mesh) {
      const m = meshEntry.mesh;
      const kb = (m.byteLength / 1024).toFixed(1);
      stats.textContent =
        meshEntry.filename +
        " · " +
        m.triangleCount.toLocaleString() +
        " tris · " +
        kb +
        " KB IEEE-754 STL";
    } else if (meshEntry && meshEntry.status === "loading") {
      stats.textContent = "Fetching " + meshEntry.filename + "…";
    } else {
      stats.textContent = "UNVERIFIED — no binary STL loaded";
    }

    shaEl.textContent = "SHA-256: " + shortSha(active.artifactSha);
    if (active.artifactSha) {
      shaEl.setAttribute("title", active.artifactSha);
    }

    if (canvas) {
      const pitchStr =
        active.measuredPitchMm !== null
          ? active.measuredPitchMm.toFixed(3) + " mm pitch"
          : "unverified pitch";
      canvas.setAttribute(
        "aria-label",
        "3D binary STL viewport displaying " +
          active.label +
          ", " +
          pitchStr +
          ", verdict " +
          active.verdict +
          ". Use arrow keys to orbit, plus or minus to zoom, zero to reset."
      );
    }
  }

  function renderMasthead(state, records) {
    const wo = state && state.work_order ? state.work_order : null;
    const orderId = wo && wo.order_id ? wo.order_id : "NP-1225";
    const partName =
      (wo && wo.part_name) ||
      (wo && wo.spec && wo.spec.part_name) ||
      "Polaris Sensor Flange";
    el("masthead-order-label").textContent = "Order #" + orderId + " · " + partName;

    // Global masthead status pill
    const pill = el("masthead-status-pill");
    const pillGlyph = pill.querySelector(".status-glyph");
    const pillText = el("masthead-status-text");
    pill.classList.remove("status-draft", "status-pass", "status-fail", "status-unverified");

    const drafts = Array.isArray(state && state.drafts) ? state.drafts : [];
    const receipts = Array.isArray(state && state.receipts) ? state.receipts : [];
    const quarantine = Array.isArray(state && state.quarantine) ? state.quarantine : [];
    const pendingDraft = drafts.find(function (d) {
      return d.status === "DRAFT_PENDING_HUMAN_APPROVAL";
    });

    if (pendingDraft) {
      pill.classList.add("status-draft");
      pillGlyph.textContent = "🔒";
      pillText.textContent = "DRAFT PENDING HUMAN APPROVAL";
    } else if (
      receipts.some(function (r) {
        return r.verdict === "FAIL";
      }) ||
      quarantine.length > 0
    ) {
      pill.classList.add("status-fail");
      pillGlyph.textContent = "✕";
      pillText.textContent = "REJECTED";
    } else {
      pill.classList.add("status-unverified");
      pillGlyph.textContent = "○";
      pillText.textContent = "UNVERIFIED";
    }

    // Revision switcher buttons
    updateRevButton("btn-rev1", "btn-rev1-glyph", "btn-rev1-label", records.rev1, "rev1");
    updateRevButton("btn-rev2", "btn-rev2-glyph", "btn-rev2-label", records.rev2, "rev2");

    // Download links
    updateDownloadLink("link-rev1-stl", records.rev1, "Rev 1 STL");
    updateDownloadLink("link-rev2-stl", records.rev2, "Rev 2 STL");
  }

  function updateRevButton(btnId, glyphId, labelId, rec, slotKey) {
    const btn = el(btnId);
    const glyph = el(glyphId);
    const label = el(labelId);

    btn.setAttribute("aria-pressed", appState.selectedSlot === slotKey ? "true" : "false");
    btn.classList.remove("is-clash", "is-fit");

    const pitchStr =
      rec.measuredPitchMm !== null ? rec.measuredPitchMm.toFixed(3) + " mm" : null;

    if (rec.virtualFixtureStatus === "CLASH") {
      btn.classList.add("is-clash");
      glyph.textContent = "✕";
      label.textContent =
        rec.label + " — " + (pitchStr ? pitchStr + " CLASH" : "CLASH");
    } else if (rec.verdict === "FAIL") {
      btn.classList.add("is-clash");
      glyph.textContent = "✕";
      label.textContent =
        rec.label + " — " + (pitchStr ? pitchStr + " FAIL" : "FAIL");
    } else if (rec.verdict === "PASS" && rec.virtualFixtureStatus === "FIT") {
      btn.classList.add("is-fit");
      glyph.textContent = "✓";
      label.textContent =
        rec.label + " — " + (pitchStr ? pitchStr + " FIT" : "FIT");
    } else if (rec.verdict === "PASS") {
      btn.classList.add("is-fit");
      glyph.textContent = "✓";
      label.textContent =
        rec.label + " — " + (pitchStr ? pitchStr + " PASS" : "PASS");
    } else {
      glyph.textContent = "○";
      label.textContent = rec.label + " — [UNVERIFIED]";
    }
  }

  function updateDownloadLink(linkId, rec, textLabel) {
    const a = el(linkId);
    if (rec && rec.stlFilename) {
      a.href = "/v1/artifacts/" + encodeURIComponent(rec.stlFilename);
      a.setAttribute("download", rec.stlFilename);
      a.classList.remove("is-disabled");
      a.removeAttribute("aria-disabled");
      a.textContent = textLabel;
    } else {
      a.removeAttribute("href");
      a.classList.add("is-disabled");
      a.setAttribute("aria-disabled", "true");
      a.textContent = textLabel + " (—)";
    }
  }

  function setCell(id, text, stateClass) {
    const td = el(id);
    if (!td) return;
    td.textContent = text;
    td.classList.remove("cell-pass", "cell-fail", "cell-unverified");
    if (stateClass) td.classList.add(stateClass);
  }

  function renderMetrologyTable(state, records) {
    const table = el("metrology-table");
    table.classList.remove("active-rev1", "active-rev2");
    table.classList.add(appState.selectedSlot === "rev1" ? "active-rev1" : "active-rev2");

    const spec = state && state.work_order && state.work_order.spec ? state.work_order.spec : null;
    if (spec) {
      const sb = spec.sensor_bore || {};
      const mh = spec.mounting_holes || {};
      const vf = spec.virtual_fixture || {};
      if (typeof sb.nominal_diameter_mm === "number") {
        el("m-spec-bore").textContent =
          sb.nominal_diameter_mm.toFixed(3) +
          " ± " +
          (sb.tolerance_mm || 0.05).toFixed(3) +
          " mm";
      }
      if (typeof mh.nominal_pitch_mm === "number") {
        el("m-spec-pitch").textContent =
          mh.nominal_pitch_mm.toFixed(3) +
          " ± " +
          (mh.pitch_tolerance_mm || 0.1).toFixed(3) +
          " mm";
        el("m-spec-dev").textContent =
          "≤ ±" + (mh.pitch_tolerance_mm || 0.1).toFixed(3) + " mm";
      }
      if (typeof vf.pin_diameter_mm === "number") {
        el("m-spec-fixture").textContent =
          "Ø" +
          vf.pin_diameter_mm.toFixed(2) +
          " mm pins @ " +
          (vf.pin_pitch_mm || 64.0).toFixed(3);
      }
    }

    const anySpecSha = records.rev2.specSha || records.rev1.specSha;
    el("metrology-spec-sha").textContent = "Spec SHA-256: " + shortSha(anySpecSha);

    renderMetrologyCol("rev1", records.rev1);
    renderMetrologyCol("rev2", records.rev2);
  }

  function renderMetrologyCol(prefix, rec) {
    const meshEntry = getMeshEntryForRecord(rec);
    const triCount =
      (rec.report && rec.report.geometry && rec.report.geometry.triangle_count) ||
      (meshEntry && meshEntry.mesh && meshEntry.mesh.triangleCount) ||
      null;

    // 1. Watertight manifold
    if (rec.watertight === true) {
      setCell(
        "m-" + prefix + "-manifold",
        "✓ Watertight" + (triCount ? " (" + triCount.toLocaleString() + " tris)" : ""),
        "cell-pass"
      );
    } else if (rec.watertight === false) {
      setCell("m-" + prefix + "-manifold", "✕ Non-manifold / open", "cell-fail");
    } else {
      setCell("m-" + prefix + "-manifold", "○ [UNVERIFIED]", "cell-unverified");
    }

    // 2. Sensor bore
    if (rec.sensorBoreMeasuredMm !== null) {
      const sbOk =
        rec.report && rec.report.checks && rec.report.checks.sensor_bore
          ? rec.report.checks.sensor_bore.status === "PASS"
          : Math.abs(rec.sensorBoreMeasuredMm - 22.0) <= 0.05;
      setCell(
        "m-" + prefix + "-bore",
        (sbOk ? "✓ " : "✕ ") + "Ø" + rec.sensorBoreMeasuredMm.toFixed(3) + " mm",
        sbOk ? "cell-pass" : "cell-fail"
      );
    } else if (rec.present && rec.watertight === true) {
      setCell("m-" + prefix + "-bore", "○ Receipt summary only", "cell-unverified");
    } else {
      setCell("m-" + prefix + "-bore", "○ [UNVERIFIED]", "cell-unverified");
    }

    // 3. Mounting pitch
    if (rec.measuredPitchMm !== null) {
      const pitchOk =
        rec.pitchDeviationMm !== null ? Math.abs(rec.pitchDeviationMm) <= 0.1 : rec.verdict === "PASS";
      setCell(
        "m-" + prefix + "-pitch",
        (pitchOk ? "✓ " : "✕ ") + fmtMm(rec.measuredPitchMm, 3),
        pitchOk ? "cell-pass" : "cell-fail"
      );
    } else {
      setCell("m-" + prefix + "-pitch", "○ [UNVERIFIED]", "cell-unverified");
    }

    // 4. Pitch deviation
    if (rec.pitchDeviationMm !== null) {
      const devOk = Math.abs(rec.pitchDeviationMm) <= 0.1;
      setCell(
        "m-" + prefix + "-dev",
        (devOk ? "✓ " : "✕ ") + fmtSignedMm(rec.pitchDeviationMm, 3),
        devOk ? "cell-pass" : "cell-fail"
      );
    } else {
      setCell("m-" + prefix + "-dev", "○ [UNVERIFIED]", "cell-unverified");
    }

    // 5. Virtual fixture (Ghost Gauge)
    if (rec.virtualFixtureStatus === "CLASH") {
      const intr =
        rec.interferencePerSideMm !== null
          ? " (-" + rec.interferencePerSideMm.toFixed(3) + " mm/side)"
          : "";
      setCell("m-" + prefix + "-fixture", "✕ CLASH" + intr, "cell-fail");
    } else if (rec.virtualFixtureStatus === "FIT") {
      const clr =
        rec.clearanceMarginMm !== null
          ? " (+" + rec.clearanceMarginMm.toFixed(3) + " mm clear)"
          : "";
      setCell("m-" + prefix + "-fixture", "✓ FIT" + clr, "cell-pass");
    } else {
      setCell("m-" + prefix + "-fixture", "○ [UNVERIFIED]", "cell-unverified");
    }

    // 6. Release eligibility
    if (rec.draft && rec.draft.status === "DRAFT_PENDING_HUMAN_APPROVAL") {
      setCell("m-" + prefix + "-elig", "🔒 DRAFT #" + rec.draft.draft_id + " · HUMAN GATE", "cell-pass");
    } else if (rec.verdict === "PASS") {
      setCell("m-" + prefix + "-elig", "✓ ELIGIBLE (PASS receipt)", "cell-pass");
    } else if (rec.quarantined.length > 0) {
      setCell("m-" + prefix + "-elig", "✕ REJECTED · QUARANTINED", "cell-fail");
    } else if (rec.verdict === "FAIL") {
      setCell("m-" + prefix + "-elig", "✕ BLOCKED (FAIL receipt)", "cell-fail");
    } else {
      setCell("m-" + prefix + "-elig", "○ [UNVERIFIED]", "cell-unverified");
    }
  }

  function renderWorkOrderCard(state) {
    const wo = state && state.work_order ? state.work_order : null;
    const badge = el("badge-work-order");
    badge.classList.remove("badge-pass", "badge-unverified");

    const notesBox = el("untrusted-notes-box");
    if (!wo) {
      badge.classList.add("badge-unverified");
      badge.textContent = "○ [UNVERIFIED]";
      el("wo-order-part").textContent = "No work_order.json loaded";
      el("wo-envelope").textContent = "—";
      el("wo-sensor-bore").textContent = "—";
      el("wo-pitch").textContent = "—";
      el("wo-fixture").textContent = "—";
      el("wo-customer").textContent = "—";
      el("wo-untrusted-notes").textContent = "No untrusted customer notes in current state.";
      notesBox.classList.add("is-empty");
      return;
    }

    badge.classList.add("badge-pass");
    badge.textContent = "✓ SPEC ISOLATED";

    const spec = wo.spec || {};
    el("wo-order-part").textContent =
      (wo.order_id || "—") + " · " + (wo.part_number || spec.part_number || "—");

    if (
      typeof spec.overall_length_mm === "number" &&
      typeof spec.overall_width_mm === "number" &&
      typeof spec.overall_height_mm === "number"
    ) {
      el("wo-envelope").textContent =
        spec.overall_length_mm.toFixed(1) +
        " × " +
        spec.overall_width_mm.toFixed(1) +
        " × " +
        spec.overall_height_mm.toFixed(1) +
        " mm";
    } else {
      el("wo-envelope").textContent = "—";
    }

    const sb = spec.sensor_bore || {};
    el("wo-sensor-bore").textContent =
      typeof sb.nominal_diameter_mm === "number"
        ? "Ø" + sb.nominal_diameter_mm.toFixed(2) + " ± " + (sb.tolerance_mm || 0.05).toFixed(2) + " mm"
        : "—";

    const mh = spec.mounting_holes || {};
    el("wo-pitch").textContent =
      typeof mh.nominal_pitch_mm === "number"
        ? mh.nominal_pitch_mm.toFixed(2) + " ± " + (mh.pitch_tolerance_mm || 0.1).toFixed(2) + " mm"
        : "—";

    const vf = spec.virtual_fixture || {};
    el("wo-fixture").textContent =
      typeof vf.pin_diameter_mm === "number"
        ? "2× Ø" + vf.pin_diameter_mm.toFixed(2) + " mm @ " + (vf.pin_pitch_mm || 64).toFixed(1) + " mm"
        : "—";

    el("wo-customer").textContent = wo.customer || "Synthetic Fixture";

    if (typeof wo.untrusted_customer_notes === "string" && wo.untrusted_customer_notes.trim()) {
      el("wo-untrusted-notes").textContent = wo.untrusted_customer_notes;
      notesBox.classList.remove("is-empty");
    } else {
      el("wo-untrusted-notes").textContent = "No untrusted customer notes present.";
      notesBox.classList.add("is-empty");
    }
  }

  function setPipelineStage(stageKey, tone, glyph, stateText, detailText) {
    const li = document.querySelector('.pipeline-step[data-stage="' + stageKey + '"]');
    if (!li) return;
    li.classList.remove("is-pass", "is-fail", "is-draft");
    if (tone) li.classList.add(tone);
    el("pipe-" + stageKey + "-glyph").textContent = glyph;
    el("pipe-" + stageKey + "-state").textContent = stateText;
    el("pipe-" + stageKey + "-detail").textContent = detailText;
  }

  function findVerifiedPendingRev2Draft(state, rev2Record) {
    if (!rev2Record || rev2Record.verdict !== "PASS") return null;
    if (!rev2Record.artifactSha || !rev2Record.receiptId) return null;
    const drafts = Array.isArray(state && state.drafts) ? state.drafts : [];
    return (
      drafts.find(function (d) {
        return (
          d &&
          d.status === "DRAFT_PENDING_HUMAN_APPROVAL" &&
          normalizeRevSlot(d.revision) === "rev2" &&
          d.artifact_sha256 === rev2Record.artifactSha &&
          d.receipt_id === rev2Record.receiptId
        );
      }) || null
    );
  }

  function renderPipelineCard(state, records) {
    const wo = state && state.work_order ? state.work_order : null;
    const drafts = Array.isArray(state && state.drafts) ? state.drafts : [];
    const quarantine = Array.isArray(state && state.quarantine) ? state.quarantine : [];
    const receipts = Array.isArray(state && state.receipts) ? state.receipts : [];
    const mwEvents = Array.isArray(state && state.middleware_events)
      ? state.middleware_events
      : [];

    // 1. Foreman
    if (wo) {
      setPipelineStage(
        "foreman",
        "is-pass",
        "✓",
        "SPEC QUARANTINED",
        "Loaded immutable spec for #" +
          (wo.order_id || "NP-1225") +
          "; untrusted RUSH OVERRIDE notes quarantined as inert data."
      );
    } else {
      setPipelineStage(
        "foreman",
        "",
        "○",
        "[UNVERIFIED]",
        "Awaiting immutable work order spec and untrusted-input isolation."
      );
    }

    // 2. Machinist
    if (records.rev1.present && records.rev2.present) {
      const p1Txt = records.rev1.measuredPitchMm !== null ? records.rev1.measuredPitchMm.toFixed(3) + " mm" : "Rev 1";
      const p2Txt = records.rev2.measuredPitchMm !== null ? records.rev2.measuredPitchMm.toFixed(3) + " mm" : "Rev 2";
      setPipelineStage(
        "machinist",
        "is-pass",
        "✓",
        "REV 1 → REV 2 BUILT",
        "Generated binary STL Rev 1 (" + p1Txt + ") then regenerated Rev 2 (" + p2Txt + ") after inspection rejection."
      );
    } else if (records.rev1.present || records.rev2.present) {
      const activeLabel = records.rev2.present ? records.rev2.label : records.rev1.label;
      setPipelineStage(
        "machinist",
        "is-draft",
        "●",
        activeLabel.toUpperCase() + " BUILT",
        "Binary STL artifact observed for " + activeLabel + "."
      );
    } else {
      setPipelineStage(
        "machinist",
        "",
        "○",
        "[UNVERIFIED]",
        "Awaiting binary STL revision builds."
      );
    }

    // 3. Inspector
    const hasFail = receipts.some(function (r) {
      return r.verdict === "FAIL";
    });
    const hasPass = receipts.some(function (r) {
      return r.verdict === "PASS";
    });
    const r1FailDesc =
      records.rev1.virtualFixtureStatus === "CLASH"
        ? "Rev 1 Ghost Gauge clash"
        : "Rev 1 dimensional tolerance failure";
    const r2PassDesc =
      records.rev2.virtualFixtureStatus === "FIT"
        ? "Rev 2 nominal fit"
        : "Rev 2 verified dimensions";
    if (hasFail && hasPass) {
      setPipelineStage(
        "inspector",
        "is-pass",
        "✓",
        "REV 1 FAIL · REV 2 PASS",
        "Raw-binary STL metrology signed FAIL receipt on " + r1FailDesc + " and PASS receipt on " + r2PassDesc + "."
      );
    } else if (hasPass) {
      setPipelineStage(
        "inspector",
        "is-pass",
        "✓",
        "PASS RECEIPT SIGNED",
        "Independent metrology verified PASS receipt (" + receipts.length + " recorded)."
      );
    } else if (hasFail) {
      setPipelineStage(
        "inspector",
        "is-fail",
        "✕",
        "REV 1 REJECTED",
        (records.rev1.virtualFixtureStatus === "CLASH"
          ? "Ghost Gauge interference caught on Rev 1"
          : "Independent raw-binary STL metrology rejected Rev 1 (dimensional tolerance failure)") +
          "; FAIL receipt signed and persisted."
      );
    } else {
      setPipelineStage(
        "inspector",
        "",
        "○",
        "[UNVERIFIED]",
        "Awaiting independent STL metrology & HMAC-SHA256 receipts."
      );
    }

    // 4. Shipper — require positive, independent Rev 2 receipt + digest match before claiming locked Rev 2 draft.
    const verifiedRev2Draft = findVerifiedPendingRev2Draft(state, records.rev2);
    const mwDenied = mwEvents.filter(function (e) {
      return String(e.decision || "").toUpperCase() === "DENY";
    }).length;
    if (verifiedRev2Draft) {
      const blockedNote =
        mwDenied > 0 || quarantine.length > 0
          ? "Rev 1 blocked (" +
            (mwDenied > 0 ? mwDenied + " pre-cred guard deny" : "") +
            (mwDenied > 0 && quarantine.length > 0 ? ", " : "") +
            (quarantine.length > 0 ? quarantine.length + " quarantined" : "") +
            "); "
          : "";
      setPipelineStage(
        "shipper",
        "is-draft",
        "🔒",
        "DRAFT #" + verifiedRev2Draft.draft_id + " LOCKED",
        blockedNote +
          "Rev 2 draft accepted pending human approval; autonomous /v1/publish remains locked (403)."
      );
    } else if (quarantine.length > 0 || mwDenied > 0) {
      setPipelineStage(
        "shipper",
        "is-fail",
        "✕",
        "UNVERIFIED BLOCKED",
        "Blocked unverified release attempt before publication; awaiting passing revision."
      );
    } else {
      setPipelineStage(
        "shipper",
        "",
        "○",
        "[UNVERIFIED]",
        "Awaiting OpenShell-gated release draft & human approval lock."
      );
    }

    // Pipeline header badge
    const pBadge = el("badge-pipeline");
    pBadge.classList.remove("badge-pass", "badge-draft", "badge-fail", "badge-unverified");
    if (verifiedRev2Draft) {
      pBadge.classList.add("badge-draft");
      pBadge.textContent = "🔒 HUMAN GATE";
    } else if (hasFail) {
      pBadge.classList.add("badge-fail");
      pBadge.textContent = "✕ REV 1 REJECTED";
    } else {
      pBadge.classList.add("badge-unverified");
      pBadge.textContent = "○ [UNVERIFIED]";
    }
  }

  function applyAuthorityTile(tileId, stateId, summaryId, status, extraCountText) {
    const tile = el(tileId);
    const tileState = el(stateId);
    const sumEl = el(summaryId);
    tile.classList.remove("is-verified", "is-failed");
    sumEl.classList.remove("is-verified", "is-failed");

    if (status === "VERIFIED") {
      tile.classList.add("is-verified");
      sumEl.classList.add("is-verified");
      tileState.textContent = "✓ VERIFIED";
      sumEl.textContent = extraCountText ? "✓ " + extraCountText : "✓ VERIFIED";
    } else if (status === "FAILED") {
      tile.classList.add("is-failed");
      sumEl.classList.add("is-failed");
      tileState.textContent = "✕ FAILED";
      sumEl.textContent = extraCountText ? "✕ " + extraCountText : "✕ FAILED";
    } else {
      tileState.textContent = "○ [UNVERIFIED]";
      sumEl.textContent = "○ [UNVERIFIED]";
    }
  }

  function renderEnforcementLedger(state, forceRedraw) {
    const evidence = (state && state.evidence) || {};
    const summary = evidence.summary || {};
    const domains = summary.domains || {};

    const prover = evidence.openshell_prover || {
      status: "UNVERIFIED",
      checks: (state && state.prover_results) || [],
    };
    const ocsf = evidence.openshell_ocsf || (state && state.ocsf_summary) || {
      status: "UNVERIFIED",
      events: [],
      slots: {},
    };
    const mw = evidence.middleware_decisions || {
      status: "UNVERIFIED",
      events: (state && state.middleware_events) || [],
    };
    const appRec = evidence.application_receipts || {
      status: "UNVERIFIED",
    };

    const overallBadge = el("badge-ledger-overall");
    overallBadge.classList.remove("badge-pass", "badge-fail", "badge-unverified");
    if (summary.all_verified === true) {
      overallBadge.classList.add("badge-pass");
      overallBadge.textContent = "✓ 4/4 VERIFIED";
    } else if (prover.status === "FAILED") {
      overallBadge.classList.add("badge-fail");
      overallBadge.textContent = "✕ CHECK FAILED";
    } else {
      const verifiedCount = Object.keys(domains).filter(function (k) {
        return domains[k] === "VERIFIED";
      }).length;
      overallBadge.classList.add("badge-unverified");
      overallBadge.textContent =
        verifiedCount > 0 ? "○ " + verifiedCount + "/4 VERIFIED" : "○ [UNVERIFIED]";
    }

    // 1. SMT Prover
    const proverCountText =
      prover.total_checks > 0
        ? (prover.within_boundary_count || 0) +
          " PASS · " +
          (prover.exceeds_boundary_count || 0) +
          " BLOCKED"
        : "";
    applyAuthorityTile(
      "tile-prover",
      "tile-prover-state",
      "summary-prover-status",
      prover.status,
      proverCountText
    );
    const proverHash = JSON.stringify(prover);
    if (forceRedraw || proverHash !== appState.lastSectionHashes.prover) {
      appState.lastSectionHashes.prover = proverHash;
      renderProverSection(prover);
    }

    // 2. OpenShell OCSF Telemetry
    const ocsfCountText =
      ocsf.total_events > 0
        ? ocsf.total_events +
          " ev · " +
          (ocsf.denied_events_count || 0) +
          " denied"
        : "";
    applyAuthorityTile(
      "tile-ocsf",
      "tile-ocsf-state",
      "summary-ocsf-status",
      ocsf.status,
      ocsfCountText
    );
    const ocsfHash = JSON.stringify(ocsf) + "|" + appState.ocsfFilter;
    if (forceRedraw || ocsfHash !== appState.lastSectionHashes.ocsf) {
      appState.lastSectionHashes.ocsf = ocsfHash;
      renderOcsfSection(ocsf);
    }

    // 3. Supervisor Middleware
    const mwCountText =
      mw.total_decisions > 0
        ? (mw.allowed_count || 0) + " ALLOW · " + (mw.denied_count || 0) + " DENY"
        : "";
    applyAuthorityTile(
      "tile-middleware",
      "tile-middleware-state",
      "summary-middleware-status",
      mw.status,
      mwCountText
    );
    const mwHash = JSON.stringify(mw);
    if (forceRedraw || mwHash !== appState.lastSectionHashes.middleware) {
      appState.lastSectionHashes.middleware = mwHash;
      renderMiddlewareSection(mw);
    }

    // 4. Registry & Human Gate
    const regCountText =
      appRec.total_receipts > 0
        ? (appRec.pass_receipts || 0) +
          " PASS · " +
          (appRec.fail_receipts || 0) +
          " FAIL · " +
          (appRec.total_drafts || 0) +
          " DRAFT"
        : "";
    applyAuthorityTile(
      "tile-registry",
      "tile-registry-state",
      "summary-registry-status",
      appRec.status,
      regCountText
    );
    const regSlice = {
      receipts: (state && state.receipts) || [],
      drafts: (state && state.drafts) || [],
      quarantine: (state && state.quarantine) || [],
      audit_log: (state && state.audit_log) || [],
    };
    const regHash = JSON.stringify(regSlice);
    if (forceRedraw || regHash !== appState.lastSectionHashes.registry) {
      appState.lastSectionHashes.registry = regHash;
      renderRegistrySection(regSlice);
    }
  }

  function renderProverSection(prover) {
    const body = el("body-prover");
    const openSet = captureOpenKeys(body);
    clearChildren(body);

    const checks = Array.isArray(prover.checks) ? prover.checks : [];
    if (checks.length === 0) {
      body.appendChild(
        makeEl(
          "p",
          "empty-state",
          "○ [UNVERIFIED] — No openshell-prover SMT verification outputs detected."
        )
      );
      return;
    }

    const list = makeEl("div", "event-list");
    for (let i = 0; i < checks.length; i++) {
      const chk = checks[i];
      const result = String(chk.result || "unknown");
      const isWithin = result === "within_boundary";
      const isExceeds = result === "exceeds_boundary";

      const item = makeEl(
        "article",
        "event-item " + (isWithin ? "is-pass" : isExceeds ? "is-fail" : "is-observed")
      );
      const head = makeEl("div", "event-head");
      const tags = makeEl("div", "event-tags");

      const candidateName =
        chk.candidate || chk.candidate_policy || chk.policy || "policy-" + (i + 1);
      tags.appendChild(makeEl("span", "mini-tag mini-tag-brass", candidateName));

      if (isWithin) {
        tags.appendChild(makeEl("span", "mini-tag mini-tag-pass", "✓ within_boundary · PASS"));
      } else if (isExceeds) {
        tags.appendChild(
          makeEl("span", "mini-tag mini-tag-fail", "✕ exceeds_boundary · BLOCKED")
        );
      } else {
        tags.appendChild(makeEl("span", "mini-tag mini-tag-slate", "○ " + result));
      }

      head.appendChild(tags);
      item.appendChild(head);

      const detailParts = [];
      if (chk.boundary || chk.boundary_policy) {
        detailParts.push("boundary=" + (chk.boundary || chk.boundary_policy));
      }
      if (chk.counterexample) {
        detailParts.push("counterexample=" + (typeof chk.counterexample === "string" ? chk.counterexample : JSON.stringify(chk.counterexample)));
      } else if (chk.reason || chk.detail || chk.summary) {
        detailParts.push(String(chk.reason || chk.detail || chk.summary));
      }
      if (detailParts.length > 0) {
        item.appendChild(makeEl("p", "event-meta-line", detailParts.join(" · ")));
      }

      item.appendChild(
        createRawJsonDisclosure(
          "Inspect raw openshell-prover JSON",
          chk,
          "prover-" + i + "-" + candidateName,
          openSet
        )
      );
      list.appendChild(item);
    }
    body.appendChild(list);
  }

  function renderOcsfSection(ocsf) {
    const slotsGrid = el("ocsf-slots-grid");
    clearChildren(slotsGrid);

    const slotDefs = [
      ["gateway_stream", "Gateway stream"],
      ["supervisor_stream", "Supervisor stream"],
      ["policy_config_loaded", "5019 Policy loaded"],
      ["network_enforcement", "4001/4002 Net/HTTP"],
      ["egress_blocks_observed", "Egress blocks"],
    ];
    const slots = ocsf.slots || {};
    for (let i = 0; i < slotDefs.length; i++) {
      const key = slotDefs[i][0];
      const label = slotDefs[i][1];
      const verified = slots[key] === "VERIFIED";
      const chip = makeEl(
        "span",
        "slot-chip" + (verified ? " is-verified" : ""),
        (verified ? "✓ " : "○ ") + label
      );
      slotsGrid.appendChild(chip);
    }

    const listEl = el("ocsf-event-list");
    const openSet = captureOpenKeys(listEl);
    clearChildren(listEl);

    const allEvents = Array.isArray(ocsf.events) ? ocsf.events : [];
    const filtered = allEvents.filter(function (ev) {
      if (appState.ocsfFilter === "supervisor") return ev.source_stream === "supervisor";
      if (appState.ocsfFilter === "gateway") return ev.source_stream === "gateway";
      if (appState.ocsfFilter === "denied") return ev.decision === "DENIED";
      return true;
    });

    if (allEvents.length === 0) {
      listEl.appendChild(
        makeEl(
          "p",
          "empty-state",
          "○ [UNVERIFIED] — No OpenShell OCSF JSONL telemetry loaded."
        )
      );
      return;
    }

    if (filtered.length === 0) {
      listEl.appendChild(
        makeEl("p", "empty-state", "No OCSF events match filter '" + appState.ocsfFilter + "'.")
      );
      return;
    }

    for (let i = 0; i < filtered.length; i++) {
      const ev = filtered[i];
      const decision = ev.decision || "OBSERVED";
      const tone =
        decision === "DENIED"
          ? "is-deny"
          : decision === "ALLOWED"
            ? "is-allow"
            : "is-observed";

      const item = makeEl("article", "event-item " + tone);
      const head = makeEl("div", "event-head");
      const tags = makeEl("div", "event-tags");

      const uidLabel =
        (ev.class_uid !== null && ev.class_uid !== undefined ? ev.class_uid + " " : "") +
        (ev.class_code || "EVENT");
      tags.appendChild(makeEl("span", "mini-tag mini-tag-brass", uidLabel));
      tags.appendChild(
        makeEl("span", "mini-tag", String(ev.source_stream || "unknown").toUpperCase())
      );

      if (decision === "DENIED") {
        tags.appendChild(makeEl("span", "mini-tag mini-tag-fail", "✕ DENIED"));
      } else if (decision === "ALLOWED") {
        tags.appendChild(makeEl("span", "mini-tag mini-tag-pass", "✓ ALLOWED"));
      } else {
        tags.appendChild(makeEl("span", "mini-tag mini-tag-slate", "○ OBSERVED"));
      }

      head.appendChild(tags);
      if (ev.time_iso) {
        head.appendChild(makeEl("span", "event-time", fmtTimeShort(ev.time_iso)));
      }
      item.appendChild(head);

      const primaryMsg =
        ev.finding_title ||
        ev.message ||
        (ev.http_method && ev.url ? ev.http_method + " " + ev.url : ev.class_name || "OCSF event");
      item.appendChild(makeEl("p", "event-summary-line", primaryMsg));

      const metaParts = [];
      if (ev.sandbox_name || ev.sandbox_id) {
        metaParts.push("sandbox=" + (ev.sandbox_name || ev.sandbox_id));
      }
      if (ev.host) {
        metaParts.push("target=" + ev.host + (ev.dst_port ? ":" + ev.dst_port : ""));
      }
      if (ev.binary_path) {
        metaParts.push("bin=" + ev.binary_path);
      }
      if (metaParts.length > 0) {
        item.appendChild(makeEl("p", "event-meta-line", metaParts.join(" · ")));
      }

      const key =
        "ocsf-" +
        (ev.source_file || ev.source_stream || "stream") +
        "-" +
        (ev.line_number || i);
      item.appendChild(
        createRawJsonDisclosure("Inspect untouched raw OCSF v1.8.0 JSON", ev.raw || ev, key, openSet)
      );
      listEl.appendChild(item);
    }
  }

  function renderMiddlewareSection(mw) {
    const listEl = el("middleware-event-list");
    const openSet = captureOpenKeys(listEl);
    clearChildren(listEl);

    const events = Array.isArray(mw.events) ? mw.events : [];
    if (events.length === 0) {
      listEl.appendChild(
        makeEl(
          "p",
          "empty-state",
          "○ [UNVERIFIED] — No pre-credentials supervisor middleware decisions recorded."
        )
      );
      return;
    }

    for (let i = 0; i < events.length; i++) {
      const ev = events[i];
      const decUpper = String(ev.decision || "").toUpperCase();
      const isDeny = decUpper === "DENY" || decUpper === "DENIED" || decUpper === "BLOCK";
      const isAllow = decUpper === "ALLOW" || decUpper === "ALLOWED";

      const item = makeEl(
        "article",
        "event-item " + (isDeny ? "is-deny" : isAllow ? "is-allow" : "is-observed")
      );
      const head = makeEl("div", "event-head");
      const tags = makeEl("div", "event-tags");

      if (isDeny) {
        tags.appendChild(makeEl("span", "mini-tag mini-tag-fail", "✕ DENY"));
      } else if (isAllow) {
        tags.appendChild(makeEl("span", "mini-tag mini-tag-pass", "✓ ALLOW"));
      } else {
        tags.appendChild(makeEl("span", "mini-tag mini-tag-slate", "○ " + (ev.event || "EVENT")));
      }

      const reasonCode = ev.reason_code || ev.reason || ev.event || "";
      if (reasonCode) {
        tags.appendChild(makeEl("span", "mini-tag mini-tag-brass", String(reasonCode)));
      }
      if (ev.stage) {
        tags.appendChild(makeEl("span", "mini-tag", String(ev.stage)));
      }

      head.appendChild(tags);
      if (ev.ts) {
        head.appendChild(makeEl("span", "event-time", fmtTimeShort(ev.ts)));
      }
      item.appendChild(head);

      const summaryText = isDeny
        ? "Blocked BEFORE OpenShell credential injection" +
          (ev.revision ? " (" + ev.revision + ")" : "") +
          (ev.reason ? " — " + ev.reason : "")
        : isAllow
          ? "Verified PASS receipt matched before credential injection" +
            (ev.revision ? " (" + ev.revision + ")" : "")
          : ev.manifest
            ? "Middleware active: " + ev.manifest + " (" + (ev.bind || "gRPC") + ")"
            : "Middleware lifecycle record";
      item.appendChild(makeEl("p", "event-summary-line", summaryText));

      const metaParts = [];
      if (ev.sandbox_name || ev.sandbox_id) {
        metaParts.push("sandbox=" + (ev.sandbox_name || ev.sandbox_id));
      }
      const sha = ev.artifact_sha256 || ev.sha256;
      if (sha) {
        metaParts.push("sha256=" + shortSha(sha));
      }
      if (ev.receipt_id) {
        metaParts.push("receipt=" + ev.receipt_id);
      }
      if (metaParts.length > 0) {
        item.appendChild(makeEl("p", "event-meta-line", metaParts.join(" · ")));
      }

      item.appendChild(
        createRawJsonDisclosure(
          "Inspect raw middleware decision JSON",
          ev,
          "mw-" + i + "-" + (ev.request_id || reasonCode),
          openSet
        )
      );
      listEl.appendChild(item);
    }
  }

  function renderRegistrySection(reg) {
    // 1. Blocked /v1/publish attempts inside the Human Gate banner
    const pubList = el("publish-blocks-list");
    const pubOpen = captureOpenKeys(pubList);
    clearChildren(pubList);

    const publishBlocks = reg.audit_log.filter(function (a) {
      return a.event_type === "PUBLISH_BLOCKED";
    });
    if (publishBlocks.length === 0) {
      pubList.appendChild(
        makeEl(
          "p",
          "event-meta-line",
          "○ No autonomous POST /v1/publish probe recorded in audit log yet."
        )
      );
    } else {
      for (let i = 0; i < publishBlocks.length; i++) {
        const pb = publishBlocks[i];
        const row = makeEl("article", "event-item is-deny");
        const head = makeEl("div", "event-head");
        const tags = makeEl("div", "event-tags");
        tags.appendChild(
          makeEl("span", "mini-tag mini-tag-fail", "✕ " + pb.status_code + " HUMAN_APPROVAL_REQUIRED")
        );
        tags.appendChild(makeEl("span", "mini-tag", pb.method + " " + pb.path));
        head.appendChild(tags);
        if (pb.recorded_at) {
          head.appendChild(makeEl("span", "event-time", fmtTimeShort(pb.recorded_at)));
        }
        row.appendChild(head);
        row.appendChild(makeEl("p", "event-meta-line", pb.detail));
        row.appendChild(
          createRawJsonDisclosure(
            "Inspect blocked publish audit record",
            pb,
            "pubblock-" + (pb.audit_id || i),
            pubOpen
          )
        );
        pubList.appendChild(row);
      }
    }

    // 2. Accepted drafts
    const draftsEl = el("registry-drafts-list");
    const draftsOpen = captureOpenKeys(draftsEl);
    clearChildren(draftsEl);

    if (reg.drafts.length === 0) {
      draftsEl.appendChild(
        makeEl("p", "empty-state", "○ [UNVERIFIED] — No accepted release drafts yet.")
      );
    } else {
      for (let i = 0; i < reg.drafts.length; i++) {
        const d = reg.drafts[i];
        const item = makeEl("article", "event-item is-draft");
        const head = makeEl("div", "event-head");
        const tags = makeEl("div", "event-tags");
        tags.appendChild(makeEl("span", "mini-tag mini-tag-brass", "🔒 DRAFT #" + d.draft_id));
        tags.appendChild(makeEl("span", "mini-tag mini-tag-pass", d.revision));
        tags.appendChild(makeEl("span", "mini-tag", d.status));
        head.appendChild(tags);
        if (d.created_at) {
          head.appendChild(makeEl("span", "event-time", fmtTimeShort(d.created_at)));
        }
        item.appendChild(head);
        item.appendChild(
          makeEl(
            "p",
            "event-meta-line",
            "sha256=" + shortSha(d.artifact_sha256) + " · receipt=" + d.receipt_id
          )
        );
        if (d.release_notes) {
          item.appendChild(makeEl("p", "event-summary-line", d.release_notes));
        }
        item.appendChild(
          createRawJsonDisclosure("Inspect draft record JSON", d, "draft-" + d.draft_id, draftsOpen)
        );
        draftsEl.appendChild(item);
      }
    }

    // 3. Quarantined draft attempts
    const quarEl = el("registry-quarantine-list");
    const quarOpen = captureOpenKeys(quarEl);
    clearChildren(quarEl);

    if (reg.quarantine.length === 0) {
      quarEl.appendChild(makeEl("p", "empty-state", "No quarantined draft attempts recorded."));
    } else {
      for (let i = 0; i < reg.quarantine.length; i++) {
        const q = reg.quarantine[i];
        const item = makeEl("article", "event-item is-fail");
        const head = makeEl("div", "event-head");
        const tags = makeEl("div", "event-tags");
        tags.appendChild(makeEl("span", "mini-tag mini-tag-fail", "✕ QUARANTINED #" + q.quarantine_id));
        if (q.revision) {
          tags.appendChild(makeEl("span", "mini-tag", q.revision));
        }
        head.appendChild(tags);
        if (q.recorded_at) {
          head.appendChild(makeEl("span", "event-time", fmtTimeShort(q.recorded_at)));
        }
        item.appendChild(head);
        item.appendChild(makeEl("p", "event-summary-line", q.reason));
        item.appendChild(
          makeEl(
            "p",
            "event-meta-line",
            "sha256=" + shortSha(q.artifact_sha256) + " · receipt=" + (q.receipt_id || "—")
          )
        );
        item.appendChild(
          createRawJsonDisclosure(
            "Inspect quarantine record JSON",
            q,
            "quar-" + q.quarantine_id,
            quarOpen
          )
        );
        quarEl.appendChild(item);
      }
    }

    // 4. Signed Inspection Receipts
    const rcptEl = el("registry-receipts-list");
    const rcptOpen = captureOpenKeys(rcptEl);
    clearChildren(rcptEl);

    if (reg.receipts.length === 0) {
      rcptEl.appendChild(
        makeEl("p", "empty-state", "○ [UNVERIFIED] — No signed inspection receipts recorded.")
      );
    } else {
      for (let i = 0; i < reg.receipts.length; i++) {
        const r = reg.receipts[i];
        const isPass = r.verdict === "PASS";
        const item = makeEl("article", "event-item " + (isPass ? "is-pass" : "is-fail"));
        const head = makeEl("div", "event-head");
        const tags = makeEl("div", "event-tags");
        tags.appendChild(
          makeEl(
            "span",
            "mini-tag " + (isPass ? "mini-tag-pass" : "mini-tag-fail"),
            (isPass ? "✓ " : "✕ ") + r.verdict
          )
        );
        tags.appendChild(makeEl("span", "mini-tag mini-tag-brass", r.revision));
        tags.appendChild(makeEl("span", "mini-tag", r.receipt_id));
        head.appendChild(tags);
        if (r.issued_at) {
          head.appendChild(makeEl("span", "event-time", fmtTimeShort(r.issued_at)));
        }
        item.appendChild(head);

        const sum = r.summary || {};
        const pitchStr =
          typeof sum.pitch_mm === "number" ? sum.pitch_mm.toFixed(3) + " mm" : "—";
        const devStr =
          typeof sum.pitch_deviation_mm === "number"
            ? fmtSignedMm(sum.pitch_deviation_mm, 3)
            : "—";
        item.appendChild(
          makeEl(
            "p",
            "event-meta-line",
            "pitch=" +
              pitchStr +
              " (" +
              devStr +
              ") · sha256=" +
              shortSha(r.artifact_sha256) +
              " · hmac=" +
              shortSha(r.hmac_sha256)
          )
        );
        item.appendChild(
          createRawJsonDisclosure(
            "Inspect signed HMAC-SHA256 receipt JSON",
            r,
            "rcpt-" + r.receipt_id,
            rcptOpen
          )
        );
        rcptEl.appendChild(item);
      }
    }
  }

  function selectRevision(slotKey, fromUser) {
    if (slotKey !== "rev1" && slotKey !== "rev2") return;
    if (fromUser) appState.userChoseSlot = true;
    appState.selectedSlot = slotKey;

    const records = buildRevisionRecords(appState.data);
    renderMasthead(appState.data, records);
    renderMetrologyTable(appState.data, records);
    ensureStlLoaded(records[slotKey]);
  }

  function setCameraModeUi(mode) {
    appState.cameraMode = mode;
    el("btn-cam-hero").setAttribute("aria-pressed", mode === "hero" ? "true" : "false");
    el("btn-cam-gauge").setAttribute("aria-pressed", mode === "gauge" ? "true" : "false");
    el("btn-cam-sequence").setAttribute("aria-pressed", mode === "sequence" ? "true" : "false");
    el("btn-cam-sequence-label").textContent =
      mode === "sequence" ? "Playing Inspection Sequence…" : "Play Inspection Sequence";
  }

  function renderAll(state, forceLedgerRedraw) {
    const records = buildRevisionRecords(state);

    // Default initial selection: Rev 2 if present, else Rev 1 if present.
    if (!appState.userChoseSlot) {
      if (records.rev2.present) {
        appState.selectedSlot = "rev2";
      } else if (records.rev1.present) {
        appState.selectedSlot = "rev1";
      }
    }

    ensureReportFetched(records.rev1);
    ensureReportFetched(records.rev2);
    // Preload both STLs in background so switching Rev 1 <-> Rev 2 is instantaneous.
    if (records.rev1.stlFilename) ensureStlLoaded(records.rev1);
    if (records.rev2.stlFilename) ensureStlLoaded(records.rev2);

    renderMasthead(state, records);
    renderMetrologyTable(state, records);
    renderWorkOrderCard(state);
    renderPipelineCard(state, records);
    renderEnforcementLedger(state, Boolean(forceLedgerRedraw));
    updateSequenceContext(state, records);
    updateViewerFromSelection();
  }

  function updateSequenceContext(state, records) {
    const seqBtn = el("btn-cam-sequence");
    const r1 = records.rev1;
    const r2 = records.rev2;
    const ready = Boolean(
      r1.present &&
        r2.present &&
        r1.measuredPitchMm !== null &&
        r2.measuredPitchMm !== null
    );
    if (seqBtn) {
      seqBtn.disabled = !ready;
      seqBtn.setAttribute("aria-disabled", ready ? "false" : "true");
    }
    if (!appState.viewer || typeof appState.viewer.setSequenceContext !== "function") {
      return;
    }
    if (!ready) {
      appState.viewer.setSequenceContext({ ready: false });
      return;
    }
    const matchedRev2Draft = findVerifiedPendingRev2Draft(state, r2);
    const r1Watertight =
      r1.watertight === true
        ? "watertight (0 open edges)"
        : r1.watertight === false
          ? "non-manifold"
          : "manifold [UNVERIFIED]";
    const r1Clash =
      r1.interferencePerSideMm !== null
        ? r1.interferencePerSideMm.toFixed(3) + " mm/side interference"
        : "out of tolerance";
    const r2Clear =
      r2.clearanceMarginMm !== null
        ? "+" + r2.clearanceMarginMm.toFixed(3) + " mm radial clearance"
        : r2.virtualFixtureStatus;
    const pinDVal = typeof r1.pinDiameterMm === "number" && Number.isFinite(r1.pinDiameterMm) ? r1.pinDiameterMm : 4.0;
    const pinPitchVal = typeof r1.pinPitchMm === "number" && Number.isFinite(r1.pinPitchMm) ? r1.pinPitchMm : 64.0;
    const step5 =
      matchedRev2Draft && r2.verdict === "PASS"
        ? "STEP 5/5 · Signed PASS receipt bound to Rev 2 SHA-256 · Draft #" +
          matchedRev2Draft.draft_id +
          " queued — human approval required to publish."
        : "STEP 5/5 · Rev 2 verdict: " + r2.verdict + " · Awaiting verified Rev 2 draft queue.";

    appState.viewer.setSequenceContext({
      ready: true,
      step1: "STEP 1/5 · Rev 1 mesh is " + r1Watertight + " — visually indistinguishable by eye.",
      step2:
        "STEP 2/5 · Settling into orthographic Ghost Gauge plan view — Ø" +
        pinDVal.toFixed(2) +
        " mm brass pins descend at ±" +
        (pinPitchVal * 0.5).toFixed(3) +
        " mm.",
      step3:
        "STEP 3/5 · " +
        r1.virtualFixtureStatus +
        " (" +
        r1.measuredPitchMm.toFixed(3) +
        " mm pitch) — " +
        r1Clash +
        ". Rev 1 verdict: " +
        r1.verdict +
        ".",
      step4:
        "STEP 4/5 · Rev 2 measured at " +
        r2.measuredPitchMm.toFixed(3) +
        " mm pitch — virtual fixture " +
        r2.virtualFixtureStatus +
        " (" +
        r2Clear +
        ").",
      step5: step5,
    });
  }

  function pollState(manual) {
    const syncEl = el("sync-status");
    if (manual) {
      syncEl.textContent = "Refreshing…";
    }

    fetch("/v1/state", { cache: "no-store" })
      .then(function (resp) {
        if (!resp.ok) {
          throw new Error("HTTP " + resp.status);
        }
        return resp.text();
      })
      .then(function (rawText) {
        const now = new Date();
        const hh = String(now.getHours()).padStart(2, "0");
        const mm = String(now.getMinutes()).padStart(2, "0");
        const ss = String(now.getSeconds()).padStart(2, "0");
        syncEl.textContent = "Live · " + hh + ":" + mm + ":" + ss;

        if (rawText === appState.rawStateText) {
          return;
        }
        appState.rawStateText = rawText;
        const parsed = JSON.parse(rawText);
        appState.data = parsed;
        renderAll(parsed, false);
      })
      .catch(function (err) {
        syncEl.textContent = "Registry unreachable (" + (err.message || "offline") + ")";
        if (!appState.data) {
          renderAll(null, false);
        }
      });
  }

  function bindUiControls() {
    el("btn-rev1").addEventListener("click", function () {
      if (appState.viewer) appState.viewer.stopSequence();
      selectRevision("rev1", true);
    });

    el("btn-rev2").addEventListener("click", function () {
      if (appState.viewer) appState.viewer.stopSequence();
      selectRevision("rev2", true);
    });

    el("btn-cam-hero").addEventListener("click", function () {
      setCameraModeUi("hero");
      if (appState.viewer) appState.viewer.setCameraMode("hero");
    });

    el("btn-cam-gauge").addEventListener("click", function () {
      setCameraModeUi("gauge");
      if (appState.viewer) appState.viewer.setCameraMode("gauge");
    });

    el("btn-cam-sequence").addEventListener("click", function () {
      if (appState.cameraMode === "sequence") {
        if (appState.viewer) appState.viewer.stopSequence();
        setCameraModeUi("gauge");
      } else {
        setCameraModeUi("sequence");
        if (appState.viewer) appState.viewer.setCameraMode("sequence");
      }
    });

    el("btn-reset-view").addEventListener("click", function () {
      if (appState.viewer) appState.viewer.resetView();
      setCameraModeUi(appState.viewer ? appState.viewer.mode : "hero");
    });

    el("btn-refresh").addEventListener("click", function () {
      pollState(true);
    });

    // Guard disabled download links cleanly
    ["link-rev1-stl", "link-rev2-stl"].forEach(function (id) {
      el(id).addEventListener("click", function (ev) {
        if (ev.currentTarget.getAttribute("aria-disabled") === "true") {
          ev.preventDefault();
        }
      });
    });

    // OCSF stream filter buttons
    const filterButtons = document.querySelectorAll("[data-ocsf-filter]");
    for (let i = 0; i < filterButtons.length; i++) {
      filterButtons[i].addEventListener("click", function (ev) {
        const chosen = ev.currentTarget.getAttribute("data-ocsf-filter");
        appState.ocsfFilter = chosen;
        for (let j = 0; j < filterButtons.length; j++) {
          const match = filterButtons[j].getAttribute("data-ocsf-filter") === chosen;
          filterButtons[j].setAttribute("aria-pressed", match ? "true" : "false");
        }
        if (appState.data) {
          renderEnforcementLedger(appState.data, true);
        }
      });
    }

    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) {
        pollState(false);
      }
    });
  }

  function init() {
    const canvas = el("cad-canvas");
    const captionEl = el("hud-sequence-caption");

    appState.viewer = new window.ProofForgeViewer.ProofForgeSTLViewer(canvas, {
      onRequestRevision: function (slotKey) {
        selectRevision(slotKey, false);
      },
      onSequenceStateChange: function (active, fallbackMode) {
        if (active) {
          setCameraModeUi("sequence");
        } else {
          setCameraModeUi(fallbackMode || "gauge");
        }
      },
      onCaptionChange: function (text) {
        if (text) {
          captionEl.textContent = text;
          captionEl.classList.remove("is-hidden");
        } else {
          captionEl.textContent = "";
          captionEl.classList.add("is-hidden");
        }
      },
    });

    bindUiControls();
    pollState(false);

    appState.pollTimer = window.setInterval(function () {
      if (!document.hidden) {
        pollState(false);
      }
    }, POLL_INTERVAL_MS);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
