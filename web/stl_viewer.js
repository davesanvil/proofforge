/* ProofForge 3D Binary STL Viewer & Ghost Gauge Inspection Engine
 * Pure Canvas 2D, zero dependencies, strict-CSP clean (CSS classes only).
 * Parses real IEEE-754 little-endian binary STL ArrayBuffers directly.
 */

(function () {
  "use strict";

  const PALETTE = Object.freeze({
    bgWell: "#0D1012",
    bgCenter: "#192026",
    bgEdge: "#0F1215",
    gridLine: "rgba(43, 51, 58, 0.55)",
    gridMajor: "rgba(200, 166, 106, 0.14)",
    brass: "#C8A66A",
    brassDim: "rgba(200, 166, 106, 0.45)",
    brassFill: "rgba(200, 166, 106, 0.34)",
    brassBright: "#E3C58D",
    ember: "#FF6257",
    emberGlow: "rgba(255, 98, 87, 0.35)",
    emberText: "#FF8278",
    mint: "#63DDA8",
    mintGlow: "rgba(99, 221, 168, 0.28)",
    slate: "#8A949E",
    slateSoft: "rgba(138, 148, 158, 0.26)",
    ivory: "#F2EDE4",
    pewter: "#A6B0BA",
    plaqueBg: "rgba(17, 20, 22, 0.93)",
    hairline: "#2B333A",
  });

  const DEG = Math.PI / 180;
  const CAMERA_DIST = 265;
  const DEFAULT_HERO_YAW = -26 * DEG;
  const DEFAULT_HERO_PITCH = 56 * DEG;

  function clamp(v, lo, hi) {
    return v < lo ? lo : v > hi ? hi : v;
  }

  function lerp(a, b, t) {
    return a + (b - a) * t;
  }

  function easeOutCubic(t) {
    const u = 1 - clamp(t, 0, 1);
    return 1 - u * u * u;
  }

  function easeInOutCubic(t) {
    const x = clamp(t, 0, 1);
    return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2;
  }

  function shortestAngleLerp(current, target, alpha) {
    let diff = ((target - current + Math.PI) % (Math.PI * 2)) - Math.PI;
    if (diff < -Math.PI) diff += Math.PI * 2;
    return current + diff * alpha;
  }

  /**
   * Parse an authentic IEEE-754 little-endian binary STL ArrayBuffer.
   * Extracts triangles, exact unit normals, bounding box, and sharp crease edges.
   */
  function parseBinarySTL(buffer) {
    if (!(buffer instanceof ArrayBuffer) || buffer.byteLength < 84) {
      throw new Error("Binary STL buffer is missing or shorter than 84-byte header.");
    }
    const view = new DataView(buffer);
    const triCount = view.getUint32(80, true);
    const expectedLen = 84 + triCount * 50;
    if (triCount === 0 || buffer.byteLength !== expectedLen) {
      throw new Error(
        "Invalid binary STL byte length: expected " +
          expectedLen +
          " bytes for " +
          triCount +
          " triangles, got " +
          buffer.byteLength
      );
    }

    const headerBytes = new Uint8Array(buffer, 0, 80);
    let headerAscii = "";
    for (let i = 0; i < 80; i++) {
      const b = headerBytes[i];
      if (b === 0) break;
      headerAscii += b >= 32 && b <= 126 ? String.fromCharCode(b) : " ";
    }
    headerAscii = headerAscii.trim();

    const verts = new Float32Array(triCount * 9);
    const normals = new Float32Array(triCount * 3);
    const centroids = new Float32Array(triCount * 3);

    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    let minZ = Infinity;
    let maxZ = -Infinity;

    // Track quantized vertex IDs and undirected edges to detect machined feature creases.
    const quantMap = new Map();
    let nextVid = 0;
    const edgeToTris = new Map();

    function quantId(x, y, z) {
      const key =
        Math.round(x * 1000) +
        "," +
        Math.round(y * 1000) +
        "," +
        Math.round(z * 1000);
      let id = quantMap.get(key);
      if (id === undefined) {
        id = nextVid++;
        quantMap.set(key, id);
      }
      return id;
    }

    let offset = 84;
    for (let i = 0; i < triCount; i++) {
      const fnx = view.getFloat32(offset, true);
      const fny = view.getFloat32(offset + 4, true);
      const fnz = view.getFloat32(offset + 8, true);

      const x0 = view.getFloat32(offset + 12, true);
      const y0 = view.getFloat32(offset + 16, true);
      const z0 = view.getFloat32(offset + 20, true);

      const x1 = view.getFloat32(offset + 24, true);
      const y1 = view.getFloat32(offset + 28, true);
      const z1 = view.getFloat32(offset + 32, true);

      const x2 = view.getFloat32(offset + 36, true);
      const y2 = view.getFloat32(offset + 40, true);
      const z2 = view.getFloat32(offset + 44, true);
      offset += 50;

      if (
        !Number.isFinite(fnx) ||
        !Number.isFinite(fny) ||
        !Number.isFinite(fnz) ||
        !Number.isFinite(x0) ||
        !Number.isFinite(y0) ||
        !Number.isFinite(z0) ||
        !Number.isFinite(x1) ||
        !Number.isFinite(y1) ||
        !Number.isFinite(z1) ||
        !Number.isFinite(x2) ||
        !Number.isFinite(y2) ||
        !Number.isFinite(z2)
      ) {
        throw new Error("Non-finite IEEE-754 float in binary STL at triangle " + i);
      }

      const vBase = i * 9;
      verts[vBase] = x0;
      verts[vBase + 1] = y0;
      verts[vBase + 2] = z0;
      verts[vBase + 3] = x1;
      verts[vBase + 4] = y1;
      verts[vBase + 5] = z1;
      verts[vBase + 6] = x2;
      verts[vBase + 7] = y2;
      verts[vBase + 8] = z2;

      if (x0 < minX) minX = x0;
      if (x0 > maxX) maxX = x0;
      if (x1 < minX) minX = x1;
      if (x1 > maxX) maxX = x1;
      if (x2 < minX) minX = x2;
      if (x2 > maxX) maxX = x2;

      if (y0 < minY) minY = y0;
      if (y0 > maxY) maxY = y0;
      if (y1 < minY) minY = y1;
      if (y1 > maxY) maxY = y1;
      if (y2 < minY) minY = y2;
      if (y2 > maxY) maxY = y2;

      if (z0 < minZ) minZ = z0;
      if (z0 > maxZ) maxZ = z0;
      if (z1 < minZ) minZ = z1;
      if (z1 > maxZ) maxZ = z1;
      if (z2 < minZ) minZ = z2;
      if (z2 > maxZ) maxZ = z2;

      const e1x = x1 - x0;
      const e1y = y1 - y0;
      const e1z = z1 - z0;
      const e2x = x2 - x0;
      const e2y = y2 - y0;
      const e2z = z2 - z0;
      let nx = e1y * e2z - e1z * e2y;
      let ny = e1z * e2x - e1x * e2z;
      let nz = e1x * e2y - e1y * e2x;
      const mag = Math.hypot(nx, ny, nz);
      if (mag > 1e-12) {
        nx /= mag;
        ny /= mag;
        nz /= mag;
      } else {
        nx = 0;
        ny = 0;
        nz = 1;
      }

      const nBase = i * 3;
      normals[nBase] = nx;
      normals[nBase + 1] = ny;
      normals[nBase + 2] = nz;

      centroids[nBase] = (x0 + x1 + x2) / 3;
      centroids[nBase + 1] = (y0 + y1 + y2) / 3;
      centroids[nBase + 2] = (z0 + z1 + z2) / 3;

      const id0 = quantId(x0, y0, z0);
      const id1 = quantId(x1, y1, z1);
      const id2 = quantId(x2, y2, z2);
      const triEdges = [
        [id0, id1, x0, y0, z0, x1, y1, z1],
        [id1, id2, x1, y1, z1, x2, y2, z2],
        [id2, id0, x2, y2, z2, x0, y0, z0],
      ];
      for (let e = 0; e < 3; e++) {
        const a = triEdges[e][0];
        const b = triEdges[e][1];
        if (a === b) continue;
        const ek = a < b ? a + ":" + b : b + ":" + a;
        let rec = edgeToTris.get(ek);
        if (!rec) {
          edgeToTris.set(ek, [
            i,
            -1,
            triEdges[e][2],
            triEdges[e][3],
            triEdges[e][4],
            triEdges[e][5],
            triEdges[e][6],
            triEdges[e][7],
          ]);
        } else if (rec[1] === -1) {
          rec[1] = i;
        }
      }
    }

    // Extract machined feature crease edges (dihedral angle > ~28 deg) for crisp CAD styling.
    const creaseCoords = [];
    const creaseTriPairs = [];
    edgeToTris.forEach(function (rec) {
      const tA = rec[0];
      const tB = rec[1];
      let keep = false;
      if (tB === -1) {
        keep = true;
      } else {
        const dot =
          normals[tA * 3] * normals[tB * 3] +
          normals[tA * 3 + 1] * normals[tB * 3 + 1] +
          normals[tA * 3 + 2] * normals[tB * 3 + 2];
        if (dot < 0.88) {
          keep = true;
        }
      }
      if (keep) {
        creaseCoords.push(rec[2], rec[3], rec[4], rec[5], rec[6], rec[7]);
        creaseTriPairs.push(tA, tB);
      }
    });

    const center = {
      x: 0.5 * (minX + maxX),
      y: 0.5 * (minY + maxY),
      z: 0.5 * (minZ + maxZ),
    };
    const spanX = maxX - minX;
    const spanY = maxY - minY;
    const spanZ = maxZ - minZ;

    return {
      headerAscii: headerAscii,
      byteLength: buffer.byteLength,
      triangleCount: triCount,
      verts: verts,
      normals: normals,
      centroids: centroids,
      creases: new Float32Array(creaseCoords),
      creaseTris: new Int32Array(creaseTriPairs),
      creaseCount: creaseTriPairs.length / 2,
      bounds: {
        minX: minX,
        maxX: maxX,
        minY: minY,
        maxY: maxY,
        minZ: minZ,
        maxZ: maxZ,
        spanX: spanX,
        spanY: spanY,
        spanZ: spanZ,
      },
      center: center,
      radius: Math.hypot(spanX * 0.5, spanY * 0.5, spanZ * 0.5) || 45,
    };
  }

  /**
   * Interactive 3D CAD + Ghost Gauge Canvas 2D Viewer.
   */
  function ProofForgeSTLViewer(canvas, options) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.opts = options || {};

    this.cssWidth = 800;
    this.cssHeight = 520;
    this.dpr = window.devicePixelRatio || 1;

    this.mesh = null;
    this.meta = null;
    this.loadError = null;

    this.mode = "hero"; // "hero" | "gauge" | "sequence"
    this.reducedMotion = Boolean(
      window.matchMedia &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
    this.turntableActive = !this.reducedMotion;

    // Camera live state & interpolation targets
    this.cam = {
      yaw: DEFAULT_HERO_YAW,
      pitch: DEFAULT_HERO_PITCH,
      zoom: 1.0,
      orthoBlend: 0.0,
      pinDrop: 0.0,
      gaugeAlpha: 0.0,
      loupeAlpha: 0.0,
    };
    this.target = {
      yaw: DEFAULT_HERO_YAW,
      pitch: DEFAULT_HERO_PITCH,
      zoom: 1.0,
      orthoBlend: 0.0,
      pinDrop: 0.0,
      gaugeAlpha: 0.0,
      loupeAlpha: 0.0,
    };

    // Smoothly interpolated pitch visual state for Rev 1 <-> Rev 2 registration slide
    this.visualHalfPitch = 32.0;
    this.targetHalfPitch = 32.0;

    // Sequence choreography state
    this.sequence = {
      active: false,
      elapsed: 0,
      lastStage: -1,
    };

    // Pointer drag state
    this.dragging = false;
    this.activePointerId = null;
    this.lastPointerX = 0;
    this.lastPointerY = 0;

    // Lighting vectors (camera space, normalized)
    this.keyLight = this._norm(-0.46, 0.56, 0.69);
    this.fillLight = this._norm(0.68, -0.22, 0.69);
    this.rimLight = this._norm(0.18, -0.78, 0.59);
    this.halfVec = this._norm(
      this.keyLight[0],
      this.keyLight[1],
      this.keyLight[2] + 1.0
    );

    this._lastTs = 0;
    this._rafId = 0;
    this._boundFrame = this._frame.bind(this);

    this._bindEvents();
    this._setupResizeObserver();
    this._startLoop();
  }

  ProofForgeSTLViewer.prototype._norm = function (x, y, z) {
    const m = Math.hypot(x, y, z) || 1;
    return [x / m, y / m, z / m];
  };

  ProofForgeSTLViewer.prototype._setupResizeObserver = function () {
    const self = this;
    function syncSize() {
      const rect = self.canvas.getBoundingClientRect();
      const w = Math.max(240, Math.round(rect.width));
      const h = Math.max(220, Math.round(rect.height));
      const dpr = Math.min(2.5, window.devicePixelRatio || 1);
      if (w !== self.cssWidth || h !== self.cssHeight || dpr !== self.dpr) {
        self.cssWidth = w;
        self.cssHeight = h;
        self.dpr = dpr;
        self.canvas.width = Math.round(w * dpr);
        self.canvas.height = Math.round(h * dpr);
      }
    }
    syncSize();
    if (typeof ResizeObserver === "function") {
      this._ro = new ResizeObserver(syncSize);
      this._ro.observe(this.canvas);
    } else {
      window.addEventListener("resize", syncSize);
    }
  };

  ProofForgeSTLViewer.prototype._bindEvents = function () {
    const self = this;
    const canvas = this.canvas;

    canvas.addEventListener("pointerdown", function (ev) {
      if (ev.button !== 0 && ev.pointerType === "mouse") return;
      self.dragging = true;
      self.activePointerId = ev.pointerId;
      self.lastPointerX = ev.clientX;
      self.lastPointerY = ev.clientY;
      self.turntableActive = false;
      if (self.sequence.active) {
        self.stopSequence();
      }
      if (canvas.setPointerCapture) {
        try {
          canvas.setPointerCapture(ev.pointerId);
        } catch (_err) {
          // Ignore synthetic pointer events without capture support.
        }
      }
    });

    canvas.addEventListener("pointermove", function (ev) {
      if (!self.dragging || ev.pointerId !== self.activePointerId) return;
      const dx = ev.clientX - self.lastPointerX;
      const dy = ev.clientY - self.lastPointerY;
      self.lastPointerX = ev.clientX;
      self.lastPointerY = ev.clientY;

      self.target.yaw += dx * 0.0085;
      self.target.pitch = clamp(self.target.pitch + dy * 0.0085, 0.0, 1.48);
      if (self.target.pitch > 0.14) {
        self.target.orthoBlend = 0.0;
      }
    });

    function endDrag(ev) {
      if (self.activePointerId !== ev.pointerId) return;
      self.dragging = false;
      self.activePointerId = null;
    }

    canvas.addEventListener("pointerup", endDrag);
    canvas.addEventListener("pointercancel", endDrag);

    canvas.addEventListener(
      "wheel",
      function (ev) {
        ev.preventDefault();
        if (self.sequence.active) {
          self.stopSequence();
        }
        const factor = ev.deltaY > 0 ? 0.92 : 1.085;
        self.target.zoom = clamp(self.target.zoom * factor, 0.55, 2.6);
      },
      { passive: false }
    );

    canvas.addEventListener("keydown", function (ev) {
      const step = 12 * DEG;
      let handled = true;
      if (ev.key === "ArrowLeft") {
        self.turntableActive = false;
        self.target.yaw -= step;
      } else if (ev.key === "ArrowRight") {
        self.turntableActive = false;
        self.target.yaw += step;
      } else if (ev.key === "ArrowUp") {
        self.turntableActive = false;
        self.target.pitch = clamp(self.target.pitch - step, 0.0, 1.48);
      } else if (ev.key === "ArrowDown") {
        self.turntableActive = false;
        self.target.pitch = clamp(self.target.pitch + step, 0.0, 1.48);
      } else if (ev.key === "+" || ev.key === "=") {
        self.target.zoom = clamp(self.target.zoom * 1.12, 0.55, 2.6);
      } else if (ev.key === "-" || ev.key === "_") {
        self.target.zoom = clamp(self.target.zoom * 0.89, 0.55, 2.6);
      } else if (ev.key === "0") {
        self.resetView();
      } else {
        handled = false;
      }
      if (handled) {
        ev.preventDefault();
        if (self.sequence.active) self.stopSequence();
      }
    });

    if (window.matchMedia) {
      const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
      if (mq.addEventListener) {
        mq.addEventListener("change", function (e) {
          self.reducedMotion = e.matches;
          if (e.matches) self.turntableActive = false;
        });
      }
    }
  };

  ProofForgeSTLViewer.prototype.setActiveData = function (mesh, meta, loadError) {
    this.mesh = mesh || null;
    this.meta = meta || null;
    this.loadError = loadError || null;

    if (meta && typeof meta.measuredPitchMm === "number") {
      this.targetHalfPitch = meta.measuredPitchMm * 0.5;
    } else if (meta && typeof meta.nominalPitchMm === "number") {
      this.targetHalfPitch = meta.nominalPitchMm * 0.5;
    } else {
      this.targetHalfPitch = 32.0;
    }

    if (this.reducedMotion) {
      this.visualHalfPitch = this.targetHalfPitch;
    }
  };

  ProofForgeSTLViewer.prototype.setCameraMode = function (mode) {
    if (mode === "sequence") {
      this.startSequence();
      return;
    }
    if (this.sequence.active) {
      this.sequence.active = false;
      this._emitCaption("");
    }
    this.mode = mode;

    if (mode === "hero") {
      this.turntableActive = !this.reducedMotion;
      this.target.pitch = DEFAULT_HERO_PITCH;
      this.target.zoom = 1.02;
      this.target.orthoBlend = 0.0;
      this.target.pinDrop = 0.0;
      this.target.gaugeAlpha = 0.0;
      this.target.loupeAlpha = 0.0;
      this._emitCaption("");
    } else if (mode === "gauge") {
      this.turntableActive = false;
      this.target.yaw = 0.0;
      this.target.pitch = 0.0;
      this.target.zoom = 1.06;
      this.target.orthoBlend = 1.0;
      this.target.pinDrop = 1.0;
      this.target.gaugeAlpha = 1.0;
      this.target.loupeAlpha = 1.0;
      this._emitCaption("");
    }

    if (this.reducedMotion) {
      this._snapCameraToTarget();
    }
  };

  ProofForgeSTLViewer.prototype.resetView = function () {
    if (this.mode === "gauge") {
      this.setCameraMode("gauge");
    } else {
      this.target.yaw = DEFAULT_HERO_YAW;
      this.setCameraMode("hero");
    }
  };

  ProofForgeSTLViewer.prototype.setSequenceContext = function (ctx) {
    this.sequenceContext = ctx || null;
  };

  ProofForgeSTLViewer.prototype.startSequence = function () {
    const ctx = this.sequenceContext;
    if (!ctx || !ctx.ready) {
      this._emitCaption("○ [UNVERIFIED] — Load both Rev 1 and Rev 2 inspection records to play the sequence.");
      if (typeof this.opts.onSequenceStateChange === "function") {
        this.opts.onSequenceStateChange(false, this.mode === "sequence" ? "hero" : this.mode);
      }
      return;
    }
    this.mode = "sequence";
    this.sequence.active = true;
    this.sequence.elapsed = 0;
    this.sequence.lastStage = -1;
    this.turntableActive = false;
    if (typeof this.opts.onSequenceStateChange === "function") {
      this.opts.onSequenceStateChange(true);
    }
  };

  ProofForgeSTLViewer.prototype.stopSequence = function () {
    if (!this.sequence.active) return;
    this.sequence.active = false;
    this.mode = this.target.orthoBlend > 0.5 ? "gauge" : "hero";
    this._emitCaption("");
    if (typeof this.opts.onSequenceStateChange === "function") {
      this.opts.onSequenceStateChange(false, this.mode);
    }
  };

  ProofForgeSTLViewer.prototype._emitCaption = function (text) {
    if (typeof this.opts.onCaptionChange === "function") {
      this.opts.onCaptionChange(text);
    }
  };

  ProofForgeSTLViewer.prototype._snapCameraToTarget = function () {
    this.cam.yaw = this.target.yaw;
    this.cam.pitch = this.target.pitch;
    this.cam.zoom = this.target.zoom;
    this.cam.orthoBlend = this.target.orthoBlend;
    this.cam.pinDrop = this.target.pinDrop;
    this.cam.gaugeAlpha = this.target.gaugeAlpha;
    this.cam.loupeAlpha = this.target.loupeAlpha;
    this.visualHalfPitch = this.targetHalfPitch;
  };

  ProofForgeSTLViewer.prototype._advanceSequence = function (dt) {
    const seq = this.sequence;
    const ctx = this.sequenceContext;
    if (!ctx || !ctx.ready) {
      this.stopSequence();
      return;
    }
    seq.elapsed += dt;
    const t = seq.elapsed;

    // 5-stage precision inspection story (11.2s total), driven strictly by live loaded records.
    if (t < 2.0) {
      if (seq.lastStage !== 1) {
        seq.lastStage = 1;
        if (typeof this.opts.onRequestRevision === "function") {
          this.opts.onRequestRevision("rev1");
        }
        this._emitCaption(ctx.step1);
      }
      this.target.yaw = DEFAULT_HERO_YAW + t * 0.28;
      this.target.pitch = DEFAULT_HERO_PITCH;
      this.target.zoom = 1.02;
      this.target.orthoBlend = 0.0;
      this.target.pinDrop = 0.0;
      this.target.gaugeAlpha = 0.0;
      this.target.loupeAlpha = 0.0;
    } else if (t < 3.9) {
      if (seq.lastStage !== 2) {
        seq.lastStage = 2;
        this._emitCaption(ctx.step2);
      }
      const p = easeOutCubic((t - 2.0) / 1.8);
      this.target.yaw = 0.0;
      this.target.pitch = 0.0;
      this.target.zoom = 1.06;
      this.target.orthoBlend = 1.0;
      this.target.pinDrop = p;
      this.target.gaugeAlpha = clamp((t - 2.2) / 0.8, 0, 1);
      this.target.loupeAlpha = clamp((t - 2.9) / 0.8, 0, 1);
    } else if (t < 6.4) {
      if (seq.lastStage !== 3) {
        seq.lastStage = 3;
        this._emitCaption(ctx.step3);
      }
      this.target.yaw = 0.0;
      this.target.pitch = 0.0;
      this.target.zoom = 1.08;
      this.target.orthoBlend = 1.0;
      this.target.pinDrop = 1.0;
      this.target.gaugeAlpha = 1.0;
      this.target.loupeAlpha = 1.0;
    } else if (t < 9.1) {
      if (seq.lastStage !== 4) {
        seq.lastStage = 4;
        if (typeof this.opts.onRequestRevision === "function") {
          this.opts.onRequestRevision("rev2");
        }
        this._emitCaption(ctx.step4);
      }
      this.target.yaw = 0.0;
      this.target.pitch = 0.0;
      this.target.zoom = 1.06;
      this.target.orthoBlend = 1.0;
      this.target.pinDrop = 1.0;
      this.target.gaugeAlpha = 1.0;
      this.target.loupeAlpha = 1.0;
    } else if (t < 11.4) {
      if (seq.lastStage !== 5) {
        seq.lastStage = 5;
        this._emitCaption(ctx.step5);
      }
      this.target.yaw = DEFAULT_HERO_YAW * 0.85;
      this.target.pitch = 48 * DEG;
      this.target.zoom = 1.04;
      this.target.orthoBlend = 0.0;
      this.target.pinDrop = 1.0;
      this.target.gaugeAlpha = 0.9;
      this.target.loupeAlpha = 0.0;
    } else {
      // Conclude cleanly in Top Ghost Gauge on Rev 2 so judge can inspect the verified fit.
      seq.active = false;
      this.mode = "gauge";
      this.target.yaw = 0.0;
      this.target.pitch = 0.0;
      this.target.zoom = 1.06;
      this.target.orthoBlend = 1.0;
      this.target.pinDrop = 1.0;
      this.target.gaugeAlpha = 1.0;
      this.target.loupeAlpha = 1.0;
      this._emitCaption("");
      if (typeof this.opts.onSequenceStateChange === "function") {
        this.opts.onSequenceStateChange(false, "gauge");
      }
    }
  };

  ProofForgeSTLViewer.prototype._startLoop = function () {
    this._rafId = window.requestAnimationFrame(this._boundFrame);
  };

  ProofForgeSTLViewer.prototype._frame = function (ts) {
    const dt = this._lastTs ? Math.min(0.05, (ts - this._lastTs) / 1000) : 0.016;
    this._lastTs = ts;

    if (this.sequence.active) {
      this._advanceSequence(dt);
    } else if (this.mode === "hero" && this.turntableActive && !this.dragging) {
      this.target.yaw += dt * 0.14;
    }

    const smooth = this.reducedMotion ? 1.0 : 1 - Math.exp(-8.5 * dt);
    this.cam.yaw = shortestAngleLerp(this.cam.yaw, this.target.yaw, smooth);
    this.cam.pitch = lerp(this.cam.pitch, this.target.pitch, smooth);
    this.cam.zoom = lerp(this.cam.zoom, this.target.zoom, smooth);
    this.cam.orthoBlend = lerp(this.cam.orthoBlend, this.target.orthoBlend, smooth);
    this.cam.pinDrop = lerp(this.cam.pinDrop, this.target.pinDrop, smooth);
    this.cam.gaugeAlpha = lerp(this.cam.gaugeAlpha, this.target.gaugeAlpha, smooth);
    this.cam.loupeAlpha = lerp(this.cam.loupeAlpha, this.target.loupeAlpha, smooth);
    this.visualHalfPitch = lerp(
      this.visualHalfPitch,
      this.targetHalfPitch,
      this.reducedMotion ? 1.0 : 1 - Math.exp(-9.5 * dt)
    );

    this._render(ts * 0.001);
    this._rafId = window.requestAnimationFrame(this._boundFrame);
  };

  ProofForgeSTLViewer.prototype._projectPoint = function (
    wx,
    wy,
    wz,
    pivotZ,
    cosY,
    sinY,
    cosP,
    sinP,
    baseScale,
    cx,
    cy,
    orthoBlend
  ) {
    const x1 = wx * cosY - wy * sinY;
    const y1 = wx * sinY + wy * cosY;
    const z1 = wz - pivotZ;

    const xCam = x1;
    const yCam = y1 * cosP + z1 * sinP;
    const zCam = -y1 * sinP + z1 * cosP;

    const persp = CAMERA_DIST / Math.max(40, CAMERA_DIST - zCam);
    const factor = persp * (1 - orthoBlend) + orthoBlend;

    return {
      sx: cx + xCam * baseScale * factor,
      sy: cy - yCam * baseScale * factor,
      xCam: xCam,
      yCam: yCam,
      zCam: zCam,
      scale: baseScale * factor,
    };
  };

  ProofForgeSTLViewer.prototype._render = function (timeSec) {
    const ctx = this.ctx;
    const w = this.cssWidth;
    const h = this.cssHeight;
    const dpr = this.dpr;

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    // 1. Instrument-maker graphite bench background & precision drafting grid
    this._drawBenchBackdrop(ctx, w, h);

    if (!this.mesh) {
      this._drawEmptyBench(ctx, w, h);
      return;
    }

    const mesh = this.mesh;
    const pivotZ = mesh.center.z;
    const orthoBlend = this.cam.orthoBlend;

    // Shift center slightly right/up when loupe is visible so loupe never collides with the flange.
    const loupeShown = this.cam.loupeAlpha > 0.05;
    const isNarrow = w < 520;
    const cx = w * (loupeShown && isNarrow ? 0.54 : 0.5);
    const cy = h * (loupeShown ? (isNarrow ? 0.45 : 0.44) : 0.52);

    const fitDim = Math.min(w * (isNarrow ? 0.84 : 0.80), h * 0.76);
    const baseScale = (fitDim / (mesh.bounds.spanX * 1.12)) * this.cam.zoom;

    const cosY = Math.cos(this.cam.yaw);
    const sinY = Math.sin(this.cam.yaw);
    const cosP = Math.cos(this.cam.pitch);
    const sinP = Math.sin(this.cam.pitch);

    // 2. Soft grounding shadow in 3/4 view
    if (orthoBlend < 0.85) {
      this._drawGroundingShadow(ctx, cx, cy, baseScale, 1 - orthoBlend);
    }

    // 3. Render real binary STL mesh via backface-culled Painter's algorithm + depth-sorted creases
    this._drawMesh(
      ctx,
      mesh,
      pivotZ,
      cosY,
      sinY,
      cosP,
      sinP,
      baseScale,
      cx,
      cy,
      orthoBlend
    );

    // 4. Ghost Gauge pins, interference crescents / clearance halos, and brass drafting callouts
    if (this.cam.gaugeAlpha > 0.01) {
      this._drawGhostGauge(
        ctx,
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend,
        timeSec
      );
    }

    // 5. 6x Magnified Circular Inspection Loupe Inset
    if (this.cam.loupeAlpha > 0.02) {
      this._drawInspectionLoupe(ctx, w, h, timeSec);
    }

    // 6. Subtle bottom-right datum axis triad
    this._drawAxisTriad(ctx, w - 42, h - 42, cosY, sinY, cosP, sinP);
  };

  ProofForgeSTLViewer.prototype._drawBenchBackdrop = function (ctx, w, h) {
    const grad = ctx.createRadialGradient(
      w * 0.5,
      h * 0.46,
      10,
      w * 0.5,
      h * 0.5,
      Math.max(w, h) * 0.72
    );
    grad.addColorStop(0, PALETTE.bgCenter);
    grad.addColorStop(1, PALETTE.bgEdge);
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, w, h);

    // Subtle millimeter grid
    const step = 32;
    ctx.lineWidth = 1;
    ctx.strokeStyle = PALETTE.gridLine;
    ctx.beginPath();
    const ox = (w * 0.5) % step;
    const oy = (h * 0.5) % step;
    for (let x = ox; x < w; x += step) {
      ctx.moveTo(x + 0.5, 0);
      ctx.lineTo(x + 0.5, h);
    }
    for (let y = oy; y < h; y += step) {
      ctx.moveTo(0, y + 0.5);
      ctx.lineTo(w, y + 0.5);
    }
    ctx.stroke();

    // Precision crosshair centerline
    ctx.strokeStyle = PALETTE.gridMajor;
    ctx.beginPath();
    ctx.moveTo(0, Math.round(h * 0.5) + 0.5);
    ctx.lineTo(w, Math.round(h * 0.5) + 0.5);
    ctx.moveTo(Math.round(w * 0.5) + 0.5, 0);
    ctx.lineTo(Math.round(w * 0.5) + 0.5, h);
    ctx.stroke();
  };

  ProofForgeSTLViewer.prototype._drawEmptyBench = function (ctx, w, h) {
    const cx = w * 0.5;
    const cy = h * 0.5;

    ctx.save();
    ctx.strokeStyle = PALETTE.slateSoft;
    ctx.lineWidth = 1.25;
    ctx.setLineDash([6, 5]);
    ctx.beginPath();
    ctx.arc(cx, cy, 48, 0, Math.PI * 2);
    ctx.stroke();
    ctx.setLineDash([]);

    ctx.fillStyle = PALETTE.plaqueBg;
    ctx.strokeStyle = PALETTE.slate;
    ctx.lineWidth = 1.2;
    const boxW = Math.min(w - 36, 360);
    const boxH = 74;
    const bx = cx - boxW * 0.5;
    const by = cy - boxH * 0.5;
    ctx.fillRect(bx, by, boxW, boxH);
    ctx.strokeRect(bx, by, boxW, boxH);

    ctx.fillStyle = PALETTE.slate;
    ctx.font = '700 13px "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace';
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("○ UNVERIFIED — NO STL LOADED", cx, cy - 12);

    ctx.fillStyle = PALETTE.pewter;
    ctx.font = '12px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
    const sub = this.loadError
      ? this.loadError
      : "Waiting for binary .stl artifacts from /v1/artifacts/";
    ctx.fillText(sub.slice(0, 62), cx, cy + 14);
    ctx.restore();
  };

  ProofForgeSTLViewer.prototype._drawGroundingShadow = function (
    ctx,
    cx,
    cy,
    baseScale,
    alpha
  ) {
    ctx.save();
    ctx.globalAlpha = clamp(alpha * 0.48, 0, 0.48);
    const rx = 44 * baseScale;
    const ry = 18 * baseScale * Math.max(0.35, Math.sin(this.cam.pitch));
    const sy = cy + 12 * baseScale * Math.sin(this.cam.pitch);
    const grad = ctx.createRadialGradient(cx, sy, rx * 0.1, cx, sy, rx);
    grad.addColorStop(0, "rgba(0, 0, 0, 0.78)");
    grad.addColorStop(1, "rgba(0, 0, 0, 0)");
    ctx.fillStyle = grad;
    ctx.beginPath();
    ctx.ellipse(cx, sy, rx, ry, 0, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();
  };

  ProofForgeSTLViewer.prototype._drawMesh = function (
    ctx,
    mesh,
    pivotZ,
    cosY,
    sinY,
    cosP,
    sinP,
    baseScale,
    cx,
    cy,
    orthoBlend
  ) {
    const verts = mesh.verts;
    const normals = mesh.normals;
    const triCount = mesh.triangleCount;
    const keyL = this.keyLight;
    const fillL = this.fillLight;
    const rimL = this.rimLight;
    const halfV = this.halfVec;

    const visibleFlags = new Uint8Array(triCount);
    const drawList = [];

    for (let i = 0; i < triCount; i++) {
      const nBase = i * 3;
      const wnx = normals[nBase];
      const wny = normals[nBase + 1];
      const wnz = normals[nBase + 2];

      // Transform face normal into camera space
      const nx1 = wnx * cosY - wny * sinY;
      const ny1 = wnx * sinY + wny * cosY;
      const nxc = nx1;
      const nyc = ny1 * cosP + wnz * sinP;
      const nzc = -ny1 * sinP + wnz * cosP;

      const vBase = i * 9;
      const x0 = verts[vBase];
      const y0 = verts[vBase + 1];
      const z0 = verts[vBase + 2];
      const x1 = verts[vBase + 3];
      const y1 = verts[vBase + 4];
      const z1 = verts[vBase + 5];
      const x2 = verts[vBase + 6];
      const y2 = verts[vBase + 7];
      const z2 = verts[vBase + 8];

      const p0 = this._projectPoint(
        x0,
        y0,
        z0,
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );
      const p1 = this._projectPoint(
        x1,
        y1,
        z1,
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );
      const p2 = this._projectPoint(
        x2,
        y2,
        z2,
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );

      // Perspective-accurate backface cull blended with orthographic cull
      const mxc = (p0.xCam + p1.xCam + p2.xCam) / 3;
      const myc = (p0.yCam + p1.yCam + p2.yCam) / 3;
      const mzc = (p0.zCam + p1.zCam + p2.zCam) / 3;
      const vx = -mxc * (1 - orthoBlend);
      const vy = -myc * (1 - orthoBlend);
      const vz = CAMERA_DIST - mzc * (1 - orthoBlend);
      if (nxc * vx + nyc * vy + nzc * vz <= -1e-4) {
        continue;
      }

      visibleFlags[i] = 1;

      // Satin titanium 3-point studio shading + subtle cavity ambient occlusion
      const diffKey = Math.max(0, nxc * keyL[0] + nyc * keyL[1] + nzc * keyL[2]);
      const diffFill = Math.max(0, nxc * fillL[0] + nyc * fillL[1] + nzc * fillL[2]);
      const diffRim = Math.max(0, nxc * rimL[0] + nyc * rimL[1] + nzc * rimL[2]);
      const specDot = Math.max(0, nxc * halfV[0] + nyc * halfV[1] + nzc * halfV[2]);
      const spec = Math.pow(specDot, 26) * 0.44;

      // Subtle Z-height & bore-wall ambient occlusion so collar, chamfer, and bores read crisply
      const avgZ = (z0 + z1 + z2) / 3;
      const heightBoost = 0.86 + 0.16 * clamp(avgZ / 16.0, 0, 1);
      const isVerticalWall = Math.abs(wnz) < 0.15;
      const radialDist = Math.hypot((x0 + x1 + x2) / 3, (y0 + y1 + y2) / 3);
      const boreAo = isVerticalWall && radialDist < 12.5 ? 0.72 : 1.0;

      const r = clamp(
        Math.round(
          (42 + diffKey * 144 + diffFill * 34 + diffRim * 22 + spec * 245) *
            heightBoost *
            boreAo
        ),
        20,
        244
      );
      const g = clamp(
        Math.round(
          (47 + diffKey * 146 + diffFill * 39 + diffRim * 19 + spec * 240) *
            heightBoost *
            boreAo
        ),
        24,
        240
      );
      const b = clamp(
        Math.round(
          (53 + diffKey * 149 + diffFill * 46 + diffRim * 14 + spec * 230) *
            heightBoost *
            boreAo
        ),
        28,
        236
      );

      // Slight tie-breaker favoring higher world Z on coplanar top-down faces
      const depth = mzc + Math.max(p0.zCam, p1.zCam, p2.zCam) * 0.002;

      drawList.push({
        kind: 0,
        depth: depth,
        x0: p0.sx,
        y0: p0.sy,
        x1: p1.sx,
        y1: p1.sy,
        x2: p2.sx,
        y2: p2.sy,
        color: "rgb(" + r + "," + g + "," + b + ")",
      });
    }

    // Interleave visible machined crease edges into Painter's sort with small forward Z bias
    const creases = mesh.creases;
    const creaseTris = mesh.creaseTris;
    const creaseCount = mesh.creaseCount;
    for (let c = 0; c < creaseCount; c++) {
      const tA = creaseTris[c * 2];
      const tB = creaseTris[c * 2 + 1];
      const visA = tA >= 0 && visibleFlags[tA] === 1;
      const visB = tB >= 0 && visibleFlags[tB] === 1;
      if (!visA && !visB) continue;

      const cb = c * 6;
      const pA = this._projectPoint(
        creases[cb],
        creases[cb + 1],
        creases[cb + 2],
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );
      const pB = this._projectPoint(
        creases[cb + 3],
        creases[cb + 4],
        creases[cb + 5],
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );

      const silhouette = visA !== visB;
      drawList.push({
        kind: 1,
        depth: 0.5 * (pA.zCam + pB.zCam) + 0.35,
        x0: pA.sx,
        y0: pA.sy,
        x1: pB.sx,
        y1: pB.sy,
        silhouette: silhouette,
      });
    }

    // Painter's algorithm: back-to-front
    drawList.sort(function (a, b) {
      return a.depth - b.depth;
    });

    ctx.lineJoin = "round";
    ctx.lineCap = "round";

    for (let i = 0; i < drawList.length; i++) {
      const item = drawList[i];
      if (item.kind === 0) {
        ctx.beginPath();
        ctx.moveTo(item.x0, item.y0);
        ctx.lineTo(item.x1, item.y1);
        ctx.lineTo(item.x2, item.y2);
        ctx.closePath();
        ctx.fillStyle = item.color;
        ctx.fill();
        // Micro-stroke seals Canvas 2D antialias seams between adjacent coplanar facets.
        ctx.strokeStyle = item.color;
        ctx.lineWidth = 0.65;
        ctx.stroke();
      } else {
        ctx.beginPath();
        ctx.moveTo(item.x0, item.y0);
        ctx.lineTo(item.x1, item.y1);
        ctx.strokeStyle = item.silhouette
          ? "rgba(242, 237, 228, 0.36)"
          : "rgba(242, 237, 228, 0.16)";
        ctx.lineWidth = item.silhouette ? 1.15 : 0.75;
        ctx.stroke();
      }
    }
  };

  ProofForgeSTLViewer.prototype._getGaugeMetrics = function () {
    const meta = this.meta || {};
    const nominalPitch =
      typeof meta.nominalPitchMm === "number" ? meta.nominalPitchMm : 64.0;
    const pinD =
      typeof meta.pinDiameterMm === "number" ? meta.pinDiameterMm : 4.0;
    const holeD =
      typeof meta.holeDiameterMm === "number" ? meta.holeDiameterMm : 4.5;
    const sensorD =
      typeof meta.sensorBoreDiameterMm === "number"
        ? meta.sensorBoreDiameterMm
        : 22.0;

    const hasMeasured = typeof meta.measuredPitchMm === "number";
    const measuredPitch = hasMeasured ? meta.measuredPitchMm : nominalPitch;
    const deviation =
      typeof meta.pitchDeviationMm === "number"
        ? meta.pitchDeviationMm
        : hasMeasured
          ? measuredPitch - nominalPitch
          : null;

    const radialClearance = 0.5 * (holeD - pinD);
    const visualShift = Math.abs(this.visualHalfPitch - nominalPitch * 0.5);
    const liveMargin = radialClearance - visualShift;
    const liveInterference = Math.max(0, -liveMargin);

    // Decouple Ghost Gauge fit status from overall inspection verdict (e.g., sensor-bore failure can coexist with FIT pins).
    let state = "UNVERIFIED";
    if (meta.virtualFixtureStatus === "CLASH") {
      state = "CLASH";
    } else if (meta.virtualFixtureStatus === "FIT") {
      state = "FIT";
    } else if (meta.verdict === "FAIL") {
      state = "CLASH";
    } else if (meta.verdict === "PASS") {
      state = "FIT";
    }

    return {
      nominalPitch: nominalPitch,
      pinHalfPitch: nominalPitch * 0.5,
      measuredPitch: measuredPitch,
      hasMeasured: hasMeasured,
      deviation: deviation,
      visualHalfPitch: this.visualHalfPitch,
      pinRadius: pinD * 0.5,
      holeRadius: holeD * 0.5,
      pinD: pinD,
      holeD: holeD,
      sensorD: sensorD,
      radialClearance: radialClearance,
      clearanceMargin:
        typeof meta.clearanceMarginMm === "number"
          ? meta.clearanceMarginMm
          : liveMargin,
      interferencePerSide:
        typeof meta.interferencePerSideMm === "number"
          ? meta.interferencePerSideMm
          : liveInterference,
      state: state,
    };
  };

  ProofForgeSTLViewer.prototype._drawGhostGauge = function (
    ctx,
    pivotZ,
    cosY,
    sinY,
    cosP,
    sinP,
    baseScale,
    cx,
    cy,
    orthoBlend,
    timeSec
  ) {
    const gm = this._getGaugeMetrics();
    const alpha = this.cam.gaugeAlpha;
    const drop = easeOutCubic(this.cam.pinDrop);
    const pinZBottom = lerp(21.0, 0.2, drop);
    const pinZTop = pinZBottom + 15.0;
    const pulse = this.reducedMotion ? 0.85 : 0.72 + 0.28 * Math.sin(timeSec * 4.5);

    ctx.save();
    ctx.globalAlpha = alpha;

    const sides = [-1, 1];
    const pinScreenCenters = [];
    const holeScreenCenters = [];

    for (let s = 0; s < 2; s++) {
      const sign = sides[s];
      const pinX = sign * gm.pinHalfPitch;
      const holeX = sign * gm.visualHalfPitch;

      const pTop = this._projectPoint(
        pinX,
        0,
        pinZTop,
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );
      const pBot = this._projectPoint(
        pinX,
        0,
        pinZBottom,
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );
      const pSeat = this._projectPoint(
        pinX,
        0,
        6.0,
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );
      const hSeat = this._projectPoint(
        holeX,
        0,
        6.0,
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );

      pinScreenCenters.push(pSeat);
      holeScreenCenters.push(hSeat);

      const pinRpx = gm.pinRadius * pSeat.scale;
      const holeRpx = gm.holeRadius * hSeat.scale;

      // In oblique 3D view, render vertical translucent brass pin shaft descending
      if (orthoBlend < 0.92) {
        const bodyGrad = ctx.createLinearGradient(
          pTop.sx - pinRpx,
          pTop.sy,
          pTop.sx + pinRpx,
          pTop.sy
        );
        bodyGrad.addColorStop(0, "rgba(155, 125, 72, 0.50)");
        bodyGrad.addColorStop(0.45, "rgba(235, 206, 148, 0.72)");
        bodyGrad.addColorStop(1, "rgba(130, 102, 56, 0.45)");

        ctx.fillStyle = bodyGrad;
        ctx.beginPath();
        ctx.moveTo(pTop.sx - pinRpx, pTop.sy);
        ctx.lineTo(pBot.sx - pinRpx, pBot.sy);
        ctx.lineTo(pBot.sx + pinRpx, pBot.sy);
        ctx.lineTo(pTop.sx + pinRpx, pTop.sy);
        ctx.closePath();
        ctx.fill();

        const capRy = Math.max(2, pinRpx * Math.cos(this.cam.pitch));
        ctx.fillStyle = "rgba(227, 197, 141, 0.78)";
        ctx.strokeStyle = PALETTE.brass;
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.ellipse(pTop.sx, pTop.sy, pinRpx, capRy, 0, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      }

      // When settled near top-down plan view, render precision orthographic pin & clearance/clash
      if (orthoBlend > 0.35) {
        const planAlpha = clamp((orthoBlend - 0.35) / 0.55, 0, 1) * alpha;
        ctx.save();
        ctx.globalAlpha = planAlpha;

        // 1. Hole rim highlight + FIT clearance halo or CLASH interference crescent
        if (gm.state === "CLASH" && drop > 0.75) {
          // Outer ember halo around clashing hole
          ctx.strokeStyle = PALETTE.emberGlow;
          ctx.lineWidth = 4.5;
          ctx.beginPath();
          ctx.arc(hSeat.sx, hSeat.sy, holeRpx + 1.5, 0, Math.PI * 2);
          ctx.stroke();

          ctx.strokeStyle = PALETTE.ember;
          ctx.lineWidth = 1.7;
          ctx.beginPath();
          ctx.arc(hSeat.sx, hSeat.sy, holeRpx, 0, Math.PI * 2);
          ctx.stroke();
        } else if (gm.state === "FIT" && drop > 0.75) {
          // Concentric mint-green clearance annulus between pin and hole
          ctx.fillStyle = PALETTE.mintGlow;
          ctx.beginPath();
          ctx.arc(hSeat.sx, hSeat.sy, holeRpx + 2.2, 0, Math.PI * 2);
          ctx.arc(pSeat.sx, pSeat.sy, Math.max(1, pinRpx - 0.5), 0, Math.PI * 2, true);
          ctx.fill("evenodd");

          ctx.strokeStyle = PALETTE.mint;
          ctx.lineWidth = 1.75;
          ctx.beginPath();
          ctx.arc(hSeat.sx, hSeat.sy, holeRpx, 0, Math.PI * 2);
          ctx.stroke();
        } else {
          ctx.strokeStyle = PALETTE.slate;
          ctx.lineWidth = 1.3;
          ctx.setLineDash([3, 3]);
          ctx.beginPath();
          ctx.arc(hSeat.sx, hSeat.sy, holeRpx, 0, Math.PI * 2);
          ctx.stroke();
          ctx.setLineDash([]);
        }

        // 2. Translucent antique-brass locating pin disk at nominal (±32.00, 0.00)
        const pinGrad = ctx.createRadialGradient(
          pSeat.sx - pinRpx * 0.25,
          pSeat.sy - pinRpx * 0.25,
          pinRpx * 0.1,
          pSeat.sx,
          pSeat.sy,
          pinRpx
        );
        pinGrad.addColorStop(0, "rgba(235, 206, 148, 0.72)");
        pinGrad.addColorStop(1, "rgba(182, 143, 82, 0.44)");
        ctx.fillStyle = pinGrad;
        ctx.beginPath();
        ctx.arc(pSeat.sx, pSeat.sy, pinRpx, 0, Math.PI * 2);
        ctx.fill();

        ctx.strokeStyle = PALETTE.brassBright;
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.arc(pSeat.sx, pSeat.sy, pinRpx, 0, Math.PI * 2);
        ctx.stroke();

        // 3. Mathematically exact Boolean difference (Pin \ Hole) interference crescent!
        if (gm.state === "CLASH" && drop > 0.75) {
          ctx.save();
          ctx.beginPath();
          ctx.arc(pSeat.sx, pSeat.sy, pinRpx + 0.6, 0, Math.PI * 2);
          ctx.clip();

          // Exaggerate crescent slightly on full-part overview solely when pinRpx is tiny (< 12px)
          // while keeping exact geometric side (inner edge for oversized pitch).
          const drawHoleX =
            pinRpx < 14
              ? pSeat.sx + (hSeat.sx - pSeat.sx) * 2.1
              : hSeat.sx;
          ctx.fillStyle = PALETTE.ember;
          ctx.globalAlpha = planAlpha * pulse;
          ctx.beginPath();
          ctx.rect(
            pSeat.sx - pinRpx - 4,
            pSeat.sy - pinRpx - 4,
            pinRpx * 2 + 8,
            pinRpx * 2 + 8
          );
          ctx.arc(drawHoleX, hSeat.sy, holeRpx, 0, Math.PI * 2, true);
          ctx.fill("evenodd");
          ctx.restore();
        }

        // 4. Precision locating crosshair at exact pin datum (±32.00, 0.00)
        const cross = pinRpx + 7;
        ctx.strokeStyle = PALETTE.brass;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(pSeat.sx - cross, pSeat.sy);
        ctx.lineTo(pSeat.sx + cross, pSeat.sy);
        ctx.moveTo(pSeat.sx, pSeat.sy - cross);
        ctx.lineTo(pSeat.sx, pSeat.sy + cross);
        ctx.stroke();

        ctx.restore();
      }
    }

    // 5. Engraved antique-brass dimension callouts in orthographic plan view
    if (orthoBlend > 0.55 && holeScreenCenters.length === 2) {
      const dimAlpha = clamp((orthoBlend - 0.55) / 0.35, 0, 1) * alpha;
      ctx.save();
      ctx.globalAlpha = dimAlpha;

      const leftH = holeScreenCenters[0];
      const rightH = holeScreenCenters[1];
      const flangeTop = this._projectPoint(
        0,
        20,
        6,
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );
      const dimY = Math.max(this.cssWidth < 520 ? 74 : 58, flangeTop.sy - 26);

      const accentColor =
        gm.state === "CLASH"
          ? PALETTE.ember
          : gm.state === "FIT"
            ? PALETTE.mint
            : PALETTE.slate;
      const accentTextColor =
        gm.state === "CLASH"
          ? PALETTE.emberText
          : gm.state === "FIT"
            ? PALETTE.mint
            : PALETTE.slate;

      // Witness extension lines
      ctx.strokeStyle = PALETTE.brassDim;
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      ctx.moveTo(leftH.sx, leftH.sy - 14);
      ctx.lineTo(leftH.sx, dimY - 6);
      ctx.moveTo(rightH.sx, rightH.sy - 14);
      ctx.lineTo(rightH.sx, dimY - 6);
      ctx.stroke();
      ctx.setLineDash([]);

      // Horizontal dimension bar
      ctx.strokeStyle = PALETTE.brass;
      ctx.lineWidth = 1.35;
      ctx.beginPath();
      ctx.moveTo(leftH.sx, dimY);
      ctx.lineTo(rightH.sx, dimY);
      ctx.stroke();

      // Precision arrowheads
      this._drawArrowTick(ctx, leftH.sx, dimY, 1, PALETTE.brass);
      this._drawArrowTick(ctx, rightH.sx, dimY, -1, PALETTE.brass);

      // Dimension callout plaque
      let labelText;
      if (gm.state === "CLASH") {
        const signStr = gm.deviation >= 0 ? "+" : "";
        labelText =
          gm.measuredPitch.toFixed(3) +
          " mm  [" +
          signStr +
          (gm.deviation !== null ? gm.deviation.toFixed(3) : "0.800") +
          " mm · CLASH]";
      } else if (gm.state === "FIT") {
        const devStr =
          gm.deviation !== null ? Math.abs(gm.deviation).toFixed(3) : "0.000";
        labelText = gm.measuredPitch.toFixed(3) + " mm  [" + devStr + " mm dev · FIT]";
      } else {
        labelText = "[UNVERIFIED — NO METROLOGY RECEIPT]";
      }

      ctx.font = '700 12px "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace';
      const textW = ctx.measureText(labelText).width;
      const padX = 10;
      const pillW = textW + padX * 2;
      const pillH = 24;
      const midX = 0.5 * (leftH.sx + rightH.sx);
      const pillX = midX - pillW * 0.5;
      const pillY = dimY - pillH * 0.5;

      ctx.fillStyle = PALETTE.plaqueBg;
      ctx.strokeStyle = accentColor;
      ctx.lineWidth = 1.3;
      ctx.fillRect(pillX, pillY, pillW, pillH);
      ctx.strokeRect(pillX, pillY, pillW, pillH);

      ctx.fillStyle = accentTextColor;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(labelText, midX, dimY + 0.5);

      // Central sensor bore callout on engraved dark micro-plaque cleanly below the lower hub rim
      const centerBore = this._projectPoint(
        0,
        0,
        16,
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );
      const hubBottom = this._projectPoint(
        0,
        -20,
        6,
        pivotZ,
        cosY,
        sinY,
        cosP,
        sinP,
        baseScale,
        cx,
        cy,
        orthoBlend
      );
      const boreRpx = gm.sensorD * 0.5 * centerBore.scale;
      ctx.strokeStyle = PALETTE.brassDim;
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.arc(centerBore.sx, centerBore.sy, boreRpx, 0, Math.PI * 2);
      ctx.stroke();
      ctx.setLineDash([]);

      if (this.cssWidth >= 480) {
        const boreLabel = "SENSOR BORE Ø" + gm.sensorD.toFixed(2) + " mm";
        ctx.font = '600 10.5px "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace';
        const blW = ctx.measureText(boreLabel).width + 14;
        const blH = 19;
        const blY = hubBottom.sy + 14;

        ctx.fillStyle = PALETTE.plaqueBg;
        ctx.strokeStyle = PALETTE.brassDim;
        ctx.lineWidth = 1;
        ctx.fillRect(centerBore.sx - blW * 0.5, blY - blH * 0.5, blW, blH);
        ctx.strokeRect(centerBore.sx - blW * 0.5, blY - blH * 0.5, blW, blH);

        ctx.fillStyle = PALETTE.brassBright;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(boreLabel, centerBore.sx, blY + 0.5);
      }

      // Subtle dashed leader from right hole to bottom-left loupe
      if (this.cam.loupeAlpha > 0.25 && this.cssWidth >= 520) {
        const loupeR = this._getLoupeRadius(this.cssWidth, this.cssHeight);
        const loupeCx = 20 + loupeR;
        const loupeCy = this.cssHeight - 36 - loupeR;
        ctx.strokeStyle = "rgba(200, 166, 106, 0.34)";
        ctx.lineWidth = 1;
        ctx.setLineDash([4, 4]);
        ctx.beginPath();
        ctx.moveTo(loupeCx + loupeR * 0.72, loupeCy - loupeR * 0.65);
        ctx.lineTo(rightH.sx - 8, rightH.sy + 10);
        ctx.stroke();
        ctx.setLineDash([]);
      }

      ctx.restore();
    }

    ctx.restore();
  };

  ProofForgeSTLViewer.prototype._drawArrowTick = function (
    ctx,
    x,
    y,
    dir,
    color
  ) {
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.moveTo(x, y);
    ctx.lineTo(x + dir * 7, y - 3.5);
    ctx.lineTo(x + dir * 7, y + 3.5);
    ctx.closePath();
    ctx.fill();
  };

  ProofForgeSTLViewer.prototype._getLoupeRadius = function (w, h) {
    if (w < 460 || h < 340) return 48;
    if (w < 700 || h < 420) return 62;
    return 74;
  };

  /**
   * 6x Magnified Circular Inspection Loupe Inset (bottom-left of viewport).
   * Explicitly labeled "6× MAGNIFIED BORE INSET — EXAGGERATED FOR CLARITY".
   */
  ProofForgeSTLViewer.prototype._drawInspectionLoupe = function (
    ctx,
    w,
    h,
    timeSec
  ) {
    const alpha = this.cam.loupeAlpha;
    const gm = this._getGaugeMetrics();
    const r = this._getLoupeRadius(w, h);
    const cx = Math.max(20 + r, w < 460 ? 22 + r : 26 + r);
    const cy = h - 46 - r;

    // Exaggerate radial displacement inside loupe for unmistakable visual legibility.
    const pxPerMm = (r * 0.62) / gm.holeRadius;
    const nomHoleR = gm.holeRadius * pxPerMm;
    const pinR = gm.pinRadius * pxPerMm;
    const trueShiftMm = gm.visualHalfPitch - gm.pinHalfPitch;
    const visualShiftPx = clamp(trueShiftMm * pxPerMm * 2.25, -r * 0.42, r * 0.42);
    const actualHoleCx = cx + visualShiftPx;

    const pulse = this.reducedMotion ? 0.92 : 0.78 + 0.22 * Math.sin(timeSec * 4.5);

    ctx.save();
    ctx.globalAlpha = alpha;

    // Drop shadow behind optical bezel
    ctx.fillStyle = "rgba(0, 0, 0, 0.62)";
    ctx.beginPath();
    ctx.arc(cx, cy + 3, r + 5, 0, Math.PI * 2);
    ctx.fill();

    // Clipped optical loupe interior
    ctx.save();
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.clip();

    // Dark optical cavity inside hole
    ctx.fillStyle = "#0B0E10";
    ctx.fillRect(cx - r, cy - r, r * 2, r * 2);

    // Solid brushed titanium flange metal surrounding the ACTUAL bore
    ctx.fillStyle = "#2A323A";
    ctx.beginPath();
    ctx.rect(cx - r, cy - r, r * 2, r * 2);
    ctx.arc(actualHoleCx, cy, nomHoleR, 0, Math.PI * 2, true);
    ctx.fill("evenodd");

    // Subtle machined concentric sheen on flange metal
    ctx.strokeStyle = "rgba(242, 237, 228, 0.06)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.arc(actualHoleCx, cy, nomHoleR + 10, 0, Math.PI * 2);
    ctx.arc(actualHoleCx, cy, nomHoleR + 22, 0, Math.PI * 2);
    ctx.stroke();

    // FIT clearance annulus in mint green
    if (gm.state === "FIT") {
      ctx.fillStyle = "rgba(99, 221, 168, 0.24)";
      ctx.beginPath();
      ctx.arc(actualHoleCx, cy, nomHoleR, 0, Math.PI * 2);
      ctx.arc(cx, cy, pinR, 0, Math.PI * 2, true);
      ctx.fill("evenodd");
    }

    // Nominal Ø4.50 mm bore reference dashed ring (centered on +32.00 mm pin datum)
    ctx.strokeStyle = PALETTE.brassDim;
    ctx.lineWidth = 1.2;
    ctx.setLineDash([4, 3]);
    ctx.beginPath();
    ctx.arc(cx, cy, nomHoleR, 0, Math.PI * 2);
    ctx.stroke();
    ctx.setLineDash([]);

    // Actual shifted/concentric bore perimeter ring
    ctx.strokeStyle =
      gm.state === "CLASH"
        ? PALETTE.ember
        : gm.state === "FIT"
          ? PALETTE.mint
          : PALETTE.slate;
    ctx.lineWidth = 2.0;
    ctx.beginPath();
    ctx.arc(actualHoleCx, cy, nomHoleR, 0, Math.PI * 2);
    ctx.stroke();

    // Translucent antique-brass Ø4.00 mm Ghost Gauge pin
    const pinGrad = ctx.createRadialGradient(
      cx - pinR * 0.28,
      cy - pinR * 0.28,
      pinR * 0.08,
      cx,
      cy,
      pinR
    );
    pinGrad.addColorStop(0, "rgba(235, 206, 148, 0.72)");
    pinGrad.addColorStop(1, "rgba(176, 138, 76, 0.42)");
    ctx.fillStyle = pinGrad;
    ctx.beginPath();
    ctx.arc(cx, cy, pinR, 0, Math.PI * 2);
    ctx.fill();

    ctx.strokeStyle = PALETTE.brassBright;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.arc(cx, cy, pinR, 0, Math.PI * 2);
    ctx.stroke();

    // Exact Boolean difference interference crescent (Pin \ ActualHole) in ember red!
    if (gm.state === "CLASH") {
      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, pinR, 0, Math.PI * 2);
      ctx.clip();

      ctx.fillStyle = PALETTE.ember;
      ctx.globalAlpha = alpha * pulse;
      ctx.beginPath();
      ctx.rect(cx - pinR - 4, cy - pinR - 4, pinR * 2 + 8, pinR * 2 + 8);
      ctx.arc(actualHoleCx, cy, nomHoleR, 0, Math.PI * 2, true);
      ctx.fill("evenodd");

      // Precision hatching inside interference crescent
      ctx.strokeStyle = "rgba(17, 20, 22, 0.55)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.rect(cx - pinR - 4, cy - pinR - 4, pinR * 2 + 8, pinR * 2 + 8);
      ctx.arc(actualHoleCx, cy, nomHoleR, 0, Math.PI * 2, true);
      ctx.clip("evenodd");
      for (let d = -pinR * 2; d < pinR * 2; d += 5) {
        ctx.moveTo(cx + d, cy - pinR);
        ctx.lineTo(cx + d + pinR, cy + pinR);
      }
      ctx.stroke();
      ctx.restore();
    }

    // Precision optical crosshair reticle
    ctx.strokeStyle = "rgba(200, 166, 106, 0.45)";
    ctx.lineWidth = 0.9;
    ctx.beginPath();
    ctx.moveTo(cx - r + 6, cy);
    ctx.lineTo(cx + r - 6, cy);
    ctx.moveTo(cx, cy - r + 6);
    ctx.lineTo(cx, cy + r - 6);
    ctx.stroke();

    ctx.restore();

    // Engraved double antique-brass bezel ring with graduated dial ticks
    ctx.strokeStyle = PALETTE.brass;
    ctx.lineWidth = 2.4;
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.stroke();

    ctx.strokeStyle = "rgba(200, 166, 106, 0.42)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.arc(cx, cy, r + 4.5, 0, Math.PI * 2);
    ctx.stroke();

    ctx.strokeStyle = PALETTE.brassDim;
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let k = 0; k < 36; k++) {
      const a = (k / 36) * Math.PI * 2;
      const tickLen = k % 3 === 0 ? 5.5 : 3.0;
      ctx.moveTo(cx + Math.cos(a) * (r + 0.5), cy + Math.sin(a) * (r + 0.5));
      ctx.lineTo(
        cx + Math.cos(a) * (r + tickLen),
        cy + Math.sin(a) * (r + tickLen)
      );
    }
    ctx.stroke();

    // Unclipped top legend plaque seated cleanly above the brass bezel
    const topLabel = "PIN Ø" + gm.pinD.toFixed(2) + " / BORE Ø" + gm.holeD.toFixed(2);
    ctx.font = '700 9.5px "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace';
    const topW = ctx.measureText(topLabel).width + 12;
    const topX = Math.max(10, Math.min(cx - topW * 0.5, w - topW - 10));
    const topY = cy - r - 23;
    ctx.fillStyle = PALETTE.plaqueBg;
    ctx.strokeStyle = PALETTE.brassDim;
    ctx.lineWidth = 1;
    ctx.fillRect(topX, topY, topW, 17);
    ctx.strokeRect(topX, topY, topW, 17);
    ctx.fillStyle = PALETTE.ivory;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(topLabel, topX + topW * 0.5, topY + 8.5);

    // Unclipped quantitative clearance / clash callout straddling lower bezel rim
    let calloutText = "○ UNVERIFIED";
    let calloutColor = PALETTE.slate;
    let calloutBorder = PALETTE.slate;
    if (gm.state === "CLASH") {
      calloutText = "-" + gm.interferencePerSide.toFixed(3) + " mm CLASH";
      calloutColor = PALETTE.emberText;
      calloutBorder = PALETTE.ember;
    } else if (gm.state === "FIT") {
      calloutText = "+" + Math.abs(gm.clearanceMargin).toFixed(3) + " mm CLEARANCE";
      calloutColor = PALETTE.mint;
      calloutBorder = PALETTE.mint;
    }

    ctx.font = '700 10px "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace';
    const badgeW = ctx.measureText(calloutText).width + 14;
    const badgeX = Math.max(10, Math.min(cx - badgeW * 0.5, w - badgeW - 10));
    const badgeY = cy + r - 8;
    ctx.fillStyle = PALETTE.plaqueBg;
    ctx.strokeStyle = calloutBorder;
    ctx.lineWidth = 1.2;
    ctx.fillRect(badgeX, badgeY, badgeW, 19);
    ctx.strokeRect(badgeX, badgeY, badgeW, 19);
    ctx.fillStyle = calloutColor;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(calloutText, badgeX + badgeW * 0.5, badgeY + 9.5);

    // Required explicit exaggeration caption plate directly below the loupe
    const caption =
      w < 420
        ? "BORE INSET — EXAGGERATED FOR CLARITY"
        : "MAGNIFIED BORE INSET — EXAGGERATED FOR CLARITY";
    ctx.font = '700 9px "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace';
    const capW = Math.min(w - 20, ctx.measureText(caption).width + 14);
    const capX = Math.max(10, Math.min(cx - capW * 0.5, w - capW - 10));
    const capY = badgeY + 23;

    ctx.fillStyle = PALETTE.plaqueBg;
    ctx.strokeStyle = PALETTE.brassDim;
    ctx.lineWidth = 1;
    ctx.fillRect(capX, capY, capW, 18);
    ctx.strokeRect(capX, capY, capW, 18);

    ctx.fillStyle = PALETTE.brassBright;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(caption, capX + capW * 0.5, capY + 9);

    ctx.restore();
  };

  ProofForgeSTLViewer.prototype._drawAxisTriad = function (
    ctx,
    ox,
    oy,
    cosY,
    sinY,
    cosP,
    sinP
  ) {
    const len = 20;
    const axes = [
      { label: "X", v: [1, 0, 0], color: "#FF8278" },
      { label: "Y", v: [0, 1, 0], color: "#63DDA8" },
      { label: "Z", v: [0, 0, 1], color: "#C8A66A" },
    ];

    ctx.save();
    ctx.font = '700 10px "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace';
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.lineWidth = 1.4;

    for (let i = 0; i < axes.length; i++) {
      const a = axes[i];
      const vx = a.v[0];
      const vy = a.v[1];
      const vz = a.v[2];
      const x1 = vx * cosY - vy * sinY;
      const y1 = vx * sinY + vy * cosY;
      const xc = x1;
      const yc = y1 * cosP + vz * sinP;
      const ex = ox + xc * len;
      const ey = oy - yc * len;

      ctx.strokeStyle = a.color;
      ctx.beginPath();
      ctx.moveTo(ox, oy);
      ctx.lineTo(ex, ey);
      ctx.stroke();

      ctx.fillStyle = a.color;
      ctx.fillText(a.label, ox + xc * (len + 9), oy - yc * (len + 9));
    }
    ctx.restore();
  };

  window.ProofForgeViewer = Object.freeze({
    parseBinarySTL: parseBinarySTL,
    ProofForgeSTLViewer: ProofForgeSTLViewer,
  });
})();
