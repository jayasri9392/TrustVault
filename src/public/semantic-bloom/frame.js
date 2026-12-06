(function () {
  const canvas = document.getElementById('bio-layer');
  const ctx = canvas.getContext('2d');
  const editor = document.getElementById('editor');

  let width = 0;
  let height = 0;
  let dpr = 1;
  let tick = 0;
  let wordCoordinates = [];
  let geometryPaths = [];
  let particles = [];

  window.__SEMANTIC_BLOOM_PAUSED = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  window.__SEMANTIC_BLOOM_FRAME_PENDING = false;

  const config = {
    connectionDist: 44,
    textAttractionRadius: 260,
  };

  function sampleRoundedRect(cx, cy, w, h, r, segmentsPerCorner) {
    const pts = [];
    const hw = w / 2;
    const hh = h / 2;
    const corners = [
      { x: cx + hw - r, y: cy - hh + r, start: -Math.PI / 2, end: 0 },
      { x: cx + hw - r, y: cy + hh - r, start: 0, end: Math.PI / 2 },
      { x: cx - hw + r, y: cy + hh - r, start: Math.PI / 2, end: Math.PI },
      { x: cx - hw + r, y: cy - hh + r, start: Math.PI, end: (3 * Math.PI) / 2 },
    ];
    for (let c = 0; c < corners.length; c += 1) {
      const corner = corners[c];
      for (let i = 0; i <= segmentsPerCorner; i += 1) {
        const a = corner.start + ((corner.end - corner.start) * i) / segmentsPerCorner;
        pts.push({
          x: corner.x + Math.cos(a) * r,
          y: corner.y + Math.sin(a) * r,
        });
      }
    }
    pts.push({ x: pts[0].x, y: pts[0].y });
    return pts;
  }

  function sampleArc(cx, cy, rx, ry, startAngle, endAngle, steps) {
    const pts = [];
    for (let i = 0; i <= steps; i += 1) {
      const a = startAngle + ((endAngle - startAngle) * i) / steps;
      pts.push({
        x: cx + Math.cos(a) * rx,
        y: cy + Math.sin(a) * ry,
      });
    }
    return pts;
  }

  function buildLockAndKeyGeometry(vw, vh) {
    const unit = Math.min(vw, vh) * (vw < 640 ? 0.25 : 0.22);
    const cx = vw < 640 ? vw * 0.5 : vw * 0.46;
    const cy = vh * 0.48;

    const bodyW = unit * 1.18;
    const bodyH = unit * 0.96;
    const bodyTop = cy - bodyH * 0.42;
    const bodyCenterY = bodyTop + bodyH / 2;

    // 1. Padlock outer & inner vault outline
    const lockOuter = sampleRoundedRect(cx, bodyCenterY, bodyW, bodyH, unit * 0.14, 7);
    const lockInner = sampleRoundedRect(cx, bodyCenterY, bodyW * 0.86, bodyH * 0.82, unit * 0.09, 6);

    // 2. Padlock U-shackle (outer & inner arch)
    const shackleRx = bodyW * 0.31;
    const shackleRy = unit * 0.38;
    const shackleArchY = bodyTop - unit * 0.14;
    const outerShackle = [
      { x: cx - shackleRx, y: bodyTop },
      ...sampleArc(cx, shackleArchY, shackleRx, shackleRy, Math.PI, 0, 26),
      { x: cx + shackleRx, y: bodyTop },
    ];

    const innerRx = shackleRx * 0.72;
    const innerRy = shackleRy * 0.72;
    const innerShackle = [
      { x: cx - innerRx, y: bodyTop },
      ...sampleArc(cx, shackleArchY, innerRx, innerRy, Math.PI, 0, 22),
      { x: cx + innerRx, y: bodyTop },
    ];

    // 3. Center keyhole outline
    const khY = bodyCenterY - unit * 0.06;
    const khR = unit * 0.11;
    const keyhole = [
      ...sampleArc(cx, khY, khR, khR, Math.PI * 0.68, Math.PI * 2.32, 18),
      { x: cx + khR * 0.72, y: bodyCenterY + unit * 0.21 },
      { x: cx - khR * 0.72, y: bodyCenterY + unit * 0.21 },
      { x: cx - Math.cos(Math.PI * 0.32) * khR, y: khY + Math.sin(Math.PI * 0.32) * khR },
    ];

    // 4. Integrated key element on the right entering the lock plane
    const keyY = bodyCenterY + unit * 0.04;
    const keyTipX = cx + bodyW * 0.36;
    const keyShaftStartX = cx + bodyW * 0.56;
    const keyBowX = cx + bodyW * 0.98;
    const bowR = unit * 0.18;

    const keyBowOuter = sampleArc(keyBowX, keyY, bowR, bowR, 0, Math.PI * 2, 24);
    const keyBowInner = sampleArc(keyBowX, keyY, bowR * 0.52, bowR * 0.52, 0, Math.PI * 2, 18);

    const keyShaftAndTeeth = [
      { x: keyBowX - bowR, y: keyY - unit * 0.035 },
      { x: keyShaftStartX, y: keyY - unit * 0.035 },
      { x: keyTipX, y: keyY - unit * 0.025 },
      { x: keyTipX, y: keyY + unit * 0.035 },
      { x: keyTipX + unit * 0.08, y: keyY + unit * 0.035 },
      { x: keyTipX + unit * 0.08, y: keyY + unit * 0.12 },
      { x: keyTipX + unit * 0.16, y: keyY + unit * 0.12 },
      { x: keyTipX + unit * 0.16, y: keyY + unit * 0.06 },
      { x: keyTipX + unit * 0.23, y: keyY + unit * 0.06 },
      { x: keyTipX + unit * 0.23, y: keyY + unit * 0.135 },
      { x: keyTipX + unit * 0.31, y: keyY + unit * 0.135 },
      { x: keyTipX + unit * 0.31, y: keyY + unit * 0.035 },
      { x: keyBowX - bowR, y: keyY + unit * 0.035 },
    ];

    return [
      { points: lockOuter, stroke: 'rgba(56, 189, 248, 0.58)', glow: '#38bdf8', width: 1.6, weight: 3 },
      { points: lockInner, stroke: 'rgba(34, 211, 238, 0.28)', glow: '#22d3ee', width: 1.0, weight: 2 },
      { points: outerShackle, stroke: 'rgba(56, 189, 248, 0.62)', glow: '#38bdf8', width: 1.7, weight: 2 },
      { points: innerShackle, stroke: 'rgba(34, 211, 238, 0.32)', glow: '#22d3ee', width: 1.0, weight: 1 },
      { points: keyhole, stroke: 'rgba(34, 211, 238, 0.72)', glow: '#22d3ee', width: 1.5, weight: 2 },
      { points: keyBowOuter, stroke: 'rgba(34, 211, 238, 0.6)', glow: '#22d3ee', width: 1.5, weight: 2 },
      { points: keyBowInner, stroke: 'rgba(56, 189, 248, 0.35)', glow: '#38bdf8', width: 1.0, weight: 1 },
      { points: keyShaftAndTeeth, stroke: 'rgba(34, 211, 238, 0.62)', glow: '#22d3ee', width: 1.5, weight: 2 },
    ];
  }

  function pointAlongPath(points, t) {
    if (!points || points.length < 2) {
      return { x: width / 2, y: height / 2 };
    }
    const clamped = ((t % 1) + 1) % 1;
    const totalSegs = points.length - 1;
    const scaled = clamped * totalSegs;
    const idx = Math.min(totalSegs - 1, Math.floor(scaled));
    const localT = scaled - idx;
    const a = points[idx];
    const b = points[idx + 1];
    return {
      x: a.x + (b.x - a.x) * localT,
      y: a.y + (b.y - a.y) * localT,
    };
  }

  class Particle {
    constructor(pathIndex, progress) {
      this.pathIndex = pathIndex;
      this.progress = progress;
      this.speed = 0.0011 + Math.random() * 0.0014;
      this.radius = 1.6 + Math.random() * 1.6;
      this.phase = Math.random() * Math.PI * 2;
      this.jitterAmp = 1.1 + Math.random() * 1.8;
      this.isCyan = Math.random() > 0.42;
      this.x = width / 2;
      this.y = height / 2;
      this.syncPosition();
    }

    syncPosition() {
      const pathObj = geometryPaths[this.pathIndex];
      if (!pathObj) return;
      const pt = pointAlongPath(pathObj.points, this.progress);
      this.x = pt.x + Math.cos(tick * 0.03 + this.phase) * this.jitterAmp;
      this.y = pt.y + Math.sin(tick * 0.03 + this.phase) * this.jitterAmp;
    }

    update() {
      this.progress = (this.progress + this.speed) % 1;
      this.syncPosition();

      for (let i = 0; i < wordCoordinates.length; i += 1) {
        const word = wordCoordinates[i];
        const dx = word.x - this.x;
        const dy = word.y - this.y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < config.textAttractionRadius) {
          if (!word.active) {
            word.element.classList.add('active');
            word.active = true;
          }
        }
      }
    }

    draw() {
      ctx.save();
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
      ctx.fillStyle = this.isCyan ? 'rgba(34, 211, 238, 0.9)' : 'rgba(56, 189, 248, 0.85)';
      ctx.shadowColor = this.isCyan ? '#22d3ee' : '#38bdf8';
      ctx.shadowBlur = 10;
      ctx.fill();
      ctx.restore();
    }
  }

  function scanText() {
    const text = editor.innerText || 'TrustVault';
    if (editor.dataset.processed === 'true') {
      updateWordCoords();
      return;
    }

    const words = text.split(/(\s+)/);
    editor.innerHTML = '';
    words.forEach((word) => {
      const span = document.createElement('span');
      span.textContent = word;
      if (word.trim().length > 0) {
        span.className = 'word';
      }
      editor.appendChild(span);
    });
    editor.dataset.processed = 'true';
    updateWordCoords();
  }

  function updateWordCoords() {
    wordCoordinates = [];
    const spans = document.querySelectorAll('.word');
    spans.forEach((span) => {
      const rect = span.getBoundingClientRect();
      wordCoordinates.push({
        x: rect.left + rect.width / 2,
        y: rect.top + rect.height / 2,
        w: rect.width,
        element: span,
        active: false,
      });
    });
  }

  function buildParticles() {
    particles = [];
    const targetCount = width < 640 ? 28 : 48;
    const weightedIndices = [];
    geometryPaths.forEach((p, idx) => {
      for (let w = 0; w < p.weight; w += 1) {
        weightedIndices.push(idx);
      }
    });
    for (let i = 0; i < targetCount; i += 1) {
      const idx = weightedIndices[i % weightedIndices.length];
      particles.push(new Particle(idx, (i / targetCount + Math.random() * 0.08) % 1));
    }
  }

  function resize() {
    width = window.innerWidth;
    height = window.innerHeight;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    geometryPaths = buildLockAndKeyGeometry(width, height);
    buildParticles();
    scanText();
  }

  function drawSketchPaths() {
    for (let i = 0; i < geometryPaths.length; i += 1) {
      const item = geometryPaths[i];
      const pts = item.points;
      if (pts.length < 2) continue;

      // Subtle primary glowing line-art stroke
      ctx.save();
      ctx.beginPath();
      ctx.moveTo(pts[0].x, pts[0].y);
      for (let k = 1; k < pts.length; k += 1) {
        ctx.lineTo(pts[k].x, pts[k].y);
      }
      ctx.strokeStyle = item.stroke;
      ctx.lineWidth = item.width;
      ctx.lineCap = 'round';
      ctx.lineJoin = 'round';
      ctx.shadowColor = item.glow;
      ctx.shadowBlur = 12;
      ctx.stroke();

      // Secondary delicate sketch-like double trace offset
      ctx.shadowBlur = 0;
      ctx.strokeStyle = 'rgba(147, 197, 253, 0.14)';
      ctx.lineWidth = 0.75;
      ctx.beginPath();
      ctx.moveTo(pts[0].x + 1.5, pts[0].y - 1.2);
      for (let k = 1; k < pts.length; k += 1) {
        ctx.lineTo(pts[k].x + 1.5, pts[k].y - 1.2);
      }
      ctx.stroke();
      ctx.restore();
    }
  }

  function renderFrame() {
    ctx.clearRect(0, 0, width, height);
    drawSketchPaths();

    ctx.save();
    ctx.strokeStyle = 'rgba(56, 189, 248, 0.16)';
    ctx.lineWidth = 1;

    for (let i = 0; i < particles.length; i += 1) {
      const p1 = particles[i];
      p1.update();
      p1.draw();

      for (let j = i + 1; j < particles.length; j += 1) {
        const p2 = particles[j];
        const dx = p1.x - p2.x;
        const dy = p1.y - p2.y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < config.connectionDist) {
          ctx.beginPath();
          ctx.moveTo(p1.x, p1.y);
          ctx.lineTo(p2.x, p2.y);
          ctx.stroke();
        }
      }
    }
    ctx.restore();
  }

  function animate() {
    window.__SEMANTIC_BLOOM_FRAME_PENDING = false;
    tick += 1;
    renderFrame();

    if (!window.__SEMANTIC_BLOOM_PAUSED) {
      window.__SEMANTIC_BLOOM_FRAME_PENDING = true;
      requestAnimationFrame(animate);
    }
  }

  function setText(value) {
    const next = typeof value === 'string' && value.trim() ? value.trim().slice(0, 72) : 'TrustVault';
    editor.textContent = next;
    editor.dataset.processed = 'false';
    scanText();
  }

  window.addEventListener('message', (event) => {
    if (!event.data || event.data.type !== 'semantic-bloom-controls') return;
    const next = event.data.controls || {};
    if (typeof next.text === 'string') setText(next.text);
    if (Number.isFinite(next.size)) {
      document.documentElement.style.setProperty(
        '--sf-semantic-size',
        String(Math.max(0.55, Math.min(1.6, next.size)))
      );
      updateWordCoords();
    }
    const wasPaused = window.__SEMANTIC_BLOOM_PAUSED;
    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    window.__SEMANTIC_BLOOM_PAUSED = Boolean(next.paused) || reduceMotion;

    if (wasPaused && !window.__SEMANTIC_BLOOM_PAUSED && !window.__SEMANTIC_BLOOM_FRAME_PENDING) {
      animate();
    } else if (window.__SEMANTIC_BLOOM_PAUSED) {
      renderFrame();
    }
  });

  window.addEventListener('resize', () => {
    resize();
    if (window.__SEMANTIC_BLOOM_PAUSED) {
      renderFrame();
    }
  });

  resize();
  if (window.__SEMANTIC_BLOOM_PAUSED) {
    renderFrame();
  } else {
    animate();
  }
  setTimeout(scanText, 100);
})();
