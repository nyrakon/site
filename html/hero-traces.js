// Nyrakon Routing Trace Field — quiet, architectural hero background animation.
// Renders sparse orthogonal network traces with calm amber signal pulses on a 2D canvas.
// Respects prefers-reduced-motion and pauses when offscreen or tab is hidden.

(function () {
  const GRID_STEP = 48;
  const MAX_PULSES = 9;
  const TRACE_COUNT_BASE = 24;

  function init() {
    const canvas = document.getElementById('hero-trace-canvas');
    if (!canvas || typeof canvas.getContext !== 'function') return;
    const hero = canvas.closest('.hero');
    if (!hero) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    let prefersReduced = reducedMotionQuery.matches;

    let width = 0;
    let height = 0;
    let dpr = 1;
    let cols = 0;
    let rows = 0;
    let traces = [];
    let nodes = [];
    let pulses = [];
    let rafId = null;
    let lastTime = 0;
    let inView = true;
    let pointer = { x: -9999, y: -9999, active: false };

    function randInt(min, max) {
      return Math.floor(Math.random() * (max - min + 1)) + min;
    }

    function buildPath(startCol, startRow) {
      const points = [{ x: startCol * GRID_STEP, y: startRow * GRID_STEP }];
      let c = startCol;
      let r = startRow;
      // Favor horizontal runs first like PCB/rack routing traces
      let horiz = Math.random() < 0.65;
      const segments = randInt(2, 5);
      let totalLen = 0;

      for (let i = 0; i < segments; i++) {
        const lenCells = randInt(2, horiz ? 6 : 4);
        const dir = Math.random() < 0.5 ? 1 : -1;
        let nc = c;
        let nr = r;

        if (horiz) {
          nc = Math.max(0, Math.min(cols, c + dir * lenCells));
          if (nc === c) nc = Math.max(0, Math.min(cols, c - dir * lenCells));
        } else {
          nr = Math.max(0, Math.min(rows, r + dir * lenCells));
          if (nr === r) nr = Math.max(0, Math.min(rows, r - dir * lenCells));
        }

        if (nc !== c || nr !== r) {
          const prev = points[points.length - 1];
          const nx = nc * GRID_STEP;
          const ny = nr * GRID_STEP;
          totalLen += Math.hypot(nx - prev.x, ny - prev.y);
          points.push({ x: nx, y: ny });
          c = nc;
          r = nr;
        }
        horiz = !horiz;
      }

      if (points.length < 2 || totalLen < GRID_STEP * 3) return null;

      // Precompute cumulative segment lengths for fast interpolation
      const cumLens = [0];
      for (let i = 1; i < points.length; i++) {
        const seg = Math.hypot(points[i].x - points[i - 1].x, points[i].y - points[i - 1].y);
        cumLens.push(cumLens[i - 1] + seg);
      }

      return { points, cumLens, totalLen };
    }

    function generateTopology() {
      cols = Math.max(6, Math.ceil(width / GRID_STEP));
      rows = Math.max(4, Math.ceil(height / GRID_STEP));
      traces = [];
      nodes = [];

      const nodeSeen = new Set();
      const targetTraces = Math.min(
        34,
        Math.max(14, Math.round((width * height) / 36000) || TRACE_COUNT_BASE)
      );

      let attempts = 0;
      while (traces.length < targetTraces && attempts < targetTraces * 4) {
        attempts += 1;
        // Bias slightly toward upper/outer and right edges so headline area stays airy
        let startCol = randInt(0, cols);
        let startRow = randInt(0, rows);
        const cx = startCol / Math.max(1, cols);
        const cy = startRow / Math.max(1, rows);
        if (cx > 0.1 && cx < 0.48 && cy > 0.2 && cy < 0.8 && Math.random() < 0.55) {
          continue;
        }

        const trace = buildPath(startCol, startRow);
        if (!trace) continue;
        traces.push(trace);

        for (let i = 0; i < trace.points.length; i++) {
          const p = trace.points[i];
          const key = `${p.x},${p.y}`;
          if (!nodeSeen.has(key)) {
            nodeSeen.add(key);
            nodes.push({
              x: p.x,
              y: p.y,
              endpoint: i === 0 || i === trace.points.length - 1,
            });
          }
        }
      }

      // Seed calm pulses staggered across different traces
      pulses = [];
      const pulseCount = Math.min(MAX_PULSES, Math.max(4, Math.floor(traces.length * 0.35)));
      for (let i = 0; i < pulseCount; i++) {
        const p = spawnPulse();
        if (p) {
          p.dist = Math.random() * p.trace.totalLen;
          p.delay = Math.random() * 1.4;
          pulses.push(p);
        }
      }
    }

    function spawnPulse() {
      if (traces.length === 0) return null;
      const trace = traces[randInt(0, traces.length - 1)];
      const forward = Math.random() < 0.5;
      const speed = 36 + Math.random() * 44; // Calm, steady signal pace (px/s)
      const tailLen = 46 + Math.random() * 44;
      const pauseAt =
        trace.cumLens.length > 2 && Math.random() < 0.55
          ? trace.cumLens[randInt(1, trace.cumLens.length - 2)]
          : null;

      return {
        trace,
        forward,
        speed,
        tailLen,
        dist: 0,
        delay: 0.25 + Math.random() * 1.8,
        pauseAt,
        pauseRemaining: 0,
        pausedDone: false,
        alpha: 0.5 + Math.random() * 0.4,
      };
    }

    function samplePoint(trace, d) {
      const { points, cumLens, totalLen } = trace;
      const clamped = Math.max(0, Math.min(totalLen, d));
      for (let i = 1; i < cumLens.length; i++) {
        if (clamped <= cumLens[i]) {
          const segLen = cumLens[i] - cumLens[i - 1] || 1;
          const t = (clamped - cumLens[i - 1]) / segLen;
          return {
            x: points[i - 1].x + (points[i].x - points[i - 1].x) * t,
            y: points[i - 1].y + (points[i].y - points[i - 1].y) * t,
          };
        }
      }
      return points[points.length - 1];
    }

    function drawStaticField() {
      // Very subtle architectural dot grid at intersections
      ctx.fillStyle = 'rgba(243, 241, 235, 0.055)';
      for (let x = 0; x <= width; x += GRID_STEP) {
        for (let y = 0; y <= height; y += GRID_STEP) {
          ctx.fillRect(x - 0.5, y - 0.5, 1, 1);
        }
      }

      // Sparse orthogonal routing traces
      ctx.lineWidth = 1;
      ctx.strokeStyle = 'rgba(243, 241, 235, 0.058)';
      ctx.beginPath();
      for (const trace of traces) {
        const pts = trace.points;
        ctx.moveTo(pts[0].x + 0.5, pts[0].y + 0.5);
        for (let i = 1; i < pts.length; i++) {
          ctx.lineTo(pts[i].x + 0.5, pts[i].y + 0.5);
        }
      }
      ctx.stroke();

      // Quiet junction & endpoint nodes with restrained pointer response
      for (const node of nodes) {
        let boost = 0;
        if (pointer.active) {
          const dist = Math.hypot(node.x - pointer.x, node.y - pointer.y);
          if (dist < 170) {
            boost = (1 - dist / 170) * 0.42;
          }
        }

        if (node.endpoint) {
          ctx.beginPath();
          ctx.arc(node.x + 0.5, node.y + 0.5, 2.2, 0, Math.PI * 2);
          ctx.strokeStyle =
            boost > 0
              ? `rgba(228, 164, 0, ${(0.18 + boost).toFixed(3)})`
              : 'rgba(243, 241, 235, 0.11)';
          ctx.lineWidth = 1;
          ctx.stroke();
        } else {
          ctx.beginPath();
          ctx.arc(node.x + 0.5, node.y + 0.5, 1.5, 0, Math.PI * 2);
          ctx.fillStyle =
            boost > 0
              ? `rgba(228, 164, 0, ${(0.16 + boost).toFixed(3)})`
              : 'rgba(243, 241, 235, 0.09)';
          ctx.fill();
        }
      }
    }

    function drawPulse(p) {
      const { trace, forward, tailLen, dist, alpha } = p;
      const total = trace.totalLen;
      const headD = forward ? dist : total - dist;
      const tailD = forward ? Math.max(0, dist - tailLen) : Math.min(total, total - dist + tailLen);

      const fadeIn = Math.min(1, dist / 60);
      const fadeOut = Math.min(1, (total - dist) / 70);
      const effectiveAlpha = alpha * Math.min(fadeIn, fadeOut);
      if (effectiveAlpha <= 0.01) return;

      const headPt = samplePoint(trace, headD);
      const tailPt = samplePoint(trace, tailD);

      // Draw crisp multi-step tapering amber segment along exact orthogonal turns
      const steps = 6;
      ctx.lineWidth = 1.35;
      ctx.lineCap = 'round';
      for (let i = 0; i < steps; i++) {
        const d0 = tailD + ((headD - tailD) * i) / steps;
        const d1 = tailD + ((headD - tailD) * (i + 1)) / steps;
        const a = samplePoint(trace, d0);
        const b = samplePoint(trace, d1);
        const t = (i + 1) / steps;
        ctx.strokeStyle = `rgba(228, 164, 0, ${(effectiveAlpha * t * 0.72).toFixed(3)})`;
        ctx.beginPath();
        ctx.moveTo(a.x + 0.5, a.y + 0.5);
        ctx.lineTo(b.x + 0.5, b.y + 0.5);
        ctx.stroke();
      }

      // Soft node settle ring while paused at an intersection
      if (p.pauseRemaining > 0) {
        const ringAlpha = effectiveAlpha * 0.55;
        const ringRadius = 3 + (1 - p.pauseRemaining / 0.55) * 6;
        ctx.beginPath();
        ctx.arc(headPt.x + 0.5, headPt.y + 0.5, ringRadius, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(228, 164, 0, ${ringAlpha.toFixed(3)})`;
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      // Tiny crisp amber head dot (no blown-out neon bloom)
      ctx.beginPath();
      ctx.arc(headPt.x + 0.5, headPt.y + 0.5, 2, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(242, 180, 22, ${Math.min(1, effectiveAlpha * 0.95).toFixed(3)})`;
      ctx.fill();

      // Faint subtle tail anchor to prevent harsh pop
      if (tailPt && dist > 12) {
        ctx.fillStyle = `rgba(228, 164, 0, ${(effectiveAlpha * 0.08).toFixed(3)})`;
        ctx.fillRect(tailPt.x - 0.5, tailPt.y - 0.5, 1, 1);
      }
    }

    function renderFrame(dt) {
      ctx.clearRect(0, 0, width, height);
      drawStaticField();

      if (prefersReduced) {
        // Draw 2 gentle static amber highlight markers so the field still feels alive
        for (let i = 0; i < Math.min(3, pulses.length); i++) {
          const p = pulses[i];
          const pt = samplePoint(p.trace, p.trace.totalLen * 0.62);
          ctx.beginPath();
          ctx.arc(pt.x + 0.5, pt.y + 0.5, 2, 0, Math.PI * 2);
          ctx.fillStyle = 'rgba(228, 164, 0, 0.45)';
          ctx.fill();
        }
        return;
      }

      for (let i = 0; i < pulses.length; i++) {
        const p = pulses[i];
        if (p.delay > 0) {
          p.delay -= dt;
          continue;
        }
        if (p.pauseRemaining > 0) {
          p.pauseRemaining -= dt;
          drawPulse(p);
          continue;
        }

        const prevDist = p.dist;
        p.dist += p.speed * dt;

        // Trigger brief pause at an intermediate routing junction
        if (
          !p.pausedDone &&
          p.pauseAt !== null &&
          prevDist < p.pauseAt &&
          p.dist >= p.pauseAt
        ) {
          p.dist = p.pauseAt;
          p.pauseRemaining = 0.55;
          p.pausedDone = true;
        }

        if (p.dist >= p.trace.totalLen + p.tailLen * 0.1) {
          const next = spawnPulse();
          if (next) pulses[i] = next;
        } else {
          drawPulse(p);
        }
      }
    }

    function tick(now) {
      if (!inView || document.hidden || prefersReduced) {
        rafId = null;
        return;
      }
      const dt = lastTime ? Math.min(0.05, (now - lastTime) / 1000) : 0.016;
      lastTime = now;
      renderFrame(dt);
      rafId = requestAnimationFrame(tick);
    }

    function startLoop() {
      if (prefersReduced || !inView || document.hidden) {
        renderFrame(0);
        return;
      }
      if (rafId === null) {
        lastTime = 0;
        rafId = requestAnimationFrame(tick);
      }
    }

    function stopLoop() {
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
    }

    function resize() {
      const rect = hero.getBoundingClientRect();
      width = Math.max(1, Math.floor(rect.width));
      height = Math.max(1, Math.floor(rect.height));
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      generateTopology();
      renderFrame(0);
    }

    resize();

    let resizeTimer = null;
    window.addEventListener('resize', () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        resize();
        startLoop();
      }, 150);
    });

    hero.addEventListener('pointermove', (e) => {
      if (e.pointerType !== 'mouse') return;
      const rect = hero.getBoundingClientRect();
      pointer.x = e.clientX - rect.left;
      pointer.y = e.clientY - rect.top;
      pointer.active = true;
    });
    hero.addEventListener('pointerleave', () => {
      pointer.active = false;
    });

    document.addEventListener('visibilitychange', () => {
      if (document.hidden) stopLoop();
      else startLoop();
    });

    if ('IntersectionObserver' in window) {
      const io = new IntersectionObserver(
        (entries) => {
          inView = Boolean(entries[0] && entries[0].isIntersecting);
          if (inView) startLoop();
          else stopLoop();
        },
        { threshold: 0.01 }
      );
      io.observe(hero);
    }

    const onMotionChange = (e) => {
      prefersReduced = e.matches;
      stopLoop();
      startLoop();
    };
    if (typeof reducedMotionQuery.addEventListener === 'function') {
      reducedMotionQuery.addEventListener('change', onMotionChange);
    }

    startLoop();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
