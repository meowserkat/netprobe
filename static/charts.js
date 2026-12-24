/* netprobe charts: small canvas charts with no dependencies.
   NP.lines - stacked line/area panels sharing one x axis, with a crosshair readout
   NP.bars  - histogram columns with a hover readout
   NP.spark - sparkline or mini columns
   Glows are drawn as wide translucent strokes, not blurs, so redrawing during a
   speed test costs next to nothing. */
'use strict';
const NP = (() => {
  const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const FONT = '11px Inter,"Segoe UI",system-ui,sans-serif';
  const charts = new Map(); // canvas -> draw()

  const ro = new ResizeObserver(es => { for (const e of es) charts.get(e.target)?.(); });
  matchMedia('(prefers-color-scheme:dark)').addEventListener('change', () => { for (const d of charts.values()) d(); });
  function mount(cv, draw) { const first = !charts.has(cv); charts.set(cv, draw); if (first) ro.observe(cv); draw(); }

  /* Size the backing store to the element; null while it is hidden. */
  function prep(cv) {
    const w = cv.clientWidth, h = cv.clientHeight, dpr = devicePixelRatio || 1;
    if (!w || !h) return null;
    const W = Math.round(w * dpr), H = Math.round(h * dpr);
    if (cv.width !== W || cv.height !== H) { cv.width = W; cv.height = H; }
    const g = cv.getContext('2d');
    g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, w, h);
    g.font = FONT; g.lineJoin = g.lineCap = 'round';
    return { g, w, h };
  }
  const alpha = (hex, a) => {
    const n = parseInt(hex.length === 4 ? hex.slice(1).replace(/./g, '$&$&') : hex.slice(1), 16);
    return `rgba(${n >> 16},${n >> 8 & 255},${n & 255},${a})`;
  };
  function dots(g, x, y, w, h) {
    g.fillStyle = css('--dot');
    for (let j = y + h - 12; j > y; j -= 12) for (let i = x + 6; i < x + w; i += 12) g.fillRect(i, j, 1.2, 1.2);
  }
  function hatch(g, color) {
    const t = document.createElement('canvas'); t.width = t.height = 8;
    const c = t.getContext('2d'); c.strokeStyle = color; c.lineWidth = 1.6;
    for (const o of [-8, 0, 8]) { c.beginPath(); c.moveTo(o - 1, 9); c.lineTo(o + 9, -1); c.stroke(); }
    return g.createPattern(t, 'repeat');
  }
  /* Round axis: the smallest tidy step that covers max in n steps. */
  function axis(max, n) {
    const raw = (max > 0 ? max : 1) / n, p = 10 ** Math.floor(Math.log10(raw));
    const step = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find(m => m * p >= raw * 0.9999) * p;
    return { top: step * n, ticks: Array.from({ length: n + 1 }, (_, i) => i * step) };
  }
  const tick = (v, top) => top >= 10000 && v ? +(v / 1000).toPrecision(3) + 'K' : String(+v.toPrecision(4));
  function empty(g, w, h, text) {
    dots(g, 0, 0, w, h);
    const tw = g.measureText(text).width + 24;
    g.fillStyle = css('--card'); g.fillRect((w - tw) / 2, h / 2 - 14, tw, 28);
    g.fillStyle = css('--mute'); g.textAlign = 'center'; g.textBaseline = 'middle'; g.fillText(text, w / 2, h / 2);
    g.textBaseline = 'alphabetic';
  }

  /* ---------- readout ---------- */
  function tipFor(cv) {
    let el = cv.parentNode.querySelector('.ctip');
    if (!el) { el = document.createElement('div'); el.className = 'ctip'; el.hidden = true; el.setAttribute('role', 'status'); cv.parentNode.append(el); }
    return el;
  }
  function showTip(cv, x, y, head, rows) {
    const el = tipFor(cv), mk = (t, c, s) => { const e = document.createElement(t); if (c) e.className = c; if (s != null) e.textContent = s; return e; };
    el.replaceChildren(mk('div', 'h', head), ...rows.map(r => {
      const d = mk('div', 'r'), i = mk('i'); i.style.setProperty('--c', r.color); d.append(i, mk('b', '', r.value), mk('span', '', r.name)); return d;
    }));
    el.hidden = false;
    const W = cv.clientWidth, tw = el.offsetWidth;
    el.style.left = Math.max(0, Math.min(W - tw, x + 14 + tw > W ? x - 14 - tw : x + 14)) + 'px';
    el.style.top = Math.max(0, y) + 'px';
  }
  /* Pointer and arrow keys both choose an index through pick()/count(). */
  function interact(cv) {
    if (cv.npBound) return; cv.npBound = true; cv.tabIndex = 0;
    const set = i => { if (i !== cv.npState.hot) { cv.npState.hot = i; charts.get(cv)(); } };
    const at = e => set(cv.npState.pick(e.clientX - cv.getBoundingClientRect().left));
    cv.addEventListener('pointermove', at); cv.addEventListener('pointerdown', at);
    cv.addEventListener('pointerleave', () => set(-1)); cv.addEventListener('blur', () => set(-1));
    cv.addEventListener('keydown', e => {
      const n = cv.npState.count, d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
      if (e.key === 'Escape') set(-1);
      if (d && n) { e.preventDefault(); set(cv.npState.hot < 0 ? (d > 0 ? 0 : n - 1) : Math.max(0, Math.min(n - 1, cv.npState.hot + d))); }
    });
  }

  /* ---------- lines ----------
     o.panels: [{ title, flex, ticks, series: [{ name, color:'--down', fill:'gradient'|'hatch', pts:[[x,y]], fmt }] }]
     o.x: { max, min, ticks:[[x,label]], head(x), near }   o.empty: text when there is no data */
  function lines(cv, o) {
    cv.npState ||= { hot: -1 };
    interact(cv);
    mount(cv, () => {
      const c = prep(cv); if (!c) return;
      const { g, w, h } = c, st = cv.npState;
      const xs = [...new Set(o.panels.flatMap(p => p.series.flatMap(s => s.pts.map(q => q[0]))))].sort((a, b) => a - b);
      st.count = xs.length;
      if (!xs.length) { st.pick = () => -1; tipFor(cv).hidden = true; return empty(g, w, h, o.empty); }
      const axes = o.panels.map(p => axis(Math.max(0, ...p.series.flatMap(s => s.pts.map(q => q[1]))) * 1.05, p.ticks || 4));
      const l = 8 + Math.max(...axes.flatMap(a => a.ticks.map(t => g.measureText(tick(t, a.top)).width))), r = 10, b = 20, head = 20;
      const x0 = o.x.min || 0, X = x => l + (x - x0) / (o.x.max - x0 || 1) * (w - l - r);
      const total = o.panels.reduce((s, p) => s + p.flex, 0), free = h - b - head * o.panels.length;
      st.pick = px => { let k = 0; xs.forEach((x, i) => { if (Math.abs(X(x) - px) < Math.abs(X(xs[k]) - px)) k = i; }); return k; };
      const hx = st.hot >= 0 && st.hot < xs.length ? xs[st.hot] : null, rows = [], marks = [];
      let y = 0;
      o.panels.forEach((p, pi) => {
        const ax = axes[pi], ph = free * p.flex / total, top = y + head, bot = top + ph, Y = v => bot - v / ax.top * ph;
        y = bot;
        dots(g, l, top, w - l - r, ph);
        g.strokeStyle = css('--line'); g.lineWidth = 1; g.beginPath(); g.moveTo(l, bot + .5); g.lineTo(w - r, bot + .5); g.stroke();
        g.fillStyle = css('--mute'); g.textAlign = 'left'; g.fillText(p.title, l, top - 7);
        g.fillStyle = css('--faint'); g.textAlign = 'right';
        for (const t of ax.ticks) g.fillText(tick(t, ax.top), l - 6, Y(t) + (t ? 4 : 0));
        for (const s of p.series) {
          if (!s.pts.length) continue;
          const col = css(s.color), trace = () => { g.beginPath(); s.pts.forEach((q, i) => i ? g.lineTo(X(q[0]), Y(q[1])) : g.moveTo(X(q[0]), Y(q[1]))); };
          if (s.fill && s.pts.length > 1) {
            const area = () => { trace(); g.lineTo(X(s.pts.at(-1)[0]), bot); g.lineTo(X(s.pts[0][0]), bot); g.closePath(); };
            const gr = g.createLinearGradient(0, top, 0, bot); gr.addColorStop(0, alpha(col, .3)); gr.addColorStop(1, alpha(col, .02));
            area(); g.fillStyle = gr; g.fill();
            if (s.fill === 'hatch') { g.fillStyle = hatch(g, alpha(col, .2)); g.fill(); }
          }
          trace();
          for (const [lw, a] of [[9, .08], [5, .14], [2, 1]]) { g.lineWidth = lw; g.strokeStyle = alpha(col, a); g.stroke(); }
          marks.push([X(s.pts.at(-1)[0]), Y(s.pts.at(-1)[1]), col]);
          if (hx != null) {
            const q = s.pts.reduce((m, q) => Math.abs(q[0] - hx) < Math.abs(m[0] - hx) ? q : m);
            if (Math.abs(q[0] - hx) <= o.x.near) { rows.push({ color: col, value: s.fmt(q[1]), name: s.name }); marks.push([X(q[0]), Y(q[1]), col]); }
          }
        }
      });
      g.fillStyle = css('--faint');
      let last = -99;
      for (const [x, label] of o.x.ticks) {
        const tw = g.measureText(label).width, cx = Math.min(w - r - tw / 2, Math.max(l + tw / 2, X(x)));
        if (cx - tw / 2 < last + 10) continue;
        g.textAlign = 'center'; g.fillText(label, cx, h - 5); last = cx + tw / 2;
      }
      if (hx != null) { g.strokeStyle = css('--faint'); g.lineWidth = 1; g.beginPath(); g.moveTo(X(hx), head); g.lineTo(X(hx), h - b); g.stroke(); }
      for (const [mx, my, col] of marks) {
        g.beginPath(); g.arc(mx, my, 6, 0, 7); g.fillStyle = css('--card'); g.fill();
        g.beginPath(); g.arc(mx, my, 4, 0, 7); g.fillStyle = col; g.fill();
      }
      if (hx != null && rows.length) showTip(cv, X(hx), head, o.x.head(hx), rows); else tipFor(cv).hidden = true;
    });
  }

  /* ---------- bars ----------
     o: { color, bins:[{ n, label }], lo, hi (axis end labels), ref:{ at:0..1, label }, name, empty } */
  function bars(cv, o) {
    cv.npState ||= { hot: -1 };
    interact(cv);
    mount(cv, () => {
      const c = prep(cv); if (!c) return;
      const { g, w, h } = c, st = cv.npState, n = o.bins.length;
      st.count = n;
      if (!n) { st.pick = () => -1; tipFor(cv).hidden = true; return empty(g, w, h, o.empty); }
      const top = 20, bot = h - 20, bw = w / n, mx = Math.max(...o.bins.map(b => b.n)), col = css(o.color);
      st.pick = px => Math.max(0, Math.min(n - 1, Math.floor(px / bw)));
      dots(g, 0, top, w, bot - top);
      const grad = g.createLinearGradient(0, top, 0, bot); grad.addColorStop(0, col); grad.addColorStop(1, alpha(col, .45));
      const bt = Math.min(24, bw - 2), hat = hatch(g, alpha(css('--card'), .28));
      o.bins.forEach((b, i) => {
        if (!b.n) return;
        const bh = Math.max(3, b.n / mx * (bot - top)), x = i * bw + (bw - bt) / 2;
        g.globalAlpha = st.hot >= 0 && st.hot !== i ? .45 : 1;
        g.beginPath(); g.roundRect(x, bot - bh, bt, bh, [Math.min(4, bh), Math.min(4, bh), 0, 0]);
        g.fillStyle = grad; g.fill(); g.fillStyle = hat; g.fill();
      });
      g.globalAlpha = 1;
      g.strokeStyle = css('--line'); g.lineWidth = 1; g.beginPath(); g.moveTo(0, bot + .5); g.lineTo(w, bot + .5); g.stroke();
      if (o.ref) {
        const x = o.ref.at * w, tw = g.measureText(o.ref.label).width;
        g.strokeStyle = css('--mute'); g.lineWidth = 1.5; g.setLineDash([6, 4]); g.beginPath(); g.moveTo(x, top - 4); g.lineTo(x, bot); g.stroke(); g.setLineDash([]);
        g.fillStyle = css('--mute'); g.textAlign = 'left'; g.fillText(o.ref.label, Math.max(0, Math.min(w - tw, x - tw / 2)), 11);
      }
      g.fillStyle = css('--faint'); g.textAlign = 'left'; g.fillText(o.lo, 0, h - 5); g.textAlign = 'right'; g.fillText(o.hi, w, h - 5);
      const b = o.bins[st.hot];
      if (b) showTip(cv, (st.hot + .5) * bw, top, b.label, [{ color: col, value: String(b.n), name: o.name }]); else tipFor(cv).hidden = true;
    });
  }

  /* ---------- spark ---------- values; null marks a lost probe (kind 'bars') */
  function spark(cv, vals, color, kind) {
    mount(cv, () => {
      const c = prep(cv); if (!c) return;
      const { g, w, h } = c, ok = vals.filter(v => v != null);
      if (vals.length < 2) { g.fillStyle = css('--dot'); for (let x = 2; x < w; x += 8) g.fillRect(x, h - 4, 3, 1.5); return; }
      const col = css(color), mx = Math.max(...ok, 0) || 1;
      if (kind === 'bars') {
        const n = Math.min(vals.length, Math.max(1, Math.floor(w / 4))), bw = w / n, per = vals.length / n;
        for (let i = 0; i < n; i++) {
          const part = vals.slice(Math.floor(i * per), Math.max(Math.floor(i * per) + 1, Math.floor((i + 1) * per))), lost = part.includes(null);
          const bh = lost ? h - 2 : Math.max(2, Math.max(...part) / mx * (h - 4));
          g.fillStyle = lost ? css('--bad') : alpha(col, .55); g.beginPath(); g.roundRect(i * bw, h - bh, Math.max(1, bw - 2), bh, 1); g.fill();
        }
        return;
      }
      const X = i => 3 + i / (vals.length - 1) * (w - 8), Y = v => h - 3 - v / mx * (h - 8);
      const trace = () => { g.beginPath(); vals.forEach((v, i) => i ? g.lineTo(X(i), Y(v)) : g.moveTo(X(i), Y(v))); };
      trace(); g.lineTo(X(vals.length - 1), h); g.lineTo(X(0), h); g.closePath();
      const gr = g.createLinearGradient(0, 0, 0, h); gr.addColorStop(0, alpha(col, .28)); gr.addColorStop(1, alpha(col, 0)); g.fillStyle = gr; g.fill();
      trace(); g.lineWidth = 1.75; g.strokeStyle = col; g.stroke();
    });
  }
  return { lines, bars, spark };
})();
