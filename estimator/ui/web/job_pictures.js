/* Service jobs by picture (2026-12-28, the owner: "what I needed is a one button to call up google maps and type in the address and take a
 * satellite view where I can highlight the sidewalks and area for the pressure washing and have AI figure out the area and run the estimate").
 *
 * Loaded after app.js, before workspace.js.
 *
 * - markUp(): the satellite map, or a photo, over the whole page. What is highlighted on it is measured, not guessed: on the map every pixel's
 *   size on the ground is known, on a photo a person says how long one thing in it is. Crossing lines count once.
 * - drawingBox(): "AI design: describe the job" on a service's quick estimate: the words, the pictures (picked, taken, pasted, from the map),
 *   and the AI that fills in the questions. What was measured goes into its question by itself.
 * - jobPicturesCard(): the same on the project page of a service job, in place of the plans.
 * The pictures stay with the estimate (estimating/job_pictures.py). The map is the US government's (estimating/aerial.py). */
"use strict";

const JP = { fresh: [], notes: {}, ran: null, saving: null };          // fresh: the pictures of a quick estimate that has no project yet
const JP_SEND = 3;                                       // pictures with one question to the AI
const JP_CHARS = 640000;                                 // one picture in one request (the server takes 1 MB)
const FT_M = 3.280839895, EARTH = 6378137;
const jpNum = n => Math.round(n).toLocaleString("en-US");
const JP_UNIT = { sqft: "sq ft", lf: "ft", count: "" };

// ------------------------------------------------------------------ pictures
function jpImage(url) {
  return new Promise((ok, no) => {
    const img = new Image();
    img.onload = () => ok(img);
    img.onerror = () => no(new Error("that file isn't a picture"));
    img.src = url;
  });
}
function jpRead(blob) {
  return new Promise((ok, no) => {
    const r = new FileReader();
    r.onload = () => ok(r.result); r.onerror = () => no(new Error("the file couldn't be read"));
    r.readAsDataURL(blob);
  });
}
// The picture as a JPEG, smaller until it fits.
async function jpFit(url, side, most) {
  const img = await jpImage(url);
  let q = 0.88, out = "", w = 0, h = 0;
  for (let i = 0; i < 9; i++) {
    const k = Math.min(1, side / Math.max(img.naturalWidth, img.naturalHeight)), c = document.createElement("canvas");
    w = c.width = Math.max(1, Math.round(img.naturalWidth * k)); h = c.height = Math.max(1, Math.round(img.naturalHeight * k));
    const g = c.getContext("2d");
    g.fillStyle = "#fff"; g.fillRect(0, 0, w, h); g.drawImage(img, 0, 0, w, h);
    out = c.toDataURL("image/jpeg", q);
    if (out.length <= most) break;
    if (q > 0.7) q -= 0.08; else side = Math.round(Math.max(w, h) * 0.85);
  }
  return { url: out, w, h };
}
async function jpFetch(path, told) {
  const r = await fetch(API + path, { credentials: "same-origin", headers: APP_TOKEN ? { Authorization: "Bearer " + APP_TOKEN } : {} });
  if (!r.ok) {
    let b = null;
    try { b = await r.json(); } catch (e) { /* not from AI-Prowler */ }
    throw new ApiError(r.status, b);
  }
  if (told) told(r);
  return jpRead(await r.blob());
}

// ------------------------------------------------------------------ what a highlight can measure: the service's own size questions
function jpTargets(q) {
  const m = q.module.id;
  return q.questions.filter(x => ["number", "integer"].includes(x.type) && (x.unit === "sqft" || x.unit === "lf" || (x.type === "integer" && !x.unit && !/stor(y|ies)|visit|month|year/i.test(x.id))))
    .map(x => ({ key: m + "." + x.id, id: x.id, module: m, label: x.label.replace(/\s*\(optional\)/i, ""), unit: x.unit || "count" }));
}

// ------------------------------------------------------------------ the map or the photo, to highlight on
const JP_TOOLS = [["strip", "🖍 Highlight a walk", "Drag along the sidewalk, or click point by point. It's as wide as the width you set."],
  ["area", "⬛ Outline an area", "Click the corners of the area, or drag around it. Click the first corner again to close it."],
  ["cut", "✂ Leave out", "Outline a part inside that isn't washed, for example a planter. It's taken off."],
  ["count", "📍 Count", "Click each one. Every click adds one."],
  ["measure", "📐 Measure", "Drag across something to see how wide or long it is, for example a sidewalk. Zoom in first: the closer, the more exact."],
  ["scale", "📏 Set the size", "Drag a line over something you know the length of, then say how long it is."],
  ["move", "✋ Move", "Drag the picture. The mouse wheel or two fingers zoom."],
  ["erase", "🧽 Erase", "Click a highlight to take it off."]];

// A bar that doesn't fit slides sideways: with a finger, the mouse wheel, or the arrow at the end where there is more.
function jpSlide(bar) {
  const turn = (way, sign, says) => el("button", { type: "button", class: "jm-more " + way, hidden: true, "aria-label": says,
    onclick: () => bar.scrollBy({ left: way === "on" ? bar.clientWidth * 0.7 : -bar.clientWidth * 0.7, behavior: "smooth" }) }, sign);
  const back = turn("back", "‹", "Back to the other tools"), on = turn("on", "›", "More tools");
  const look = () => { back.hidden = bar.scrollLeft < 4; on.hidden = bar.scrollLeft + bar.clientWidth > bar.scrollWidth - 4; };
  bar.addEventListener("scroll", look, { passive: true });
  bar.addEventListener("wheel", ev => {
    if (bar.scrollWidth <= bar.clientWidth || Math.abs(ev.deltaY) <= Math.abs(ev.deltaX)) return;
    ev.preventDefault(); bar.scrollLeft += ev.deltaY;
  }, { passive: false });
  if (window.ResizeObserver) { const seen = new ResizeObserver(look); seen.observe(bar); [...bar.children].forEach(c => seen.observe(c)); }
  return el("div", { class: "jm-slide" }, bar, back, on);
}

function markUp(o) {
  return new Promise(resolve => {
    const sat = o.kind === "satellite", targets = o.targets || [];
    const S = { marks: JSON.parse(JSON.stringify(o.marks || [])), tool: "strip", draft: null, view: null, pics: [], ft: (o.info || {}).ft_per_px || null, width: 5,
      place: (o.info || {}).place || null, line: null, rules: [], from: null, wait: null, ask: 0, img: null, ends: false, other: false, date: "" };
    const canvas = el("canvas", { id: "jm-canvas", "aria-label": sat ? "Satellite map" : "The picture" }), g = canvas.getContext("2d");
    const say = el("div", { id: "jm-say", role: "status" }), hint = el("span", { id: "jm-hint" }), total = el("div", { id: "jm-total", "aria-live": "polite" });
    const busy = el("div", { class: "jm-busy", hidden: true }, el("span", { class: "spin" }), "Loading the picture…");
    const other = el("button", { type: "button", class: "button", id: "jm-other", hidden: true,
      title: "Another photo of the same place, taken at another time. It can show what trees or shade hide here. This one is slow." }, "🔁 Other photo (slow)");
    other.addEventListener("click", () => { S.other = !S.other; S.pics = []; S.date = ""; other.textContent = S.other ? "🔁 Newest photo (fast)" : "🔁 Other photo (slow)"; changed(); look(); });
    const addr = el("input", { id: "jm-address", maxlength: 300, placeholder: "Job address, city, state", "aria-label": "Job address", value: o.address || null });
    const find = el("button", { type: "submit", class: "primary", id: "jm-find" }, "Find");
    const google = el("a", { id: "jm-google", class: "button", target: "_blank", rel: "noopener noreferrer", hidden: true,
      title: "Opens the same place in Google Maps in another tab, to look at it. Google doesn't allow apps to draw on its map." }, "Google Maps ↗");
    const tools = JP_TOOLS.filter(([t]) => (t !== "count" || targets.some(x => x.unit === "count")) && (t !== "scale" || !sat))
      .map(([t, label, title]) => el("button", { type: "button", class: "button", "data-tool": t, title, onclick: () => pick(t) }, label));
    const what = el("select", { id: "jm-target", "aria-label": "What is it?" }), width = el("input", { id: "jm-width", type: "number", min: "1", max: "60", step: "0.5", value: "5", "aria-label": "Width in feet" });
    const widthBox = el("label", { id: "jm-width-box" }, "Width (ft)", width);
    const finish = el("button", { type: "button", class: "primary", id: "jm-finish", hidden: true, onclick: () => end() }, "✔ Finish this one");
    const useWidth = el("button", { type: "button", class: "primary", id: "jm-use-width", hidden: true, onclick: () => { S.width = wide(); width.value = S.width; pick("strip"); } });
    const ask = el("form", { id: "jm-ask", class: "jm-ask", hidden: true });
    const done = el("button", { type: "button", class: "primary", id: "jm-done" }, "✅ Use this picture");
    const root = el("div", { class: "jm", id: "jm", role: "dialog", "aria-modal": "true", "aria-label": sat ? "Satellite map" : "Highlight on the picture" },
      jpSlide(el("div", { class: "jm-bar jm-top" }, sat ? el("form", { class: "jm-find", id: "jm-find-form" }, addr, find, google, other) : el("strong", {}, "Highlight what the job is"),
        el("button", { type: "button", class: "button", id: "jm-cancel", onclick: () => close(null) }, "✕ Cancel"))),
      jpSlide(el("div", { class: "jm-bar jm-tools" }, ...tools, el("label", {}, "What is it?", what), widthBox,
        el("button", { type: "button", class: "button", id: "jm-undo", onclick: undo }, "↩ Undo"),
        el("button", { type: "button", class: "button", id: "jm-clear", onclick: () => { S.marks = []; S.draft = null; S.rules = []; S.from = null; changed(); } }, "Clear all"))),
      el("div", { class: "jm-stage", id: "jm-stage" }, canvas, busy, ask, finish, useWidth,
        el("div", { class: "jm-zoom", "data-lexi-below": "" }, el("button", { type: "button", class: "button", id: "jm-in", "aria-label": "Zoom in", onclick: () => zoom(1 / 1.5) }, "+"),
          el("button", { type: "button", class: "button", id: "jm-out", "aria-label": "Zoom out", onclick: () => zoom(1.5) }, "−"))),
      el("div", { class: "jm-bar jm-foot" }, el("div", { class: "jm-words" }, total, el("div", { class: "small muted" }, hint), say), done));

    // ---- places. The map: Web Mercator metres, y down. A photo: its own pixels.
    const lat = () => 2 * Math.atan(Math.exp(-S.view.cy / EARTH)) - Math.PI / 2;
    const ft = () => (sat ? Math.cos(lat()) * FT_M : S.ft);                     // feet in one unit; null: the photo's size isn't known yet
    const at = (x, y) => [S.view.cx + (x - canvas.clientWidth / 2) * S.view.upp, S.view.cy + (y - canvas.clientHeight / 2) * S.view.upp];
    const goTo = (x, y, upp) => { S.view = { cx: x, cy: y, upp }; look(); };
    function limits(v) {
      if (sat) v.upp = Math.min(3, Math.max(0.035, v.upp));
      else {
        const all = Math.max(S.img.naturalWidth / canvas.clientWidth, S.img.naturalHeight / canvas.clientHeight);
        v.upp = Math.min(all * 1.3, Math.max(all / 16, v.upp));
        v.cx = Math.min(S.img.naturalWidth, Math.max(0, v.cx)); v.cy = Math.min(S.img.naturalHeight, Math.max(0, v.cy));
      }
      return v;
    }
    function zoom(k, px, py) {
      if (!S.view) return;
      const x = px === undefined ? canvas.clientWidth / 2 : px, y = py === undefined ? canvas.clientHeight / 2 : py, p = at(x, y);
      S.view.upp *= k; limits(S.view);
      const n = at(x, y); S.view.cx += p[0] - n[0]; S.view.cy += p[1] - n[1];
      look();
    }
    function look() { limits(S.view); draw(); if (sat) { clearTimeout(S.wait); if (sharp()) { S.ask++; busy.hidden = true; return; } busy.hidden = false; S.wait = setTimeout(load, 250); } }
    // A rough picture comes first, and one that's here already is used again: moving and zooming around in it asks for nothing.
    const holds = (q, b) => q.box[0] <= b[0] && q.box[1] <= b[1] && q.box[2] >= b[2] && q.box[3] >= b[3];
    const seen = () => { const v = S.view, w = canvas.clientWidth * v.upp / 2, h = canvas.clientHeight * v.upp / 2; return [v.cx - w, v.cy - h, v.cx + w, v.cy + h]; };
    const sharp = () => S.pics.some(q => !q.rough && holds(q, seen()) && q.res <= Math.max(S.view.upp * 1.25, best()));
    const best = () => (S.other ? 0.15 : 0.3);                                 // metres: there's no more in the photo than that
    function got(img, box, rough) {
      S.pics.push({ img, box, rough, upp: S.view.upp, res: (box[2] - box[0]) / img.naturalWidth });
      const fine = S.pics.filter(q => !q.rough).slice(-5), blur = S.pics.filter(q => q.rough).slice(-2);
      S.pics = [...blur, ...fine];
    }
    async function map(box, w, h, rough) {                                     // [x0, y0, x1, y1], y down
      const p = new URLSearchParams({ x0: box[0].toFixed(2), y0: (-box[3]).toFixed(2), x1: box[2].toFixed(2), y1: (-box[1]).toFixed(2), w, h, ...(rough ? { rough: 1 } : S.other ? { other: 1 } : {}) });
      return jpFetch("/aerial/picture?" + p, r => { if (!rough) S.date = r.headers.get("X-Photo-Date") || ""; });
    }
    async function load() {
      if (!S.view || !root.isConnected) return;
      const v = S.view, n = ++S.ask, src = S.other, W = canvas.clientWidth * v.upp * 0.65, H = canvas.clientHeight * v.upp * 0.65;
      const k = Math.min(1600 / Math.max(canvas.clientWidth, canvas.clientHeight), 1.3 * Math.min(2, window.devicePixelRatio || 1));
      const box = [v.cx - W, v.cy - H, v.cx + W, v.cy + H];
      busy.hidden = false;
      const w = Math.max(64, Math.round(canvas.clientWidth * k)), h = Math.max(64, Math.round(canvas.clientHeight * k));
      if (!S.pics.some(q => holds(q, seen()))) map(box, w, h, true).then(jpImage).then(img => { if (src === S.other) { got(img, box, true); draw(); } }).catch(() => {});
      try {
        const img = await jpImage(await map(box, w, h));
        if (src !== S.other) return;                                           // the other photo was asked for meanwhile
        got(img, box, false);
        if (n === S.ask) say.replaceChildren();
        changed();
      } catch (e) { if (n === S.ask && e.status !== 401) say.replaceChildren(el("p", { class: "error" }, e.message)); }
      if (n === S.ask) busy.hidden = true;
    }

    // ---- drawing: the same on the screen and on the picture that is kept
    function trace(c, p, to, shut) { c.beginPath(); p.forEach((a, i) => { const [x, y] = to(a); if (i) c.lineTo(x, y); else c.moveTo(x, y); }); if (shut) c.closePath(); }
    function unit(k) { const t = targets.find(x => x.key === k); return t ? t.unit : ""; }
    function paint(c, marks, to, per) {                                        // per: pixels in one unit
      const pins = {};
      c.lineJoin = "round";
      for (const m of marks) {
        if (m.t === "strip") {
          const f = ft(), thin = unit(m.k) === "lf";
          c.lineCap = "butt"; c.strokeStyle = thin ? "rgba(0,212,255,.9)" : "rgba(255,221,0,.6)";
          c.lineWidth = thin || !f ? Math.max(4, thin ? 4 : 10) : Math.max(2, m.w / f * per);
          trace(c, m.p, to); c.stroke();
        } else if (m.t === "area" || m.t === "cut") {
          c.fillStyle = m.t === "area" ? "rgba(255,221,0,.5)" : "rgba(255,60,60,.5)"; c.strokeStyle = m.t === "area" ? "#ffd900" : "#ff3c3c"; c.lineWidth = 2;
          trace(c, m.p, to, true); c.fill(); c.stroke();
        } else if (m.t === "count") {
          const [x, y] = to(m.p[0]), n = pins[m.k] = (pins[m.k] || 0) + 1;
          c.beginPath(); c.arc(x, y, 11, 0, 7); c.fillStyle = "#ffd900"; c.fill(); c.lineWidth = 2; c.strokeStyle = "#07080f"; c.stroke();
          c.fillStyle = "#07080f"; c.font = "bold 12px system-ui, sans-serif"; c.textAlign = "center"; c.textBaseline = "middle"; c.fillText(n, x, y + 0.5);
        }
      }
    }
    function draw() {
      const r = window.devicePixelRatio || 1, w = canvas.clientWidth, h = canvas.clientHeight;
      if (canvas.width !== Math.round(w * r) || canvas.height !== Math.round(h * r)) { canvas.width = Math.round(w * r); canvas.height = Math.round(h * r); }
      g.setTransform(r, 0, 0, r, 0, 0);
      g.fillStyle = "#1b2230"; g.fillRect(0, 0, w, h);
      if (!S.view) return;
      const v = S.view, to = p => [(p[0] - v.cx) / v.upp + w / 2, (p[1] - v.cy) / v.upp + h / 2];
      const all = sat ? S.pics.slice().sort((a, b) => (b.rough - a.rough) || (b.upp - a.upp)) : [{ img: S.img, box: [0, 0, S.img.naturalWidth, S.img.naturalHeight] }];
      for (const q of all) { const a = to([q.box[0], q.box[1]]), b = to([q.box[2], q.box[3]]); g.drawImage(q.img, a[0], a[1], b[0] - a[0], b[1] - a[1]); }
      paint(g, S.draft ? [...S.marks, S.draft] : S.marks, to, 1 / v.upp);
      if (S.draft) for (const p of [S.draft.p[0], S.draft.p[S.draft.p.length - 1]]) { const [x, y] = to(p); g.beginPath(); g.arc(x, y, 5, 0, 7); g.fillStyle = "#fff"; g.fill(); g.strokeStyle = "#07080f"; g.lineWidth = 2; g.stroke(); }
      if (S.line) { trace(g, S.line, to); g.strokeStyle = "#ff2bd6"; g.lineWidth = 3; g.stroke(); }
      for (const q of S.rules) ruler(q, to);
      if (S.from) { const [x, y] = to(S.from); g.beginPath(); g.arc(x, y, 5, 0, 7); g.fillStyle = "#ff2bd6"; g.fill(); g.strokeStyle = "#07080f"; g.lineWidth = 2; g.stroke(); }
    }

    // ---- 📐 how long is it (2026-12-29, the owner: "a measure tool ... corrected for the zoom so a user can measure how wide for example a sidewalk is").
    // Its ends are places on the ground, not on the screen, so zooming and moving change nothing about it. To look at only: never in the estimate.
    const feet = r => { const f = ft(); return f ? Math.hypot(r[1][0] - r[0][0], r[1][1] - r[0][1]) * f : null; };
    const inFeet = n => (n < 100 ? n.toFixed(1) : jpNum(n)) + " ft";
    const wide = () => { const n = S.rules.length ? feet(S.rules[S.rules.length - 1]) : null; return n ? Math.max(1, Math.round(n * 2) / 2) : null; };
    const grab = (x, y) => { for (const r of S.rules.slice().reverse()) for (const i of [1, 0]) { const p = at(x, y); if (Math.hypot(r[i][0] - p[0], r[i][1] - p[1]) < 13 * S.view.upp) return { r, i }; } return null; };
    function ruler(r, to) {
      const a = to(r[0]), b = to(r[1]), l = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1, nx = -(b[1] - a[1]) / l, ny = (b[0] - a[0]) / l, n = feet(r);
      for (const [color, thick] of [["#07080f", 6], ["#ff2bd6", 2.5]]) {
        g.strokeStyle = color; g.lineWidth = thick; g.lineCap = "round"; g.beginPath(); g.moveTo(...a); g.lineTo(...b);
        for (const e of [a, b]) { g.moveTo(e[0] - nx * 9, e[1] - ny * 9); g.lineTo(e[0] + nx * 9, e[1] + ny * 9); }
        g.stroke();
      }
      const t = n === null ? "?" : inFeet(n);
      g.font = "bold 15px system-ui, sans-serif"; g.textAlign = "center"; g.textBaseline = "middle";
      const w = g.measureText(t).width + 14, up = ny > 0 ? -1 : 1, off = 20 + Math.abs(nx) * w / 2;                 // beside it: a narrow thing stays to be seen
      const x = Math.min(canvas.clientWidth - w / 2 - 4, Math.max(w / 2 + 4, (a[0] + b[0]) / 2 + nx * up * off)), y = Math.min(canvas.clientHeight - 16, Math.max(16, (a[1] + b[1]) / 2 + ny * up * off));
      g.fillStyle = "rgba(7,8,15,.88)"; g.fillRect(x - w / 2, y - 12, w, 24); g.fillStyle = "#fff"; g.fillText(t, x, y + 0.5);
    }

    // ---- measuring
    function area(shapes, cuts, f) {                                           // drawn on a sheet of its own and counted, so what crosses counts once
      let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
      for (const m of shapes) for (const p of m.p) { const e = m.t === "strip" ? m.w / f / 2 : 0; x0 = Math.min(x0, p[0] - e); y0 = Math.min(y0, p[1] - e); x1 = Math.max(x1, p[0] + e); y1 = Math.max(y1, p[1] + e); }
      const big = Math.max(x1 - x0, y1 - y0);
      if (!(big > 0)) return 0;
      const k = Math.min(2000 / big, 12 / f), c = document.createElement("canvas");
      c.width = Math.ceil((x1 - x0) * k) + 4; c.height = Math.ceil((y1 - y0) * k) + 4;
      const s = c.getContext("2d", { willReadFrequently: true }), to = p => [(p[0] - x0) * k + 2, (p[1] - y0) * k + 2];
      s.lineJoin = "round"; s.lineCap = "butt"; s.fillStyle = s.strokeStyle = "#000";
      for (const m of shapes) { trace(s, m.p, to, m.t !== "strip"); if (m.t === "strip") { s.lineWidth = m.w / f * k; s.stroke(); } else s.fill(); }
      s.globalCompositeOperation = "destination-out";
      for (const m of cuts) { trace(s, m.p, to, true); s.fill(); }
      const d = s.getImageData(0, 0, c.width, c.height).data;
      let n = 0;
      for (let i = 3; i < d.length; i += 4) n += d[i];
      return n / 255 / (k * k) * f * f;
    }
    const long = (p, shut) => p.reduce((n, a, i) => n + (i ? Math.hypot(a[0] - p[i - 1][0], a[1] - p[i - 1][1]) : shut ? Math.hypot(a[0] - p[p.length - 1][0], a[1] - p[p.length - 1][1]) : 0), 0);
    function sums() {
      if (!S.view) return [];
      const f = ft(), out = [];
      for (const t of targets) {
        const mine = S.marks.filter(m => m.k === t.key && m.t !== "cut");
        if (!mine.length) continue;
        let v = null;
        if (t.unit === "count") v = mine.length;
        else if (f && t.unit === "lf") v = mine.reduce((n, m) => n + long(m.p, m.t === "area"), 0) * f;
        else if (f) v = area(mine, S.marks.filter(m => m.t === "cut"), f);
        out.push({ key: t.key, id: t.id, module: t.module, label: t.label, unit: t.unit, value: v === null ? null : Math.round(v) });
      }
      return out;
    }

    // ---- the tools
    function choices() {
      const count = S.tool === "count", was = what.options.length ? what.value : null, list = targets.filter(t => (t.unit === "count") === count);
      what.replaceChildren(...list.map(t => el("option", { value: t.key }, t.label + (t.unit === "lf" ? " (length)" : ""))),
        ...(count ? [] : [el("option", { value: "" }, "Something else: just show it to the AI")]));
      if ([...what.options].some(x => x.value === was)) what.value = was;
      width.disabled = S.tool !== "strip"; widthBox.classList.toggle("off", S.tool !== "strip" || unit(what.value) === "lf");
    }
    function pick(t) {
      if (S.draft) end();
      S.tool = t; S.line = null; S.from = null; ask.hidden = true;
      for (const b of tools) b.classList.toggle("on", b.dataset.tool === t);
      canvas.style.cursor = t === "move" ? "grab" : "crosshair";
      choices(); changed();
    }
    function begin(p) { S.draft = { t: S.tool, k: S.tool === "cut" ? "" : what.value, p: [p], ...(S.tool === "strip" ? { w: S.width } : {}) }; }
    function end() {
      const d = S.draft;
      S.draft = null;
      if (d) {
        d.p = d.p.filter((p, i) => !i || Math.hypot(p[0] - d.p[i - 1][0], p[1] - d.p[i - 1][1]) > S.view.upp * 0.5).map(p => p.map(v => Math.round(v * 100) / 100));
        if (d.p.length >= (d.t === "strip" ? 2 : 3)) S.marks.push(d);
      }
      changed();
    }
    function undo() {
      if (S.tool === "measure" && (S.from || S.rules.length)) { if (S.from) S.from = null; else S.rules.pop(); } else if (S.draft) { S.draft.p.pop(); if (!S.draft.p.length) S.draft = null; } else S.marks.pop();
      changed();
    }
    function changed() {
      finish.hidden = !S.draft;
      const w = S.tool === "measure" ? wide() : null;
      useWidth.hidden = !(w && w <= 60); useWidth.textContent = w ? "🖍 Highlight a walk " + w + " ft wide" : "";
      const all = S.draft && S.draft.p.length > 1 ? S.marks.length + 1 : S.marks.length;
      const was = S.marks;
      if (S.draft && S.draft.p.length >= (S.draft.t === "strip" ? 2 : 3)) S.marks = [...was, S.draft];           // it counts along while it's drawn
      const got = sums();
      S.marks = was;
      const unknown = got.some(x => x.value === null);
      total.replaceChildren(...(got.length ? got.map(x => el("span", { class: "jm-sum", "data-sum": x.key }, x.label + ": ", el("strong", {}, x.value === null ? "size not known yet" : jpNum(x.value) + " " + JP_UNIT[x.unit])))
        : [el("span", { class: "muted" }, all ? "Highlighted for the AI to look at." : "Nothing highlighted yet.")]));
      const now = JP_TOOLS.find(t => t[0] === S.tool);
      hint.textContent = !S.view ? "Type the job's address and press Find." : unknown ? "To get square feet from a photo, press 📏 Set the size and drag along something you know, like a parked car. Or leave it: the AI estimates it."
        : S.tool === "measure" && !ft() ? "Press 📏 Set the size first, and drag along something you know, like a parked car. Then this shows feet."
        : S.tool === "measure" && S.from ? "Now click the other side."
        : S.tool === "measure" && S.rules.length ? "Measured: " + inFeet(feet(S.rules[S.rules.length - 1])) + ". Drag an end to correct it." + (sat ? " The photo is good to about a foot." : "") + " Measuring adds nothing to the estimate."
        : S.draft ? "Keep going, or press ✔ Finish this one. Double-click finishes it too." : now[2] + (S.date ? " Photo taken " + new Date(S.date + "T12:00").toLocaleDateString(undefined, { month: "long", year: "numeric" }) + "." : "");
      done.disabled = !S.view;
      draw();
    }
    function hit(x, y) {
      const p = at(x, y), near = 9 * S.view.upp, f = ft();
      const dist = (a, b) => { const l = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1e-9, t = Math.min(1, Math.max(0, ((p[0] - a[0]) * (b[0] - a[0]) + (p[1] - a[1]) * (b[1] - a[1])) / l / l)); return Math.hypot(a[0] + t * (b[0] - a[0]) - p[0], a[1] + t * (b[1] - a[1]) - p[1]); };
      for (let i = S.marks.length - 1; i >= 0; i--) {
        const m = S.marks[i];
        if (m.t === "count") { if (Math.hypot(m.p[0][0] - p[0], m.p[0][1] - p[1]) < near * 1.5) return i; continue; }
        if (m.t === "strip") { const r = Math.max(near, f ? m.w / f / 2 : 0); if (m.p.some((a, n) => n && dist(m.p[n - 1], a) < r)) return i; continue; }
        let inside = false;
        for (let a = 0, b = m.p.length - 1; a < m.p.length; b = a++) if ((m.p[a][1] > p[1]) !== (m.p[b][1] > p[1]) && p[0] < (m.p[b][0] - m.p[a][0]) * (p[1] - m.p[a][1]) / (m.p[b][1] - m.p[a][1]) + m.p[a][0]) inside = !inside;
        if (inside) return i;
      }
      return -1;
    }
    function tap(x, y) {
      const p = at(x, y), far = q => Math.hypot(q[0] - p[0], q[1] - p[1]) / S.view.upp;
      if (S.tool === "count") { if (what.value) { S.marks.push({ t: "count", k: what.value, p: [p] }); changed(); } return; }
      if (S.tool === "measure") {
        if (!ft()) return;
        if (!S.from) S.from = p; else if (far(S.from) > 3) { S.rules.push([S.from, p]); S.from = null; }
        changed(); return;
      }
      if (S.tool === "erase") {
        const near = S.rules.findIndex(r => { const l = Math.hypot(r[1][0] - r[0][0], r[1][1] - r[0][1]) || 1e-9, t = Math.min(1, Math.max(0, ((p[0] - r[0][0]) * (r[1][0] - r[0][0]) + (p[1] - r[0][1]) * (r[1][1] - r[0][1])) / l / l));
          return far([r[0][0] + t * (r[1][0] - r[0][0]), r[0][1] + t * (r[1][1] - r[0][1])]) < 10; });
        if (near >= 0) { S.rules.splice(near, 1); changed(); return; }
        const i = hit(x, y); if (i >= 0) S.marks.splice(i, 1); changed(); return; }
      if (S.tool === "scale") { S.line = S.line && S.line.length === 1 ? [S.line[0], p] : [p]; if (S.line.length === 2) howLong(); draw(); return; }
      if (S.tool === "move") return;
      const d = S.draft;
      if (!d) begin(p);
      else if (far(d.p[d.p.length - 1]) < 7 || (d.t !== "strip" && d.p.length > 2 && far(d.p[0]) < 12)) { end(); return; }
      else d.p.push(p);
      changed();
    }
    function howLong() {
      const len = el("input", { type: "number", id: "jm-long", min: "0.5", max: "2000", step: "any", value: "15", "aria-label": "Length in feet" });
      const known = el("select", { id: "jm-known", "aria-label": "What is it?" }, [["15", "A parked car, end to end (about 15 ft)"], ["9", "The width of a parking space (9 ft)"],
        ["3", "The width of a door (3 ft)"], ["16", "A 2-car garage door (16 ft)"], ["", "I know the length"]].map(([v, t]) => el("option", { value: v }, t)));
      known.addEventListener("change", () => { if (known.value) len.value = known.value; else { len.value = ""; len.focus(); } });
      ask.replaceChildren(el("strong", {}, "How long is the pink line?"), known, el("label", {}, "Feet", len), el("button", { type: "submit", class: "primary", id: "jm-long-ok" }, "OK"));
      ask.hidden = false;
      ask.onsubmit = ev => {
        ev.preventDefault();
        const px = Math.hypot(S.line[1][0] - S.line[0][0], S.line[1][1] - S.line[0][1]), v = Number(len.value);
        if (!(v > 0) || !(px > 0)) return;
        S.ft = v / px; S.line = null; ask.hidden = true;
        pick("strip");
      };
    }

    // ---- mouse, pen and fingers
    const down = new Map();
    let start = null, pinch = null;
    const here = ev => { const r = canvas.getBoundingClientRect(); return [ev.clientX - r.left, ev.clientY - r.top]; };
    canvas.addEventListener("pointerdown", ev => {
      if (!S.view) return;
      settle();
      ev.preventDefault();
      try { canvas.setPointerCapture(ev.pointerId); } catch (e) { /* a pointer that's gone already */ }
      const p = here(ev);
      down.set(ev.pointerId, p);
      if (down.size === 2) {                                                   // two fingers: zoom and move; what the first one began is dropped
        if (start && start.drawing && S.draft) { S.draft.p.length = start.had; if (!start.had) S.draft = null; }
        if (S.tool === "scale") S.line = null;
        if (start && start.rule) { if (start.was) start.rule[start.end] = start.was; else S.rules.pop(); changed(); }
        start = null;
        const [a, b] = [...down.values()];
        pinch = { far: Math.hypot(a[0] - b[0], a[1] - b[1]) || 1, upp: S.view.upp, mid: at((a[0] + b[0]) / 2, (a[1] + b[1]) / 2) };
      } else if (down.size === 1) start = { p, view: { ...S.view }, had: S.draft ? S.draft.p.length : 0, moved: false, pan: S.tool === "move" || ev.button === 1, drawing: false };
    });
    canvas.addEventListener("pointermove", ev => {
      if (!down.has(ev.pointerId)) return;
      const p = here(ev);
      down.set(ev.pointerId, p);
      if (pinch && down.size >= 2) {
        const [a, b] = [...down.values()], x = (a[0] + b[0]) / 2, y = (a[1] + b[1]) / 2;
        S.view.upp = pinch.upp * pinch.far / (Math.hypot(a[0] - b[0], a[1] - b[1]) || 1); limits(S.view);
        S.view.cx = pinch.mid[0] - (x - canvas.clientWidth / 2) * S.view.upp; S.view.cy = pinch.mid[1] - (y - canvas.clientHeight / 2) * S.view.upp;
        look(); return;
      }
      if (!start) return;
      if (!start.moved && Math.hypot(p[0] - start.p[0], p[1] - start.p[1]) < 6) return;
      const first = !start.moved;
      start.moved = true;
      if (start.pan) { S.view.cx = start.view.cx - (p[0] - start.p[0]) * S.view.upp; S.view.cy = start.view.cy - (p[1] - start.p[1]) * S.view.upp; look(); return; }
      if (S.tool === "scale") { S.line = [at(...start.p), at(...p)]; draw(); return; }
      if (S.tool === "measure") {
        if (!ft()) return;
        if (first) {
          const held = grab(...start.p);
          S.from = null;
          if (held) { start.rule = held.r; start.end = held.i; start.was = held.r[held.i]; S.rules = [...S.rules.filter(r => r !== held.r), held.r]; }
          else { start.rule = [at(...start.p), at(...p)]; start.end = 1; S.rules.push(start.rule); }
        }
        start.rule[start.end] = at(...p); changed(); return;
      }
      if (!["strip", "area", "cut"].includes(S.tool)) return;
      if (first) { start.drawing = true; if (S.draft) S.draft.p.push(at(...start.p)); else begin(at(...start.p)); }
      const q = at(...p), l = S.draft.p[S.draft.p.length - 1];
      if (Math.hypot(q[0] - l[0], q[1] - l[1]) > 4 * S.view.upp) { S.draft.p.push(q); draw(); }
    });
    function up(ev) {
      if (!down.delete(ev.pointerId)) return;
      if (pinch) { if (!down.size) pinch = null; return; }
      const s = start;
      start = null;
      if (!s || ev.type === "pointercancel") return;
      if (!s.moved) { if (ev.button !== 1) tap(...s.p); return; }
      if (s.pan) return;
      if (S.tool === "scale" && S.line && S.line.length === 2) howLong();
      else if (s.drawing) { if (s.had) changed(); else end(); }               // one stroke is one highlight; after clicked points it goes on
    }
    canvas.addEventListener("pointerup", up);
    canvas.addEventListener("pointercancel", up);
    canvas.addEventListener("wheel", ev => { ev.preventDefault(); zoom(ev.deltaY > 0 ? 1.2 : 1 / 1.2, ...here(ev)); }, { passive: false });
    const key = ev => {
      if (!/^(INPUT|SELECT|TEXTAREA)$/.test((ev.target || {}).tagName || "")) {
        if (ev.key === "Enter" && S.draft && ev.target.tagName !== "BUTTON") { ev.preventDefault(); end(); }
        if (ev.key === "Escape") { if (S.draft) { S.draft = null; changed(); } else if (S.from) { S.from = null; changed(); } else if (!S.marks.length && !S.rules.length) close(null); }
        if (ev.key.toLowerCase() === "z" && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); undo(); }
      }
    };
    document.addEventListener("keydown", key);
    let room = null;                                                           // the words under it grow and shrink: the picture stays where it is
    function settle() {
      const now = [canvas.clientWidth, canvas.clientHeight];
      if (S.view && room) { S.view.cx += (now[0] - room[0]) / 2 * S.view.upp; S.view.cy += (now[1] - room[1]) / 2 * S.view.upp; }
      room = now;
    }
    const size = window.ResizeObserver ? new ResizeObserver(() => { settle(); if (S.view) look(); window.dispatchEvent(new Event("resize")); }) : null;
    if (size) size.observe(canvas);
    what.addEventListener("change", () => { choices(); changed(); });
    width.addEventListener("input", () => { const v = Number(width.value); if (v >= 1 && v <= 60) S.width = v; });

    // ---- finding the address
    function placed(pl, mpp) {
      S.place = pl;
      google.hidden = other.hidden = false;
      google.href = "https://www.google.com/maps/@?" + new URLSearchParams({ api: "1", map_action: "map", center: pl.lat + "," + pl.lon, zoom: "19", basemap: "satellite" });
      goTo(pl.x, -pl.y, mpp || 190 / Math.max(300, canvas.clientWidth));
      changed();
    }
    if (sat) root.querySelector("#jm-find-form").addEventListener("submit", async ev => {
      ev.preventDefault();
      if (!addr.value.trim()) { addr.focus(); return; }
      find.disabled = true; say.replaceChildren(el("p", { class: "muted" }, "Looking for it…"));
      try {
        const r = await api("GET", "/aerial/find?q=" + encodeURIComponent(addr.value.trim()));
        say.replaceChildren();
        if (o.found) o.found(addr.value.trim());
        placed({ ...r.place, asked: addr.value.trim() });
      } catch (e) { if (e.status !== 401) say.replaceChildren(el("p", { class: "error" }, e.message)); }
      find.disabled = false;
    });

    // ---- the picture that is kept
    async function make() {
      const got = sums(), info = { totals: got.filter(x => x.value !== null) };
      let base, box, name = o.name || "Picture";
      if (sat) {
        const pts = S.marks.flatMap(m => m.p), half = [canvas.clientWidth * S.view.upp / 2, canvas.clientHeight * S.view.upp / 2];
        box = [S.view.cx - half[0], S.view.cy - half[1], S.view.cx + half[0], S.view.cy + half[1]];
        if (pts.length) {
          const xs = pts.map(p => p[0]), ys = pts.map(p => p[1]), b = [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)];
          const w = Math.max((b[2] - b[0]) * 1.16, 45), h = Math.max((b[3] - b[1]) * 1.16, 45), W = Math.max(w, h * 0.7), H = Math.max(h, w * 0.6), x = (b[0] + b[2]) / 2, y = (b[1] + b[3]) / 2;
          box = [x - W / 2, y - H / 2, x + W / 2, y + H / 2];
        }
        const W = box[2] - box[0], H = box[3] - box[1], k = 1500 / Math.max(W, H);
        const w = Math.max(64, Math.round(W * k)), h = Math.max(64, Math.round(H * k));
        const from = q => {                                                    // cut out of what's here
          const c = document.createElement("canvas"), s = c.getContext("2d");
          c.width = w; c.height = h; s.fillStyle = "#1b2230"; s.fillRect(0, 0, w, h);
          for (const p of q) s.drawImage(p.img, (p.box[0] - box[0]) / W * w, (p.box[1] - box[1]) / H * h, (p.box[2] - p.box[0]) / W * w, (p.box[3] - p.box[1]) / H * h);
          return c.toDataURL("image/png");
        };
        const here = S.pics.filter(q => !q.rough && holds(q, box) && q.res <= Math.max(W / w * 1.5, best())).sort((a, b) => a.res - b.res)[0];
        let url = here ? from([here]) : null;
        if (!url) try { url = await map(box, w, h); } catch (e) { if (e.status === 401 || !S.pics.length) throw e; url = from(S.pics); }
        base = await jpFit(url, 1500, JP_CHARS);
        name = "Satellite map" + (S.place && S.place.asked ? ": " + S.place.asked : "");
        Object.assign(info, { place: S.place, covers_ft: [Math.round(W * ft()), Math.round(H * ft())], view: { ...S.view } });
      } else {
        base = { url: o.url, w: S.img.naturalWidth, h: S.img.naturalHeight };
        box = [0, 0, base.w, base.h];
        if (S.ft) Object.assign(info, { ft_per_px: S.ft, covers_ft: [Math.round(base.w * S.ft), Math.round(base.h * S.ft)] });
      }
      let marked = null;
      if (S.marks.length) {
        const c = document.createElement("canvas"), s = c.getContext("2d"), per = base.w / (box[2] - box[0]);
        c.width = base.w; c.height = base.h;
        s.drawImage(await jpImage(base.url), 0, 0, base.w, base.h);
        paint(s, S.marks, p => [(p[0] - box[0]) * per, (p[1] - box[1]) * per], per);
        const lines = info.totals.map(x => x.label + ": " + jpNum(x.value) + " " + JP_UNIT[x.unit]);
        if (sat) lines.push("Aerial picture: USDA / USGS" + (S.date ? ", " + S.date.slice(0, 7) : ""));
        if (lines.length) {
          const z = Math.max(12, Math.round(base.w / 75));
          s.font = z + "px system-ui, sans-serif"; s.textAlign = "left"; s.textBaseline = "top";
          const w = Math.max(...lines.map(t => s.measureText(t).width)) + z, h = lines.length * z * 1.35 + z * 0.6;
          s.fillStyle = "rgba(7,8,15,.78)"; s.fillRect(0, base.h - h, w, h); s.fillStyle = "#fff";
          lines.forEach((t, i) => s.fillText(t, z / 2, base.h - h + z * 0.4 + i * z * 1.35));
        }
        marked = (await jpFit(c.toDataURL("image/png"), 1600, JP_CHARS)).url;
      }
      return { url: base.url, w: base.w, h: base.h, marked, marks: S.marks, info, name };
    }
    done.addEventListener("click", async () => {
      if (S.draft) end();
      done.disabled = true; say.replaceChildren(el("p", { class: "muted" }, "Keeping the picture…"));
      try { close(await make()); }
      catch (e) { done.disabled = false; if (e.status !== 401) say.replaceChildren(el("p", { class: "error" }, e.message)); }
    });
    function close(result) {
      if (S.ends) return;
      S.ends = true;
      free(); clearTimeout(S.wait); document.removeEventListener("keydown", key); if (size) size.disconnect();
      root.remove(); document.body.classList.remove("jm-open"); window.dispatchEvent(new Event("resize"));
      resolve(result);
    }

    const free = holdPageSize(root);
    document.body.append(root); document.body.classList.add("jm-open");      // the floating Lexi goes under the zoom buttons, off the tools ("resize", above)
    pick("strip");
    if (!sat) jpImage(o.url).then(img => { S.img = img; S.view = { cx: img.naturalWidth / 2, cy: img.naturalHeight / 2, upp: Math.max(img.naturalWidth / canvas.clientWidth, img.naturalHeight / canvas.clientHeight) }; look(); changed(); })
      .catch(e => say.replaceChildren(el("p", { class: "error" }, e.message)));
    else if (S.place) { placed(S.place); if ((o.info || {}).view) goTo(o.info.view.cx, o.info.view.cy, o.info.view.upp); }
    else { addr.focus(); if (addr.value) root.querySelector("#jm-find-form").requestSubmit(); }
  });
}

// ------------------------------------------------------------------ the pictures of a job: add, highlight, look at, remove
// o: est (or null), targets, address(), found(address), changed(list), locked
function jobPictures(o) {
  const list = o.est ? [] : JP.fresh;
  let look = false;                                          // someone who may look, not change
  const wrap = el("div", { class: "jp", id: "job-pictures" }), thumbs = el("div", { class: "jp-thumbs", id: "job-picture-list" }), msg = el("div", { id: "job-picture-say", role: "status" });
  const files = el("input", { type: "file", id: "quick-drawing", accept: "image/*", multiple: true, hidden: true, "aria-label": "Drawing or photo of the job" });
  const add = el("button", { type: "button", class: "button", id: "job-picture-add", title: "Pick pictures from this device" }, "📎 Add picture");
  add.addEventListener("click", () => files.click());
  files.addEventListener("change", () => { const got = Array.from(files.files || []); files.value = ""; take(got, "photo"); });
  const map = el("button", { type: "button", class: "primary", id: "job-map", title: "See the place from above and highlight what the job is" }, "🛰 Satellite map");
  map.addEventListener("click", async () => {
    const r = await markUp({ kind: "satellite", targets: o.targets, address: o.address ? o.address() : "", found: o.found });
    if (r) await put({ ...r, source: "satellite" });
  });
  const fail = e => { if (e.status !== 401) msg.replaceChildren(el("p", { class: "error", role: "alert" }, e.message || String(e))); };
  const tell = () => { draw(); if (o.changed) o.changed(list); };
  const others = () => { if (o.est) window.dispatchEvent(new CustomEvent("job-pictures", { detail: { est: o.est.id, from: wrap } })); };

  async function keep(x, eid) {                              // on the server, with the estimate
    if (x.est !== eid) {
      const r = await api("POST", "/job-pictures/" + eid, { image: x.url, name: x.name, source: x.source, info: x.info });
      x.id = r.picture.id; x.est = eid; x.dirty = !!x.marked;
    }
    if (x.dirty) {
      await api("POST", "/job-pictures/" + eid + "/" + x.id, { marked: x.marked, marks: x.marks, info: x.info });
      x.dirty = false;
    }
  }
  async function put(x) {
    list.push(x); tell();
    msg.replaceChildren();
    if (o.est) try { await keep(x, o.est.id); others(); } catch (e) { fail(e); }
    draw();
  }
  async function take(got, source) {
    msg.replaceChildren();
    for (const f of got) {
      try {
        const p = await jpFit(await jpRead(f), 1600, JP_CHARS);
        await put({ ...p, name: f.name && source !== "screenshot" ? f.name : source === "screenshot" ? "Screenshot" : "Photo", source, marked: null, marks: [], info: {} });
      } catch (e) { fail(new Error((f.name || "The picture") + ": " + e.message)); }
    }
  }
  async function change(x) {
    try {
      if (!x.url) x.url = await jpFetch("/job-pictures/" + x.est + "/" + x.id + "/picture");
      const r = await markUp({ kind: x.source === "satellite" && x.info.place ? "satellite" : "photo", targets: o.targets, url: x.url, marks: x.marks, info: x.info, name: x.name });
      if (!r) return;
      const moved = r.url !== x.url;
      Object.assign(x, r, { shown: null });
      tell();
      if (x.est) {
        if (moved) await api("POST", "/job-pictures/" + x.est + "/" + x.id, { image: x.url, info: x.info });          // the map was moved
        await api("POST", "/job-pictures/" + x.est + "/" + x.id, { marked: x.marked, marks: x.marks, info: x.info });
        others();
      }
    } catch (e) { fail(e); }
  }
  async function drop(x) {
    try {
      if (x.est && x.id) await api("POST", "/job-pictures/" + x.est + "/" + x.id + "/remove", {});
      const i = list.indexOf(x);
      if (i >= 0) list.splice(i, 1);
      tell(); others();
    } catch (e) { fail(e); }
  }
  async function shown(x) {                                  // with its highlights, for the eye and for the AI
    if (x.marked || (x.url && !x.has_marked)) return x.marked || x.url;
    if (!x.shown) x.shown = await jpFetch("/job-pictures/" + x.est + "/" + x.id + "/marked");
    return x.shown;
  }
  function draw() {
    thumbs.replaceChildren(...list.map((x, i) => {
      const img = el("img", { alt: x.name, title: x.name + ": click to see it bigger" });
      shown(x).then(u => { img.src = u; }).catch(() => { img.alt = x.name + " (not loaded)"; });
      img.addEventListener("click", async () => { try { showDrawingViewer(document.body, await Promise.all(list.map(shown)), i); } catch (e) { fail(e); } });
      const off = el("button", { type: "button", class: "link", "data-remove": i }, "✕ Remove");
      off.addEventListener("click", () => { if (off.dataset.sure) { off.disabled = true; drop(x); return; } off.dataset.sure = "1"; off.textContent = "Remove it?"; setTimeout(() => { delete off.dataset.sure; off.textContent = "✕ Remove"; }, 4000); });
      const mark = el("button", { type: "button", class: "link", "data-mark": i, title: "Highlight what the job is, and measure it" }, (x.marks || []).length ? "🖍 Change" : "🖍 Highlight");
      mark.addEventListener("click", () => change(x));
      return el("figure", { class: "jp-one", "data-picture": x.id || "new" }, img,
        el("figcaption", {}, el("span", { class: "small" }, x.name), o.est ? el("span", { class: "small muted" }, x.est ? "Saved with the estimate" : "Saving…") : null,
          look ? null : el("span", { class: "row" }, mark, off)));
    }));
    thumbs.hidden = !list.length;
  }
  async function reload() {
    try {
      const r = await api("GET", "/job-pictures/" + o.est.id);
      list.splice(0, list.length, ...r.pictures.map(p => ({ id: p.id, est: p.estimate_id, name: p.name, source: p.source, has_marked: p.has_marked, marks: p.marks || [], info: p.info || {} })));
      look = r.can_edit === false;
      if (look) wrap.querySelector(".jp-buttons").hidden = true;
      tell();
    } catch (e) { fail(e); }
  }
  // Ctrl+V anywhere on the page, while this box is on it (the owner pressed it and saw nothing happen)
  const paste = ev => {
    if (!wrap.isConnected) { document.removeEventListener("paste", paste); return; }
    if (ev.defaultPrevented || $("jm") || !wrap.getClientRects().length) return;
    const f = clipboardImage(ev.clipboardData);
    if (f) { ev.preventDefault(); take([f], "screenshot"); }
  };
  document.addEventListener("paste", paste);
  const same = ev => { if (!wrap.isConnected) window.removeEventListener("job-pictures", same); else if (o.est && ev.detail.est === o.est.id && ev.detail.from !== wrap) reload(); };
  window.addEventListener("job-pictures", same);
  wrap.addEventListener("dragover", ev => ev.preventDefault());
  wrap.addEventListener("drop", ev => { const f = Array.from((ev.dataTransfer || {}).files || []).filter(x => /^image\//.test(x.type)); if (f.length) { ev.preventDefault(); take(f, "photo"); } });
  wrap.append(el("div", { class: "row jp-buttons" }, map, add, files, cameraButton(files, "quick-drawing-camera", "Take a photo of the job with the phone's camera - each photo is added"),
    el("span", { class: "muted small" }, "or paste a screenshot here with Ctrl+V")), thumbs, msg);
  const ready = o.est ? reload() : Promise.resolve(draw());
  if (!o.est && list.length) setTimeout(tell, 0);            // another service was picked: the same pictures, once its questions are on the page
  return { node: wrap, list, ready, shown, keepAll: async eid => { for (const x of list) await keep(x, eid); } };
}

// The measured numbers over all the pictures: {key: {id, module, label, unit, value}}
function jpTotals(list) {
  const out = {};
  for (const x of list) for (const t of (x.info || {}).totals || []) {
    if (!out[t.key]) out[t.key] = { ...t, value: 0 };
    out[t.key].value += t.value;
  }
  return out;
}
function jpFacts(list) {
  return list.map((x, i) => {
    const say = [];
    if ((x.info || {}).covers_ft) say.push("shows about " + x.info.covers_ft.map(jpNum).join(" x ") + " ft on the ground");
    for (const t of (x.info || {}).totals || []) say.push(t.label + " (" + t.id + ") = " + t.value + " " + (JP_UNIT[t.unit] || "counted"));
    return say.length ? "Picture " + (i + 1) + ": " + say.join("; ") : "";
  }).filter(Boolean).join("\n");
}
function jpSummary(list) {
  const got = Object.values(jpTotals(list));
  return got.length ? el("p", { class: "note ok", id: "job-measured" }, "📏 Measured: " + got.map(t => t.label + " " + jpNum(t.value) + " " + JP_UNIT[t.unit]).join(" · ")) : null;
}

const JP_PLACE = "e.g. Pressure wash the sidewalks I highlighted in yellow. Normal dirt, no oil stains.";

// ------------------------------------------------------------------ on a service's quick estimate
function drawingBox(form, q, est, next) {
  const key = est ? String(est.id) : "new";
  const note = el("textarea", { id: "quick-drawing-note", rows: "3", maxlength: "3000", placeholder: JP_PLACE });
  note.value = JP.notes[key] || "";
  note.addEventListener("input", () => { JP.notes[key] = note.value; });
  const measured = el("div", { id: "job-measured-box" }), status = el("div", { id: "quick-drawing-status", role: "status" });
  let was = "";
  const mineOf = () => Object.values(jpTotals(pics.list)).filter(t => t.module === q.module.id && form.querySelector('[data-q="' + t.id + '"]'));
  const use = (mine = mineOf()) => {                         // what was measured goes into its question
    for (const t of mine) {
      const input = form.querySelector('[data-q="' + t.id + '"]');
      if (!input) continue;
      const v = String(input.max !== "" && t.value > Number(input.max) ? input.max : t.value);
      if (input.value !== v) { input.value = v; input.dispatchEvent(new Event("change", { bubbles: true })); }
      const box = input.closest("label") || input;
      box.classList.add("ai-filled"); box.title = "📏 Measured on the picture";
      input.addEventListener("input", () => { box.classList.remove("ai-filled"); box.removeAttribute("title"); }, { once: true });
    }
  };
  const pics = jobPictures({ est, targets: jpTargets(q),
    address: () => { const a = form.querySelector("#quick-address"); return (est && est.address) || (a && a.value) || ""; },
    found: v => { const a = form.querySelector("#quick-address"); if (a && !a.value.trim()) { a.value = v; a.dispatchEvent(new Event("input", { bubbles: true })); } },
    changed: list => {
      const sum = jpSummary(list), now = JSON.stringify(Object.values(jpTotals(list)));
      measured.replaceChildren(...(sum ? [sum] : []));
      pin.disabled = !list.length;
      if (now === was) return;
      // The saved pictures of a project: an answer that isn't there yet is filled in, and one that says something else is asked about (it may
      // be typed over on purpose, or the highlights were changed on the project page since).
      const first = est && was === "";
      was = now;
      if (first) {
        const has = t => Number(form.querySelector('[data-q="' + t.id + '"]').value) || 0, all = mineOf(), off = all.filter(t => has(t) && has(t) !== t.value);
        use(all.filter(t => !has(t)));
        if (off.length) {
          const b = el("button", { type: "button", class: "button", id: "job-use-measured" }, "Use " + off.map(t => jpNum(t.value) + " " + JP_UNIT[t.unit]).join(", "));
          const say = el("p", { class: "note warn", id: "job-differs" }, "The pictures measure something else than this estimate says: " +
            off.map(t => t.label + " " + jpNum(t.value) + ", not " + jpNum(has(t))).join("; ") + ". ", b);
          b.addEventListener("click", () => { use(off); say.remove(); if (next) next.textContent = "Next: check the answers below, then press Price it."; });
          measured.append(say);
        }
      } else { use(); if (sum && next) next.textContent = "Next: check the answers below, then press Price it."; }
    } });
  const go = el("button", { type: "button", class: "primary", id: "quick-drawing-go" }, "✨ Run AI design");
  go.addEventListener("click", async () => {
    const some = pics.list.filter(x => (x.marks || []).length), rest = pics.list.filter(x => !(x.marks || []).length), send = [...some, ...rest.reverse()].slice(0, JP_SEND);
    if (!send.length && note.value.trim().length < 8) {
      status.replaceChildren(el("p", { class: "error" }, "Say what the job is, or add a picture first: 🛰 Satellite map, 📎 Add picture, or Ctrl+V.")); return;
    }
    go.disabled = true;
    status.replaceChildren(el("p", { class: "note" }, "⏳ The AI is looking at the job - this takes about 10 to 30 seconds…"));
    try {
      const images = [];
      for (const x of send) images.push((await jpFit(await pics.shown(x), 1400, 290000)).url);
      const r = await api("POST", "/quick/photo-fill", { module_id: q.module.id, images, note: note.value, facts: jpFacts(send), ...(est ? { estimate_id: est.id } : {}) });
      fillFromDrawing(form, q, r, status);
      use();
      if (next) next.textContent = "Next: check the answers the AI filled in (marked ✨), fill in any it couldn't tell, then press Price it.";
      if (pics.list.length > send.length) status.append(el("p", { class: "muted small" }, "It looked at " + send.length + " of your " + pics.list.length + " pictures: the highlighted ones first, then the newest."));
    } catch (e) {
      if (e.status !== 401) status.replaceChildren(el("p", { class: "error", role: "alert" }, e.message || String(e)));
    } finally { go.disabled = !!q.ai_off; }
  });
  if (q.ai_off) { go.disabled = true; status.replaceChildren(el("p", { class: "note warn small", id: "quick-drawing-off" }, q.ai_off)); }

  // the picture in the corner while the questions are filled in
  const pin = el("button", { type: "button", class: "button", id: "quick-drawing-pin", disabled: true }, "📌 Keep it on screen");
  let pinned = null;
  const unpin = () => { if (pinned) { pinned.remove(); pinned = null; } };
  pin.addEventListener("click", async () => {
    if (pinned) { unpin(); return; }
    let i = 0;
    const urls = await Promise.all(pics.list.map(pics.shown));
    if (!urls.length) return;
    const img = el("img", { src: urls[0], alt: "Your picture - click to see it bigger" }), count = el("span", { class: "muted" }, urls.length > 1 ? "1 of " + urls.length : "");
    const step = d => { i = (i + d + urls.length) % urls.length; img.src = urls[i]; count.textContent = (i + 1) + " of " + urls.length; };
    img.addEventListener("click", () => showDrawingViewer(document.body, urls, i));
    pinned = el("div", { class: "drawing-pin", id: "quick-drawing-pinned", role: "complementary", "aria-label": "Your picture" },
      el("div", { class: "bar" }, el("strong", {}, "Your picture"),
        urls.length > 1 ? el("span", {}, el("button", { type: "button", class: "link", "aria-label": "Previous picture", onclick: () => step(-1) }, "◀"), " ", count, " ",
          el("button", { type: "button", class: "link", "aria-label": "Next picture", onclick: () => step(1) }, "▶")) : null,
        el("button", { type: "button", class: "link", "aria-label": "Close", title: "Close", onclick: unpin }, "✕")), img);
    wrap.append(pinned);
  });

  const wrap = el("div", { class: "card section drawing-box", id: "quick-drawing-box" },
    el("strong", {}, "✨ AI design: describe the job"),
    el("p", { class: "muted" }, "Highlight the job on the satellite map or on a photo, and it's measured for you. Or just describe it and let the AI fill in the questions below. Check them, then press Price it."),
    el("label", {}, "Describe the job", note), pics.node, measured, el("div", { class: "row drawing-buttons" }, go, pin), status);
  // Price it made the project: the pictures go with it. Said here when one couldn't be kept.
  wrap.keep = async eid => {
    if (pics.list.some(x => x.est !== eid || x.dirty)) status.replaceChildren(el("p", { class: "note busy-note", id: "job-picture-saving" }, el("span", { class: "spin" }), "Saving the pictures with the project…"));
    try { await pics.keepAll(eid); if ($("job-picture-saving")) $("job-picture-saving").remove(); } catch (e) { status.replaceChildren(el("p", { class: "error", role: "alert" }, "The price is saved, but a picture isn't: " + e.message)); return; }
    // priced with another size than the pictures say, seen on this page: that's meant, so the Director doesn't ask about it
    if (mineOf().some(t => Number(form.querySelector('[data-q="' + t.id + '"]').value) !== t.value)) try { await api("POST", "/estimates/" + eid + "/keep-price", {}); } catch (e) { /* it asks once more */ }
    window.dispatchEvent(new CustomEvent("job-pictures", { detail: { est: eid, from: pics.node } }));      // "Show the customer the pictures" can list them
    if (!est && JP.fresh === pics.list) { JP.fresh = []; delete JP.notes.new; }              // the next quick estimate starts without them
  };
  const asked = new URLSearchParams(location.hash.split("?")[1] || "").get("ai");             // from the project page's button
  if (asked && JP.ran !== asked) { JP.ran = asked; pics.ready.then(() => { if (!go.disabled) go.click(); }); }
  return wrap;
}

// ------------------------------------------------------------------ in the quote
// 2026-12-29 (the owner: "add an option when generating the quote that the attached pictures can be included in the quote as a reference"): a tick for each
// picture, where the quote is approved, on the job page and on the quote itself. A tick is kept at once; a quote that wasn't sent yet is made again.
function quotePictures(eid, done) {
  const box = el("div", { class: "quote-pictures", id: "quote-pictures", hidden: true }), say = el("div", { role: "status", id: "quote-pictures-say" });
  let timer = null;
  const url = "/job-pictures/" + eid + "/quote";
  async function save(ids) {
    say.replaceChildren(el("p", { class: "note busy-note" }, el("span", { class: "spin" }), "Putting the pictures in the quote…"));
    try {
      const r = await api("POST", url, { ids });
      draw(r);
      say.replaceChildren(el("p", { class: "muted small" }, (r.chosen.length ? r.chosen.length + (r.chosen.length === 1 ? " picture goes" : " pictures go") + " in the quote." : "No pictures in the quote.")
        + (r.warnings || []).map(w => " " + w + ".").join("")));
      if (r.bid && done) done(r);
    } catch (e) { if (e.status !== 401) say.replaceChildren(el("p", { class: "error", role: "alert" }, e.message || String(e))); }
  }
  function draw(r) {
    box.hidden = !r.pictures.length || !r.can_change || !!(r.bid && r.bid.status !== "draft");
    if (box.hidden) { box.replaceChildren(); return; }
    const ticks = r.pictures.map(p => el("input", { type: "checkbox", "data-quote-picture": p.id, checked: r.chosen.includes(p.id) }));
    const ids = () => ticks.filter(t => t.checked).map(t => +t.dataset.quotePicture);
    const later = () => {                                    // several ticks, one new quote. What sends or approves waits for it (JP.saving)
      clearTimeout(timer);
      const mine = JP.saving = new Promise(ok => { timer = setTimeout(ok, 600); }).then(() => save(ids())).finally(() => { if (JP.saving === mine) JP.saving = null; });
    };
    const all = r.pictures.length > 1 ? el("button", { type: "button", class: "link", id: "quote-pictures-all" }, r.chosen.length === r.pictures.length ? "Untick all" : "Tick all") : null;
    if (all) all.addEventListener("click", () => { const on = ticks.some(t => !t.checked); ticks.forEach(t => { t.checked = on; }); later(); });
    ticks.forEach(t => t.addEventListener("change", later));
    box.replaceChildren(...[
      el("div", { class: "row" }, el("strong", {}, "📎 Show the customer these pictures in the quote"), all),
      el("div", { class: "jp-thumbs" }, r.pictures.map((p, i) => {
        const img = el("img", { alt: p.name });
        jpFetch("/job-pictures/" + eid + "/" + p.id + "/marked").then(u => { img.src = u; }).catch(() => { img.alt = p.name + " (not loaded)"; });
        return el("label", { class: "qp-one" }, img, el("span", { class: "check" }, ticks[i], " " + p.name));
      })),
      r.stale ? el("p", { class: "note warn", id: "quote-pictures-stale" }, "The pictures changed since quote " + r.bid.number + " was made. ",
        el("button", { type: "button", class: "button", onclick: () => save(ids()) }, "Put the new ones in the quote")) : null,
      say].filter(Boolean));
  }
  const look = async () => { try { draw(await api("GET", url)); } catch (e) { box.hidden = true; } };
  const on = ev => { if (!box.isConnected) { window.removeEventListener("job-pictures", on); return; } if (String(ev.detail.est) === String(eid) && !JP.saving) look(); };
  window.addEventListener("job-pictures", on);
  look();
  return box;
}

// ------------------------------------------------------------------ on the project page of a service job
function jobPicturesCard(est, p) {
  const body = el("div", {}), card = el("div", { class: "card section drawing-box", id: "job-pictures-card" }, el("strong", {}, state.me && state.me.role === "field" ? "🗺 Pictures and maps" : "✨ AI design: describe the job"), body);
  (async () => {
    const services = p.services, edit = p.editable && p.can_quick;
    let targets = [];
    try { targets = (await Promise.all(services.map(s => api("GET", "/modules/" + encodeURIComponent(s.id) + "/questions")))).flatMap(q => jpTargets(q).map(t => (services.length > 1 ? { ...t, label: q.module.name + ": " + t.label } : t))); }
    catch (e) { if (e.status === 401) return; if (e.status !== 403) { body.replaceChildren(errorBox(e)); return; } }          // 403: someone who may only look
    const note = el("textarea", { id: "job-note", rows: "3", maxlength: "3000", placeholder: JP_PLACE });
    note.value = JP.notes[est.id] || "";
    note.addEventListener("input", () => { JP.notes[est.id] = note.value; });
    const differs = el("div", { id: "job-sizes-differ" }), told = ev => {                     // the Director looked: does the price fit?
      if (!card.isConnected) { window.removeEventListener("estimator:sizes", told); return; }
      if (String(ev.detail.eid) !== String(est.id)) return;
      differs.replaceChildren(...(ev.detail.px ? [el("p", { class: "note warn" }, "The price is still for the old size. ",
        el("button", { type: "button", class: "button", id: "job-to-reprice", onclick: () => { const b = $("sizes-changed"); if (b) { b.scrollIntoView({ behavior: "smooth", block: "center" }); $("sizes-reprice").focus({ preventScroll: true }); } } }, "🔄 Price it again"))] : []));
    };
    window.addEventListener("estimator:sizes", told);
    const measured = el("div", {}), pick = services.length > 1 ? el("select", { id: "job-service", "aria-label": "Service" }, services.map(s => el("option", { value: s.id }, s.name))) : null;
    const to = ai => { go("#/quick/" + est.id + "?" + new URLSearchParams({ module: pick ? pick.value : services[0].id, ...(ai ? { ai: String(Date.now()) } : {}) })); };
    const pics = jobPictures({ est, targets, address: () => est.address || "", changed: list => { const s = jpSummary(list); measured.replaceChildren(...(s ? [s] : [])); } });
    body.replaceChildren(...[
      el("p", { class: "muted" }, edit ? "Highlight the job on the satellite map or on a photo, and it's measured for you. Or describe it and let the AI fill in the estimate's questions. You check them before it's priced."
        : state.me && state.me.role === "field" ? "The pictures and maps of this job. Tap one to see it large." : "The pictures of this job. You can still change what's highlighted: the Director then offers to price it again."),
      edit ? el("label", {}, "Describe the job", note) : null, pics.node, measured, differs,
      edit ? el("div", { class: "row" }, pick ? el("label", {}, "For", pick) : null, el("button", { type: "button", class: "primary", id: "job-ai", onclick: () => to(true) }, "✨ Run AI design"),
        el("button", { type: "button", class: "button", id: "job-price", onclick: () => to(false) }, "Answer the questions and price it")) : null].filter(Boolean));
  })();
  return card;
}
