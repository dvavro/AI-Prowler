/* 📐 The ruler (2026-12-23, David: "provide a ruler calibrated for each view ... so the user can project and drag a 2d ruler (horz/vertical)
 * on the drawing just to quickly inspect each views calibration ... easily correct it by manually entering").
 *
 * Two arms, across and up, marked in real feet with the scale of the drawing its corner stands in; dragged into another drawing's box it
 * takes that one's scale. Put it on something whose size you know: when the marks don't fall on the plan's own lines, type what the arm
 * really is, and the scale is corrected (asked first, the same as 📐 Calibrate).
 *
 * host: { parent (the sheet, as big as it's shown), panel (where its card goes), W, H (the sheet's size), toSheet(clientX, clientY), ppi()
 * (screen pixels to a sheet unit), views() (the drawings, smallest box wins), ft(view) ([feet across, feet up] to a sheet unit, or null),
 * paper (true: sheet units are inches of paper), canEdit, zoomTo(bbox), changed() }.  Used by review.js, workspace.js and app.js. */
"use strict";

const RULER_STORE = "est_ruler";
function rulerOn() { try { return localStorage.getItem(RULER_STORE) === "1"; } catch (e) { return false; } }
function rulerKeep(on) { try { localStorage.setItem(RULER_STORE, on ? "1" : "0"); } catch (e) { /* storage off: this visit only */ } }
const RULER_STEPS = [1 / 12, 1 / 6, 1 / 4, 1 / 2, 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000];
const RULER_INCHES = [1 / 16, 1 / 8, 1 / 4, 1 / 2, 1, 2, 5, 10];

// 12.5 -> 12′-6″, 100 -> 100′ (paper: 5 -> 5″)
function rulerText(v, paper) {
  if (paper) return Math.round(v * 100) / 100 + "″";
  const whole = Math.round(v * 12) / 12, f = Math.floor(whole + 1e-9), i = Math.round((whole - f) * 12);
  return i ? (f ? f + "′-" : "") + i + "″" : f + "′";
}
function rulerSteps(perPx, paper) {                          // [every small mark, every mark with a number], real units
  const all = paper ? RULER_INCHES : RULER_STEPS, small = all.find(s => s / perPx >= 7) || all[all.length - 1];
  return [small, all.find(s => s / perPx >= 46 && Math.abs(s / small - Math.round(s / small)) < 1e-6) || small];
}

function makeRuler(host) {
  const NS = "http://www.w3.org/2000/svg";
  const node = (tag, attrs, text) => { const n = document.createElementNS(NS, tag); for (const k in attrs) n.setAttribute(k, attrs[k]); if (text !== undefined) n.textContent = text; return n; };
  const root = node("svg", { class: "ruler-svg", viewBox: "0 0 " + host.W + " " + host.H, preserveAspectRatio: "none", "aria-label": "Ruler" });
  const marks = node("g", { class: "ruler-marks" }), band = node("path", { class: "ruler-band", "data-ruler": "move" });
  const grips = {};
  root.append(band, marks);
  for (const [k, say] of [["move", "Move the ruler"], ["h", "Make the arm across longer or shorter"], ["v", "Make the arm up longer or shorter"]]) {
    const g = node("g", { class: "ruler-grip " + k, "data-ruler": k, tabindex: "0", role: "button", "aria-label": say + " (drag, or use the arrow keys)" });
    g.append(node("circle", { class: "hit" }), node("circle", { class: "dot" }), node("title", {}, say));
    grips[k] = g;
    root.append(g);
  }
  host.parent.append(root);

  const s = { o: [0, 0], lx: 1, ly: 1, view: null, at: 0 };
  const title = el("strong", { id: "ruler-view" }), scale = el("span", { class: "small", id: "ruler-scale" }), out = el("div", { id: "ruler-ask", role: "status" });
  const len = (id, label) => el("input", { id, maxlength: 30, "aria-label": label });
  const inH = len("ruler-h", "How long the arm across really is"), inV = len("ruler-v", "How long the arm up really is");
  const note = el("input", { id: "ruler-note", maxlength: 60, placeholder: "e.g. 20'/2' or 1\" = 30'", "aria-label": "The scale as it's printed" });
  const fix = el("button", { class: "primary small", type: "button", id: "ruler-fix" }, "Correct the scale…");
  const next = el("button", { class: "button small", type: "button", id: "ruler-next" }, "Next drawing ▶");
  const edit = host.canEdit && host.paper, more = el("button", { class: "button small", type: "button", id: "ruler-more", title: "Show or hide the rest of this card" });
  const fold = small => { card.classList.toggle("small", small); more.textContent = small ? "▴" : "▾"; more.setAttribute("aria-expanded", String(!small)); };
  for (const i of [inH, inV]) { i.readOnly = !edit; i.addEventListener("input", () => { i.dataset.typed = i.value.trim() ? "1" : ""; }); }
  const card = el("div", { class: "ruler-panel", id: "ruler-panel" }, el("div", { class: "row" }, el("span", {}, "📐"), title, next, more), scale,
    el("div", { class: "row" }, el("label", { class: "h" }, "↔ this arm is", inH), el("label", { class: "v" }, "↕ this arm is", inV)),
    edit ? el("div", { class: "row" }, el("label", {}, "or the printed scale", note), fix) : null,
    el("p", { class: "muted small" }, edit ? "Drag it onto something you know. If the numbers are wrong, type the right ones and correct the scale." : "Drag it onto something you know to check the scale."), out);
  for (const ev of ["pointerdown", "wheel", "dblclick", "click", "contextmenu"]) card.addEventListener(ev, e => e.stopPropagation());
  card.addEventListener("keydown", e => { if (e.key !== "Escape") e.stopPropagation(); if (e.key === "Enter" && edit && e.target.tagName === "INPUT") fix.click(); });
  host.panel.append(card);
  more.addEventListener("click", () => fold(!card.classList.contains("small")));
  fold(host.panel.clientWidth < 600);                        // a phone: the drawing first, the card opens with a tap

  const boxed = () => { const all = host.views(), some = all.filter(v => v.bbox && (v.label || v.drawn_by)); return some.length ? some : all.slice(0, 1); };
  const viewAt = p => {
    const inside = host.views().filter(v => v.bbox && p[0] >= v.bbox[0] && p[0] <= v.bbox[2] && p[1] >= v.bbox[1] && p[1] <= v.bbox[3]);
    const size = v => (v.bbox[2] - v.bbox[0]) * (v.bbox[3] - v.bbox[1]);
    return inside.sort((a, b) => size(a) - size(b))[0] || host.views().find(v => !v.bbox) || null;
  };
  const feet = () => (s.view && !s.view.is_nts && host.ft(s.view)) || null;
  const typed = i => i.dataset.typed === "1";
  const forget = () => { for (const i of [inH, inV]) i.dataset.typed = ""; note.value = ""; };

  function place(v = boxed()[0]) {                           // in the lower left of a drawing, its arms a round number long
    const b = (v && v.bbox) || [0, 0, host.W, host.H], w = b[2] - b[0], h = b[3] - b[1];
    s.o = [b[0] + 0.2 * w, b[3] - 0.3 * h];
    s.view = viewAt(s.o);
    const f = feet(), all = f ? RULER_STEPS : RULER_INCHES, round = (paper, per) => { const r = paper * per; return (all.filter(x => x <= r).pop() || r) / per; };
    s.lx = round(0.5 * w, f ? f[0] : 1);
    s.ly = round(0.5 * h, f ? f[1] : 1);
    forget();
    out.replaceChildren();
    draw();
  }

  function draw() {
    if (!root.isConnected) return;
    const px = 1 / Math.max(1e-6, host.ppi()), [x, y] = s.o, W = 24 * px, was = s.view;
    s.view = viewAt(s.o);
    if (was && s.view && was.id !== s.view.id) { forget(); out.replaceChildren(); }
    const f = feet(), paper = !f, fx = f ? f[0] : 1, fy = f ? f[1] : 1, x1 = x + s.lx, y1 = y - s.ly;
    band.setAttribute("d", ["M", x - W, y1, "H", x, "V", y, "H", x1, "V", y + W, "H", x - W, "Z"].join(" "));
    const parts = [], line = (a, b, c, d, cls, w) => parts.push(node("line", { x1: a, y1: b, x2: c, y2: d, class: cls, "stroke-width": w * px }));
    const word = (a, b, t, cls, anchor) => parts.push(node("text", { x: a, y: b, class: cls, "font-size": 11 * px, "stroke-width": 3 * px, "text-anchor": anchor }, t));
    const hx = rulerSteps(fx * px, paper), hy = rulerSteps(fy * px, paper), big = (n, st) => Math.abs(n * st[0] / st[1] - Math.round(n * st[0] / st[1])) < 1e-6;
    const many = (total, st) => Math.min(600, Math.floor(total / st[0] + 1e-6));
    for (let n = 0; n <= many(s.lx * fx, hx); n++) {
      const a = x + n * hx[0] / fx, b = big(n, hx);
      if (b && n) line(a, y, a, y1, "ruler-guide h", 1);     // carried across the drawing, to lie on its own lines
      line(a, y, a, y + (b ? 11 : 6) * px, "ruler-tick h", b ? 1.5 : 1);
      if (b && n) word(a, y + 21 * px, rulerText(n * hx[0], paper), "h", "middle");
    }
    for (let n = 0; n <= many(s.ly * fy, hy); n++) {
      const a = y - n * hy[0] / fy, b = big(n, hy);
      if (b && n) line(x, a, x1, a, "ruler-guide v", 1);
      line(x, a, x - (b ? 11 : 6) * px, a, "ruler-tick v", b ? 1.5 : 1);
      if (b && n) word(x - 13 * px, a + 4 * px, rulerText(n * hy[0], paper), "v", "end");
    }
    line(x, y, x1, y, "ruler-edge h", 2.5);
    line(x, y, x, y1, "ruler-edge v", 2.5);
    marks.replaceChildren(...parts);
    for (const [k, a, b] of [["move", x, y], ["h", x1, y], ["v", x, y1]])
      for (const c of grips[k].querySelectorAll("circle")) { c.setAttribute("cx", a); c.setAttribute("cy", b); c.setAttribute("r", (c.classList.contains("hit") ? 17 : 7) * px); c.setAttribute("stroke-width", 2 * px); }
    const v = s.view, list = boxed(), one = v ? v.label || (v.drawn_by ? "View " + v.id : list.length > 1 || (list[0] && list[0] !== v) ? "Outside the boxes" : "The whole sheet") : "The sheet";
    title.textContent = one;
    scale.textContent = v && v.is_nts ? "Not to scale (NTS): inches of paper" : !f ? "No scale yet: these are inches of paper, not feet" : !host.paper ? "CAD drawing at real size"
      : v.scale_ratio_v ? twoScales(v) : "1″ = " + inchIs(v.scale_ratio) + " both ways";
    if (v && v.proposed && f) scale.textContent += " (not approved yet)";
    scale.classList.toggle("warn", !f || !!(v && v.proposed));
    fix.textContent = v && v.proposed ? "Approve, then correct…" : "Correct the scale…";
    if (!typed(inH)) inH.value = rulerText(s.lx * fx, paper);
    if (!typed(inV)) inV.value = rulerText(s.ly * fy, paper);
    next.hidden = list.length < 2;
    card.dataset.h = String(s.lx * fx); card.dataset.v = String(s.ly * fy);
  }

  // Dragging: a grip, or anywhere on the arms to move it all. The sheet under it stays where it is.
  let drag = null;
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const move = (kind, p) => {
    const least = 24 / host.ppi();
    if (kind === "move") s.o = [clamp(p[0], 0, host.W), clamp(p[1], 0, host.H)];
    else if (kind === "h") { s.lx = Math.max(least, p[0] - s.o[0]); inH.dataset.typed = ""; }
    else { s.ly = Math.max(least, s.o[1] - p[1]); inV.dataset.typed = ""; }
    draw();
  };
  const end = { h: () => [s.o[0] + s.lx, s.o[1]], v: () => [s.o[0], s.o[1] - s.ly], move: () => s.o.slice() };
  root.addEventListener("pointerdown", ev => {
    const t = ev.target.closest("[data-ruler]");
    if (!t || ev.button > 0) return;
    ev.stopPropagation(); ev.preventDefault();
    const kind = t.dataset.ruler, p = host.toSheet(ev.clientX, ev.clientY), a = end[kind]();
    drag = { kind, off: [a[0] - p[0], a[1] - p[1]], id: ev.pointerId };
    root.setPointerCapture(ev.pointerId);
    if (grips[kind].focus) grips[kind].focus({ preventScroll: true });
  });
  root.addEventListener("pointermove", ev => {
    if (!drag || ev.pointerId !== drag.id) return;
    ev.stopPropagation();
    const p = host.toSheet(ev.clientX, ev.clientY);
    move(drag.kind, [p[0] + drag.off[0], p[1] + drag.off[1]]);
  });
  for (const e of ["pointerup", "pointercancel"]) root.addEventListener(e, ev => { if (drag && ev.pointerId === drag.id) { ev.stopPropagation(); drag = null; } });
  for (const e of ["click", "dblclick"]) root.addEventListener(e, ev => { ev.stopPropagation(); ev.preventDefault(); });
  root.addEventListener("keydown", ev => {
    const d = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[ev.key], t = ev.target.closest("[data-ruler]");
    if (!d || !t) return;
    ev.preventDefault(); ev.stopPropagation();
    const step = (ev.shiftKey ? 10 : 1) / host.ppi(), p = end[t.dataset.ruler]();
    move(t.dataset.ruler, [p[0] + d[0] * step, p[1] + d[1] * step]);
  });

  next.addEventListener("click", () => {
    const list = boxed();
    s.at = (list.findIndex(v => s.view && v.id === s.view.id) + 1) % list.length;
    host.zoomTo(list[s.at].bbox);
    place(list[s.at]);
  });

  // What was typed for an arm is a calibration between its two ends; a profile keeps one for each way.
  const body = () => {
    const v = s.view, t = note.value.trim(), arm = k => ({ p1: s.o.map(n => Math.round(n * 1e4) / 1e4), p2: end[k]().map(n => Math.round(n * 1e4) / 1e4), distance: (k === "h" ? inH : inV).value.trim().replace(/′/g, "'").replace(/″/g, "\"") });
    if (t) return { scale_note: /^\d+\s*['′]\s*\/\s*\d+\s*['′]$/.test(t) ? "HORIZONTAL/VERTICAL = " + t.replace(/′/g, "'") : t };
    if (typed(inH) && typed(inV)) return { calibration: { h: arm("h"), v: arm("v") } };
    const k = typed(inH) ? "h" : typed(inV) ? "v" : null;
    if (!k) return null;
    return { calibration: v.scale_ratio_v ? { ...arm(k), axis: k } : arm(k) };
  };
  fix.addEventListener("click", async () => {
    const b = body();
    if (!s.view) return;
    if (!b) { out.replaceChildren(el("p", { class: "note small" }, "Put an arm on something you know, type what it really is, then press this.")); return; }
    if (s.view.proposed) {                                   // found but not saved yet: the sheet's boxes are saved first, then this one is corrected
      fix.disabled = true;
      const ok = await host.approve();
      fix.disabled = false;
      s.view = viewAt(s.o);
      if (!ok || !s.view || s.view.proposed) return;
    }
    const path = "/viewports/" + s.view.id + "/scale", done = x => {
      forget();
      toast((x.viewport.label || "The sheet") + ": " + (x.viewport.is_nts ? "not to scale" : x.viewport.scale_ratio_v ? twoScales(x.viewport) : "1″ = " + inchIs(x.viewport.scale_ratio)));
      out.replaceChildren();
      return host.changed();
    };
    fix.disabled = true;
    try {
      const r = await api("POST", path, b);
      if (!r.needs_confirmation) { await done(r); return; }
      const yes = el("button", { class: "primary small", type: "button", id: "ruler-yes" }, "Yes"), no = el("button", { class: "button small", type: "button", id: "ruler-no" }, "Cancel");
      out.replaceChildren(el("p", { class: "small", id: "ruler-question" }, el("strong", {}, r.question)), el("div", { class: "row" }, yes, no));
      no.addEventListener("click", () => { forget(); out.replaceChildren(); draw(); });
      yes.addEventListener("click", async () => {
        yes.disabled = no.disabled = true;
        try { await done(await api("POST", path, { ...b, confirm: true })); } catch (e) { if (e.status !== 401) out.replaceChildren(errorBox(e)); }
      });
    } catch (e) { if (e.status !== 401) out.replaceChildren(errorBox(e)); } finally { fix.disabled = false; }
  });

  place(boxed()[0]);
  const restore = was => { s.o = was.o; s.lx = was.lx; s.ly = was.ly; draw(); };        // where it stood, after the sheet was loaded again
  return { draw, place, restore, remove: () => { root.remove(); card.remove(); }, get state() { return { o: s.o.slice(), lx: s.lx, ly: s.ly, view: s.view && s.view.id }; } };
}

// The button that shows and hides it; the choice is kept, so it comes along to the next drawing. show(on) makes or removes the ruler.
function rulerButton(id, show, small) {
  const b = el("button", { class: "button" + (small ? " small" : ""), type: "button", id, title: "A ruler in real feet, with the scale of the drawing you put it on: check a scale, and correct it" });
  const say = () => { b.textContent = "📐 Ruler: " + (rulerOn() ? "on" : "off"); b.setAttribute("aria-pressed", String(rulerOn())); };
  b.addEventListener("click", () => { rulerKeep(!rulerOn()); say(); show(rulerOn()); });
  say();
  return b;
}
// A host for a sheet shown as a picture (the drawing viewer, a sheet's own page).
function pictureHost(stage, viewer, zoom, info, changed) {
  const s = info.sheet, W = parseFloat(s.width) || 1, H = parseFloat(s.height) || 1, real = REAL_FT[s.units];
  return { parent: stage, panel: viewer, W, H, paper: s.units === "paper_in", canEdit: canName() && info.can_edit !== false, views: () => info.viewports, changed,
    toSheet: (cx, cy) => { const r = stage.getBoundingClientRect(); return [(cx - r.left) / r.width * W, (cy - r.top) / r.height * H]; },
    ppi: () => stage.getBoundingClientRect().width / W,
    ft: v => real ? [real, real] : v.measurable && parseFloat(v.scale_ratio) ? [parseFloat(v.scale_ratio) / 12, parseFloat(v.scale_ratio_v || v.scale_ratio) / 12] : null,
    zoomTo: b => { if (b) zoom.toBox(b[0] / W, b[1] / H, b[2] / W, b[3] / H); } };
}

/* 📏 Distance (2026-12-24, David: "you click the start point then the end point and it computes the distance between the two points, shown at the
 * end point near the cursor ... even if the 2 points are not horizontal or have slope"). Only to look: nothing is saved or priced.
 *
 * Each way is measured with its own scale (a profile's heights are stretched), then put together: the real distance, not the drawn one.
 * host: the ruler's, and optionally snap(p, ev) (a corner near the cursor) and compare() ({qty, label}: a length to hold it against). */
function tapeBetween(a, b, f) {                              // [real distance, across, up]
  const h = Math.abs(b[0] - a[0]) * f[0], v = Math.abs(b[1] - a[1]) * f[1];
  return [Math.hypot(h, v), h, v];
}
function makeTape(host) {
  const NS = "http://www.w3.org/2000/svg", node = (tag, attrs) => { const n = document.createElementNS(NS, tag); for (const k in attrs) n.setAttribute(k, attrs[k]); return n; };
  const root = node("svg", { class: "tape-svg", viewBox: "0 0 " + host.W + " " + host.H, preserveAspectRatio: "none", "aria-hidden": "true" });
  const halo = node("line", { class: "tape-halo" }), line = node("line", { class: "tape-line" }), dots = [node("circle", { class: "tape-dot" }), node("circle", { class: "tape-dot" })];
  root.append(halo, line, ...dots);
  host.parent.append(root);
  const tag = el("div", { class: "tape-tag", id: "tape-tag", role: "status", "aria-live": "polite", hidden: true });
  host.panel.append(tag);
  host.panel.classList.add("taping");
  const s = { a: null, b: null, done: false, ...(host.was || {}) };     // was: the points of the one it replaces, when the same sheet is drawn again

  const viewAt = p => {
    const all = host.views(), size = v => (v.bbox[2] - v.bbox[0]) * (v.bbox[3] - v.bbox[1]);
    const inside = all.filter(v => v.bbox && p[0] >= v.bbox[0] && p[0] <= v.bbox[2] && p[1] >= v.bbox[1] && p[1] <= v.bbox[3]);
    return inside.sort((x, y) => size(x) - size(y))[0] || all.find(v => !v.bbox) || all[0] || null;
  };
  const dec = v => (v >= 1000 ? Math.round(v).toLocaleString() : v >= 100 ? v.toFixed(1) : v.toFixed(2)) + "′";
  function words_() {
    const v = viewAt(s.a), w = viewAt(s.b), f = v && !v.is_nts && host.ft(v);
    if (!f) {
      const [d] = tapeBetween(s.a, s.b, [1, 1]);
      return [el("strong", {}, rulerText(d, true) + " of paper"), el("div", { class: "warn" }, v && v.is_nts ? "This drawing isn't to scale" : "No scale on this sheet yet")];
    }
    const [d, h, up] = tapeBetween(s.a, s.b, f), out = [el("strong", { id: "tape-length" }, dec(d)), el("span", { class: "small" }, " (" + rulerText(d) + ")")];
    if (h > 0.005 && up > 0.005) out.push(el("div", { class: "small", id: "tape-parts" }, "↔ " + dec(h) + " · ↕ " + dec(up) + (v.scale_ratio_v ? " · slope " + (up / h * 100).toFixed(2) + "%" : "")));
    if (w && w.id !== v.id) out.push(el("div", { class: "small warn" }, "The two points are in different drawings"));
    if (v.proposed) out.push(el("div", { class: "small warn" }, "This scale isn't approved yet"));
    const c = host.compare && host.compare();
    if (c && s.done) out.push(el("div", { class: "small", id: "tape-compare" }, c.label + ": " + num(c.qty) + "′ (" + (Math.abs(d - c.qty) < 0.05 ? "the same" : dec(Math.abs(d - c.qty)) + (d > c.qty ? " less than you measured" : " more than you measured")) + ")"));
    return out;
  }
  function draw() {
    if (!root.isConnected) return;
    root.style.visibility = s.a ? "" : "hidden";
    if (!s.a) { tag.hidden = true; return; }
    const px = 1 / Math.max(1e-6, host.ppi()), b = s.b || s.a;
    for (const [n, w] of [[halo, 6], [line, 2.5]]) { n.setAttribute("x1", s.a[0]); n.setAttribute("y1", s.a[1]); n.setAttribute("x2", b[0]); n.setAttribute("y2", b[1]); n.setAttribute("stroke-width", w * px); }
    [s.a, b].forEach((p, i) => { dots[i].setAttribute("cx", p[0]); dots[i].setAttribute("cy", p[1]); dots[i].setAttribute("r", 5 * px); dots[i].setAttribute("stroke-width", 2 * px); });
    if (!s.b) { tag.hidden = true; return; }
    tag.replaceChildren(...words_());
    tag.hidden = false;
    // beside the end point (the cursor), on the side where there's room
    const box = host.panel.getBoundingClientRect(), d = dots[1].getBoundingClientRect(), x = d.left + d.width / 2 - box.left, y = d.top + d.height / 2 - box.top, W = tag.offsetWidth, H = tag.offsetHeight;
    tag.style.left = Math.max(4, Math.min(box.width - W - 4, x + 16 + W > box.width - 4 ? x - 16 - W : x + 16)) + "px";
    tag.style.top = Math.max(4, Math.min(box.height - H - 4, y + 18 + H > box.height - 4 ? y - 18 - H : y + 18)) + "px";
  }
  const spot = ev => {
    let p = host.toSheet(ev.clientX, ev.clientY);
    if (host.snap && !ev.altKey) p = host.snap(p, ev) || p;
    if (ev.shiftKey && s.a && !s.done) p = Math.abs(p[0] - s.a[0]) >= Math.abs(p[1] - s.a[1]) ? [p[0], s.a[1]] : [s.a[0], p[1]];      // straight across, or straight up
    return [Math.min(host.W, Math.max(0, p[0])), Math.min(host.H, Math.max(0, p[1]))];
  };
  const clear = () => { s.a = s.b = null; s.done = false; draw(); };

  // A click sets a point; a drag still moves the sheet, and two fingers still zoom it.
  const other = t => t.closest && t.closest("button, input, select, textarea, a, .ruler-panel, [data-ruler]");
  let press = null;
  const on = {
    pointerdown: ev => { press = ev.isPrimary && !(ev.button > 0) && !other(ev.target) ? { id: ev.pointerId, x: ev.clientX, y: ev.clientY } : { id: null }; },
    pointermove: ev => {
      if (press && press.id === ev.pointerId && Math.hypot(ev.clientX - press.x, ev.clientY - press.y) > 5) press.id = null;
      if (s.a && !s.done && ev.pointerType !== "touch" && !other(ev.target)) { s.b = spot(ev); draw(); }
    },
    pointerup: ev => {
      const was = press;
      press = null;
      if (!was || was.id !== ev.pointerId) return;
      const p = spot(ev);
      if (!s.a || s.done) { s.a = p; s.b = null; s.done = false; } else { s.b = p; s.done = true; }
      draw();
    },
    pointercancel: () => { press = null; },
  };
  for (const [k, fn] of Object.entries(on)) host.panel.addEventListener(k, fn, true);
  const esc = ev => { if (ev.key === "Escape" && s.a) { ev.preventDefault(); ev.stopPropagation(); clear(); } };
  window.addEventListener("keydown", esc, true);          // before the drawing viewer closes on it
  draw();
  return { draw, clear, get state() { return { a: s.a, b: s.b, done: s.done }; },
    remove: () => { root.remove(); tag.remove(); host.panel.classList.remove("taping"); for (const [k, fn] of Object.entries(on)) host.panel.removeEventListener(k, fn, true); window.removeEventListener("keydown", esc, true); } };
}
// Its button, where there's no row of tools (the drawing viewer, a sheet's page).
function tapeButton(id, show) {
  const b = el("button", { class: "button small", type: "button", id, "aria-pressed": "false", title: "Click a start point and an end point: it shows the real distance between them, sloped or not. Nothing is saved." }, "📏 Distance");
  b.set = on => { b.setAttribute("aria-pressed", String(on)); b.classList.toggle("active", on); };
  b.addEventListener("click", () => { const on = b.getAttribute("aria-pressed") !== "true"; b.set(on); show(on); });
  return b;
}
