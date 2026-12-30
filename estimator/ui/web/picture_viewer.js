/* A picture large on the screen, to look at closely: two fingers, a double tap, the wheel or + and -; a swipe goes to the next one.
 * Used by the Estimator (drawings, the marked-up maps and photos of a job) and by the Jobs app (the maps of a job, 2026-12-29). It brings its own
 * looks, as the Jobs app hasn't the Estimator's styles. */
"use strict";
(function () {
  const BOX = "position:fixed;inset:0;z-index:2147483000;background:rgba(15,23,42,.93);display:flex;flex-direction:column;align-items:center;justify-content:center;" +
    "padding:max(8px,env(safe-area-inset-top,0px)) 8px max(10px,env(safe-area-inset-bottom,0px));box-sizing:border-box";
  const FRAME = "flex:1 1 auto;min-height:0;width:100%;display:flex;align-items:center;justify-content:center;overflow:hidden;touch-action:none;user-select:none;-webkit-user-select:none";
  const IMG = "max-width:100%;max-height:100%;object-fit:contain;-webkit-touch-callout:none";
  const BAR = "display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:center;margin-top:12px;color:#fff";
  const PLAIN = "min-height:42px;padding:8px 14px;border-radius:8px;border:1px solid #475569;background:#1e293b;color:#fff;font:600 15px system-ui,sans-serif;cursor:pointer;width:auto;touch-action:manipulation";
  function el(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") e.className = v; else if (k === "style") e.style.cssText = v; else if (k === "onclick") e.addEventListener("click", v); else e.setAttribute(k, v);
    }
    if (tag === "button" && !document.querySelector('link[href*="app.css"]')) e.style.cssText = PLAIN;
    for (const c of kids) if (c !== null) e.append(c);
    return e;
  }

  // 2026-12-29 (the owner: + and − on a drawing "expand the size of the buttons that are on the top"): two quick taps on + are a double tap to an iPhone,
  // which then makes the whole page larger, buttons and all. While a drawing is open the page keeps its size, and only the drawing gets larger. It also
  // brings back a page that was enlarged already. Returns what lets go of it again.
  function holdPageSize(root) {
    const no = ev => ev.preventDefault(), meta = document.querySelector('meta[name="viewport"]'), was = meta && meta.content;
    root.style.touchAction = "manipulation";
    for (const k of ["gesturestart", "gesturechange"]) root.addEventListener(k, no, { passive: false });
    if (meta) meta.content = was.replace(/,?\s*maximum-scale=[\d.]+/, "") + ", maximum-scale=1";
    return () => { if (meta) meta.content = was; };
  }

  // urls: addresses, or functions that fetch one when it's looked at (plan sheets are big). names: what each one is.
  function showDrawingViewer(root, urls, start, names) {
    let i = start;
    urls = urls.slice();
    const img = el("img", { alt: "Your drawing or photo", draggable: "false", style: IMG });
    const count = el("span", {});
    // 2026-12-29 (the owner: the marked-up maps "available to pull up on the phone"): closer with two fingers, a double tap, the wheel or + and −;
    // one finger moves it then, and otherwise goes to the next picture
    const frame = el("div", { class: "dv-look", style: FRAME }, img), at = new Map();
    let z = 1, x = 0, y = 0, from = null, tapped = 0;
    const put = () => {
      const w = img.offsetWidth * (z - 1) / 2, h = img.offsetHeight * (z - 1) / 2;
      x = Math.max(-w, Math.min(w, x)); y = Math.max(-h, Math.min(h, y));
      img.style.transform = z === 1 ? "" : "translate(" + x + "px," + y + "px) scale(" + z + ")";
      frame.classList.toggle("near", z > 1);
    };
    const near = (to, cx, cy) => {                               // the spot under the fingers stays there
      const r = frame.getBoundingClientRect(), px = (cx === undefined ? 0 : cx - r.left - r.width / 2), py = (cy === undefined ? 0 : cy - r.top - r.height / 2);
      to = Math.max(1, Math.min(6, to));
      x = px - (px - x) * to / z; y = py - (py - y) * to / z; z = to; put();
    };
    const two = () => { const [a, b] = [...at.values()]; return { d: Math.hypot(a[0] - b[0], a[1] - b[1]) || 1, x: (a[0] + b[0]) / 2, y: (a[1] + b[1]) / 2 }; };
    frame.addEventListener("pointerdown", ev => {
      at.set(ev.pointerId, [ev.clientX, ev.clientY]);
      try { frame.setPointerCapture(ev.pointerId); } catch (e) { /* gone already */ }
      from = at.size === 2 ? { ...two(), z, two: true } : { x: ev.clientX, y: ev.clientY, px: x, py: y, beside: ev.target === frame, two: !!(from && from.two && at.size > 1) };
    });
    frame.addEventListener("pointermove", ev => {
      if (!at.has(ev.pointerId) || !from) return;
      at.set(ev.pointerId, [ev.clientX, ev.clientY]);
      if (at.size === 2 && from.d) { const n = two(); x += n.x - from.x; y += n.y - from.y; from.x = n.x; from.y = n.y; near(from.z * n.d / from.d, n.x, n.y); }
      else if (at.size === 1 && !from.two && z > 1) { x = from.px + ev.clientX - from.x; y = from.py + ev.clientY - from.y; put(); }
    });
    const up = ev => {
      if (!at.delete(ev.pointerId) || !from) return;
      if (at.size) { const [p] = [...at.values()]; from = { x: p[0], y: p[1], px: x, py: y, two: false, after: true }; return; }
      const dx = ev.clientX - from.x, dy = ev.clientY - from.y, was = from;
      from = null;
      if (was.two || was.after || ev.type === "pointercancel") return;
      if (Math.hypot(dx, dy) < 10) {
        if (Date.now() - tapped < 350) { tapped = 0; if (z > 1) { z = 1; x = y = 0; put(); } else near(2.5, ev.clientX, ev.clientY); return; }
        tapped = Date.now();
        if (was.beside && z === 1) close();              // beside the picture
      } else if (z === 1 && urls.length > 1 && Math.abs(dx) > 60 && Math.abs(dx) > 2 * Math.abs(dy)) step(dx < 0 ? 1 : -1);
    };
    frame.addEventListener("pointerup", up);
    frame.addEventListener("pointercancel", up);
    frame.addEventListener("wheel", ev => { ev.preventDefault(); near(z * (ev.deltaY < 0 ? 1.25 : 0.8), ev.clientX, ev.clientY); }, { passive: false });
    const show = () => {
      const at = i, say = t => { count.textContent = [urls.length > 1 ? (at + 1) + " of " + urls.length : "", (names || [])[at] || "", t || ""].filter(Boolean).join(" · "); };
      z = 1; x = y = 0; put();
      if (typeof urls[at] === "string") { img.style.visibility = ""; img.src = urls[at]; say(); return; }
      img.style.visibility = "hidden"; say("Opening…");
      urls[at]().then(u => { urls[at] = u; if (i === at) show(); }, () => { if (i === at) say("It couldn't be opened. Check the connection."); });
    };
    const close = () => { free(); box.remove(); document.removeEventListener("keydown", onKey); };
    const step = d => { i = (i + d + urls.length) % urls.length; show(); };
    const onKey = ev => { if (ev.key === "Escape") close(); else if (ev.key === "ArrowLeft") step(-1); else if (ev.key === "ArrowRight") step(1); };
    const box = el("div", { class: "drawing-viewer", id: "quick-drawing-viewer", style: BOX, role: "dialog", "aria-modal": "true", "aria-label": "Your drawing" },
      frame,
      el("div", { class: "bar", style: BAR },
        el("button", { type: "button", class: "button", id: "quick-drawing-out", "aria-label": "Smaller", onclick: () => near(z / 1.6) }, "−"),
        el("button", { type: "button", class: "button", id: "quick-drawing-in", "aria-label": "Bigger", onclick: () => near(z * 1.6) }, "+"),
        urls.length > 1 ? el("button", { type: "button", class: "button", onclick: () => step(-1) }, "‹ Previous") : null,
        count,
        urls.length > 1 ? el("button", { type: "button", class: "button", onclick: () => step(1) }, "Next ›") : null,
        el("button", { type: "button", class: "primary", id: "quick-drawing-close", onclick: close }, "Close")));
    box.addEventListener("click", ev => { if (ev.target === box) close(); });
    const free = holdPageSize(box);
    document.addEventListener("keydown", onKey);
    show();
    root.append(box);
  }

  window.showDrawingViewer = showDrawingViewer;
  window.holdPageSize = holdPageSize;
})();
