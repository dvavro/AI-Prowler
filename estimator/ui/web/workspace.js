/* The project workspace and the drawings by picture (2026-12-23, David: "when a user selects a project I want the app to go
 * to the project and stay on that same project ... the left side menu should show only the given project steps", and "in the
 * plans section we need thumbnails ... a way to see, select and view drawings").
 *
 * Loaded after the screen scripts, before tour.js.
 *
 * - Opening any page of a project (its page, plans, a sheet, Measure, symbols, the estimate, a quote, its job) turns the left
 *   menu into that project's steps. Quick estimate, Jobs board, Dashboard and All projects stay on top: they leave it.
 *   Price Book, Symbol Library, Agents, Settings and Help open without leaving it, with a way straight back.
 * - The server says which project a sheet, plan set, quote or job belongs to (GET /workspace/<kind>/<id>).
 * - Drawings: every sheet and every drawing the app made, as pictures grouped by trade, and one viewer that opens OVER the
 *   page: pick another drawing at its side, close it (or press Back) and you are where you were.
 * Routes: #/projects/<id>/plans   #/projects/<id>/symbols   #/projects/<id>/quotes
 */
"use strict";

// ------------------------------------------------------------------ which project
const WS = { info: null, token: 0, step: null, back: null, moreOpen: false };
const WS_KEY = "est_workspace";
const WS_OWN = ["project", "quick", "takeoff", "quantities", "plan_estimate", "estimate", "project_plans", "project_symbols", "project_quotes"];
const WS_ASK = { plan_set: "plan_set", symbol_review: "plan_set", sheet: "sheet", bid: "bid", job: "job", revision: "revision" };
const WS_TOOLS = ["price_book", "symbol_library", "agents", "settings", "help"];      // the company's: they don't leave the project
const WS_STEP = { project: "home", quick: "home", job: "home", project_plans: "plans", plan_set: "plans", sheet: "plans",
  takeoff: "measure", quantities: "quantities", plan_estimate: "trades", project_symbols: "symbols", symbol_review: "symbols",
  estimate: "estimate", project_quotes: "quotes", bid: "quotes", revision: "reports", reports: "reports" };

function projectNow() { return WS.info; }

// Called by route() on every page change.
function workspaceRoute(want) {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  WS.step = WS_STEP[want.page || want.screen] || null;
  const token = ++WS.token;
  if (WS_OWN.includes(want.page)) workspaceSet("estimate", want.arg, token);
  else if (WS_ASK[want.page]) workspaceSet(WS_ASK[want.page], want.arg, token);
  else if (want.screen === "reports" && +q.get("estimate")) workspaceSet("estimate", +q.get("estimate"), token);
  else if (WS_TOOLS.includes(want.screen)) {
    WS.step = null;
    let kept = null;
    try { kept = JSON.parse(sessionStorage.getItem(WS_KEY) || "null"); } catch (e) { /* private mode */ }
    if (!WS.info && kept && kept.id) { WS.back = kept.back; workspaceSet("estimate", kept.id, token); }      // the page was reloaded
  } else workspaceLeave();
  if (WS.step) WS.back = location.hash;
  workspaceKeep();
  workspaceDraw();
}

function workspaceKeep() {
  try {
    if (WS.info) sessionStorage.setItem(WS_KEY, JSON.stringify({ id: WS.info.id, back: WS.back }));
    else if (!WS_TOOLS.includes(state.screen)) sessionStorage.removeItem(WS_KEY);
  } catch (e) { /* private mode */ }
}

function workspaceLeave() {
  if (!WS.info) return;
  WS.info = null; WS.back = null;
  buildNav();
}

async function workspaceSet(kind, id, token) {
  if (kind === "estimate" && WS.info && WS.info.id === id && !WS.info.loading) return;     // the same project: nothing to ask
  if (kind === "estimate") { WS.info = { id, title: "Project", loading: true }; buildNav(); }
  let r;
  try { r = await api("GET", "/workspace/" + kind + "/" + id); } catch (e) { return; }
  if (token !== WS.token) return;                                              // the person moved on meanwhile
  if (!r.project) { workspaceLeave(); workspaceDraw(); return; }
  workspaceInfo(r);
}

function workspaceInfo(r) {
  const next = { ...r.project, counts: r.counts, job_id: r.job_id, service_job: !!r.service_job };
  if (JSON.stringify(next) === JSON.stringify(WS.info)) return;
  WS.info = next;
  workspaceKeep();
  buildNav();
  workspaceDraw();
}

// Something was approved, priced or read: the numbers beside the steps follow (at most once a burst).
let wsTimer = null;
window.addEventListener("estimator:changed", ev => {
  const id = ev.detail && ev.detail.estimate_id;
  if (!WS.info || (id && String(id) !== String(WS.info.id))) return;
  clearTimeout(wsTimer);
  wsTimer = setTimeout(async () => {
    if (!WS.info || !state.me) return;
    const mine = WS.info.id;
    try { const r = await api("GET", "/workspace/estimate/" + mine); if (WS.info && WS.info.id === mine && r.project) workspaceInfo(r); }
    catch (e) { /* the next change tries again */ }
  }, 900);
});

// ------------------------------------------------------------------ the left menu inside a project
function workspaceSteps() {
  const p = WS.info, c = p.counts || {}, at = "#/projects/" + p.id;
  const plans = c.plan_sets === undefined || c.plan_sets > 0;
  const paper = !p.service_job || c.plan_sets > 0;             // a service job (pressure washing, windows) has no plans to measure (2026-12-28)
  return [
    { step: "home", screen: "projects", icon: "🏗", label: "Project home", href: at },
    { step: "plans", screen: "plans", icon: "📐", label: "Plans & drawings", href: at + "/plans", n: c.sheets, show: paper },
    { step: "trades", screen: "takeoffs", icon: "🧱", label: "Trade by trade", href: "#/plan-estimate/" + p.id, show: plans,
      title: "Estimate from the plans, one trade at a time: its sheets, measure, approve, price" },
    { step: "measure", screen: "takeoffs", icon: "📏", label: "Measure", href: "#/takeoffs/" + p.id, todo: c.to_approve, todoWord: "to approve", show: paper },
    { step: "quantities", screen: "takeoffs", icon: "🔢", label: "Plan quantities", href: "#/quantities/" + p.id, show: plans },
    { step: "symbols", screen: "reviews", icon: "✅", label: "Plan symbol check", href: at + "/symbols", show: plans, todo: c.symbols_to_check, todoWord: "to check" },
    { step: "estimate", screen: "estimates", icon: "🧮", label: "Estimate", href: "#/estimates/" + p.id },
    { step: "quotes", screen: "bids", icon: "📨", label: "Quotes", href: at + "/quotes", n: c.bids },
    { step: "reports", screen: "reports", icon: "📊", label: "Reports", href: "#/reports?tab=takeoff&estimate=" + p.id },
  ].filter(s => s.show !== false && canOpen(s.screen));
}

// The step that stands for a menu screen (a tour or a link that points at that screen finds it).
const MAIN_STEPS = { plans: "plans", measure: "takeoffs", symbols: "reviews", estimate: "estimates", quotes: "bids", reports: "reports" };

// Fills the menu and says so, or returns false when no project is open (the full menu is drawn then).
function workspaceNav(nav) {
  if (!WS.info || !state.me) return false;
  const p = WS.info, menu = id => state.me.menu.find(s => s.id === id);
  const link = (s, label) => el("a", { href: "#/" + s.id, "data-screen": s.id, title: label || s.label },
    el("span", { "aria-hidden": "true" }, s.icon), label || s.label);
  nav.append(...["quick", "jobs", "dashboard", "projects"].map(menu).filter(Boolean).map(s => link(s, s.id === "projects" ? "All projects" : null)));
  nav.append(el("div", { class: "nav-project", id: "nav-project" },
    el("div", { class: "nav-project-name" }, el("strong", { id: "nav-project-title", title: p.title }, p.title),
      el("a", { href: "#/projects", id: "nav-project-close", title: "Close this project and see all projects", "aria-label": "Close this project" }, "✕")),
    p.status ? el("span", { class: "status" }, words(p.status)) : null,
    canOpen("plans") && (p.counts || {}).sheets ? navLook(p.id) : null));
  for (const s of workspaceSteps()) {
    nav.append(el("a", { href: s.href, "data-screen": MAIN_STEPS[s.step], "data-step": s.step, class: "nav-step", title: s.title || s.label },
      el("span", { "aria-hidden": "true" }, s.icon), el("span", { class: "nav-label" }, s.label),
      s.todo ? el("span", { class: "nav-todo", title: s.todo + " " + s.todoWord }, s.todo) : s.n ? el("span", { class: "nav-n" }, s.n) : null));
  }
  const tools = ["price_book", "symbol_library", "agents", "settings"].map(menu).filter(Boolean);
  if (tools.length) {
    const more = el("details", { class: "nav-more", id: "nav-more", open: WS.moreOpen || tools.some(s => s.id === state.screen) },
      el("summary", {}, "Company tools"), tools.map(s => link(s)));
    more.addEventListener("toggle", () => { WS.moreOpen = more.open; });
    nav.append(more);
  }
  if (menu("help")) nav.append(link(menu("help")));
  return true;
}

function navLook(eid) {
  const b = el("button", { class: "button small", type: "button", id: "nav-look", title: "Look at any sheet or drawing without leaving this page" }, "🔍 Look at a drawing");
  b.addEventListener("click", () => { $("nav").classList.remove("open"); openDrawings(eid, {}); });
  return b;
}

// Which entry is lit, and the bar over the page: on a phone (the menu is hidden there) and on a company page.
function workspaceDraw() {
  const nav = $("nav");
  for (const a of nav.querySelectorAll("a[data-screen], a[data-step]")) {
    a.classList.toggle("active", a.dataset.step ? a.dataset.step === WS.step : !(WS.info && WS.step) && a.dataset.screen === state.screen);
  }
  const old = $("project-bar");
  if (old) old.remove();
  if (!WS.info) return;
  const away = !WS.step, s = away ? null : workspaceSteps().find(x => x.step === WS.step);
  $("main").prepend(el("div", { class: "project-bar" + (away ? " away" : ""), id: "project-bar" },
    away ? el("a", { class: "button", id: "project-back", href: WS.back || "#/projects/" + WS.info.id }, "← Back to " + WS.info.title)
      : el("span", { class: "project-bar-name" }, el("a", { href: "#/projects/" + WS.info.id }, "📁 " + WS.info.title), s ? " · " + s.label : ""),
    el("a", { class: "small", href: "#/projects" }, "✕ Close project")));
}

// ------------------------------------------------------------------ a drawing's name (2026-12-23, David: "rename the drawing to the
// title_sheetnum for example ... a way to manually rename by click and type")
function sheetLabel(s) { return s.title && s.sheet_no ? s.title + "_" + s.sheet_no : s.title || s.sheet_no || "Page " + s.page_no; }
function sheetNamed(s) { return !!(s.title && s.sheet_no); }

async function renameSheets(eid, changes, waiting) {
  // the person typed or ticked them: that was the yes. Doing it twice changes nothing more, so a dropped connection is tried again.
  await api("POST", "/estimates/" + eid + "/rename-sheets", { changes, confirm: true }, { again: true, waiting });
}

// Two sheets with one number (2026-12-23, David): " c-101 " and "C-101" are the same one.
function numberKey(no) { return String(no || "").toUpperCase().replace(/\s+/g, ""); }
function sameNumber(items) {                               // [[sheet, sheet], ...]; sheets replaced by a newer file don't count
  const by = new Map();
  for (const x of items) { const k = x.sheet && !x.old ? numberKey(x.raw.sheet_no) : ""; if (k) by.set(k, (by.get(k) || []).concat(x)); }
  return [...by.values()].filter(g => g.length > 1);
}

// The name turns into two boxes where it stands: Enter saves, Esc leaves it.
function renameHere(eid, x, at, done) {
  const s = x.raw, title = el("input", { class: "rn-title", maxlength: 200, value: s.title || "", placeholder: "Title", "aria-label": "Title" });
  const no = el("input", { class: "rn-no", maxlength: 20, value: s.sheet_no || "", placeholder: "Sheet no.", "aria-label": "Sheet number" });
  const say = el("span", { class: "small error" });
  const form = el("form", { class: "rn" }, title, no, el("button", { class: "button small primary", type: "submit", title: "Save (Enter)" }, "✓"),
    el("button", { class: "button small rn-cancel", type: "button", title: "Leave it (Esc)" }, "✕"), say);
  no.addEventListener("input", () => {
    const k = numberKey(no.value), twin = k && (x.peers || []).filter(o => o !== x && o.sheet && !o.old && numberKey(o.raw.sheet_no) === k);
    say.textContent = twin && twin.length ? "⚠ " + no.value.trim() + " is also on " + twin.map(o => o.name + " (" + o.from + ")").join(", ") : "";
  });
  const back = () => { if (form.isConnected) form.replaceWith(at); };
  form.querySelector(".rn-cancel").addEventListener("click", back);
  form.addEventListener("keydown", e => { if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); back(); } else e.stopPropagation(); });
  form.addEventListener("submit", async e => {
    e.preventDefault();
    const t = title.value.trim(), n = no.value.trim();
    if (t === (s.title || "") && n === (s.sheet_no || "")) { back(); return; }
    try { await renameSheets(eid, [{ sheet_id: s.id, title: t, sheet_no: n }]); } catch (err) { say.textContent = err.message; return; }
    s.title = t || null; s.sheet_no = n || null;
    x.name = sheetLabel(s);
    back();
    done(x);
    toast("Renamed: " + x.name);
  });
  at.replaceWith(form);
  title.focus(); title.select();
}

// 🏷 Name the sheets: read every title block on this PC (no AI), show what was read, and rename the ticked ones. The AI looks only at
// the ones the PC isn't sure of, and only when asked.
function nameButton(eid, box) {
  const b = el("button", { class: "button", type: "button", id: "names-start", title: "Reads the sheet number and title in each title block" }, "🏷 Name the sheets");
  b.addEventListener("click", async () => {
    b.disabled = true;
    try { await nameSheets(eid, box); } catch (e) { box.replaceChildren(errorBox(e)); }
    b.disabled = false;
  });
  return b;
}

async function nameSheets(eid, box) {
  const every = (await drawingsLoad(eid)).filter(x => x.sheet && !x.old), items = every.filter(x => !sheetNamed(x.raw));
  if (!items.length) { box.replaceChildren(el("p", { class: "note", id: "names-none" }, "Every sheet has its number and title already. Click a name to change it.")); return; }
  const others = every.filter(x => sheetNamed(x.raw));       // named already: their numbers count too
  const rows = items.map(x => ({ x, got: null, tick: null, person: false }));
  const bar = el("progress", { max: rows.length, value: 0 }), head = el("strong", { id: "names-title" }, "");
  const list = el("tbody", {}), acts = el("div", { class: "row", id: "names-acts" }), dups = el("div", { id: "names-dups" }), msg = el("div", { id: "names-message", role: "status" });
  box.replaceChildren(el("div", { class: "card section", id: "names-box" }, el("div", { class: "row" }, head), bar,
    el("p", { class: "muted small" }, "Read from each sheet's title block on this AI-Prowler, without AI. Nothing is renamed until you press the button; you can correct any of them first."),
    dups, el("table", { class: "list", id: "names-list" }, el("thead", {}, el("tr", {}, ["", "Sheet", "Title", "Sheet no.", ""].map(h => el("th", {}, h)))), list), msg, acts));
  let stop = false, reading = true, go_ = null, aiBtn = null;
  const ticked = () => rows.filter(r => r.tick && r.tick.checked && (r.title.value.trim() || r.no.value.trim()));
  const number = r => (r.no ? r.no.value : "");
  const name = r => (r.title.value.trim() || "no title") + " (" + (r.x.from || r.x.name) + ")";
  // 2026-12-23 (David: "check for duplicate sheet numbers and alert"): against what stands in the boxes now, and the sheets named before.
  const same = r => {
    const k = numberKey(number(r));
    return !k ? [] : rows.filter(o => o !== r && o.no && numberKey(number(o)) === k).map(name).concat(others.filter(x => numberKey(x.raw.sheet_no) === k).map(x => x.name + " (" + x.from + ")"));
  };
  const okay = r => !!(r.got && (r.got.sure || (r.person && r.tick.checked)));      // read for sure, or looked at and ticked by the person
  const unsure = () => rows.filter(r => r.got && !okay(r) && r.got.how !== "ai");
  const mark = () => {                                       // the word beside each row, and the counts: after every tick and letter
    const twins = new Map();
    for (const r of rows) {
      if (!r.tr) continue;
      const g = r.got, twin = same(r), ok = okay(r) && !twin.length;
      if (twin.length) twins.set(numberKey(number(r)), number(r).trim());
      r.say.textContent = twin.length ? "⚠ number " + number(r).trim() + " is also on " + twin.join(", ") : g.error && !okay(r) ? "⚠ " + g.error : g.sure && !r.person ? (g.how === "ai" ? "🤖 read by the AI" : "✅")
        : okay(r) ? "✅ checked by you" : "⚠ please check" + (g.why ? ": " + g.why : "") + ". Tick it when it's right.";
      r.tr.dataset.sure = ok ? "1" : "0";
    }
    dups.replaceChildren(...(twins.size ? [el("p", { class: "note warn", id: "names-dup-note" }, "⚠ The same sheet number is on more than one sheet: " + [...twins.values()].join(", ") + ". Please check them.")] : []));
    if (reading) return;
    const sure = rows.filter(r => r.got && r.got.sure && !r.person).length, seen = rows.filter(r => okay(r) && !(r.got.sure && !r.person)).length;
    head.textContent = sure + " of " + rows.length + " read for sure" + (seen ? ", " + seen + " checked by you" : "") + (sure + seen < rows.length || twins.size ? "; please check the rest" : "");
    if (go_) { go_.textContent = "🏷 Rename the " + ticked().length + " ticked"; go_.disabled = !ticked().length; }
    if (aiBtn) { const n = unsure().length; aiBtn.hidden = !n; aiBtn.textContent = "🤖 Ask the AI about " + (n === 1 ? "the 1" : "these " + n) + " (uses AI credits)"; }
  };
  const draw = r => {
    const g = r.got;
    r.person = false;
    r.tick = el("input", { type: "checkbox", checked: !!(g && g.sure), "aria-label": "Rename " + r.x.name });
    r.title = el("input", { class: "rn-title", maxlength: 200, value: (g && g.title) || r.x.raw.title || "", "aria-label": "Title" });
    r.no = el("input", { class: "rn-no", maxlength: 20, value: (g && g.sheet_no) || r.x.raw.sheet_no || "", "aria-label": "Sheet number" });
    for (const i of [r.title, r.no]) i.addEventListener("input", () => { r.person = true; r.tick.checked = !!(r.title.value.trim() || r.no.value.trim()); mark(); });
    r.tick.addEventListener("change", () => { if (!(g && g.sure)) r.person = r.tick.checked; mark(); });
    r.say = el("td", { class: "small names-say" });
    const look = el("button", { class: "button small", type: "button", title: "Look at this sheet" }, "🔍");
    look.addEventListener("click", () => openDrawings(eid, { key: r.x.key }));
    const tr = el("tr", { "data-sheet": r.x.sheet }, el("td", {}, r.tick), el("td", {}, look, " ", el("span", { class: "small muted" }, r.x.from || r.x.name)),
      el("td", { class: "names-title" }, r.title), el("td", {}, r.no), r.say);
    if (r.tr) r.tr.replaceWith(tr); else list.append(tr);
    r.tr = tr;
    mark();
  };
  const run = async (which, ai, say) => {
    let n = 0;
    reading = true;
    msg.replaceChildren();
    bar.hidden = false; bar.max = which.length; bar.value = 0; stop = false;
    const cancel = el("button", { class: "button", type: "button", id: "names-stop" }, "Stop");
    cancel.addEventListener("click", () => { stop = true; });
    acts.replaceChildren(cancel);
    const queue = [...which];
    const worker = async () => {
      while (queue.length && !stop && box.isConnected) {
        const r = queue.shift();
        try { r.got = await api("POST", "/sheets/" + r.x.sheet + "/read-name", ai ? { ai: true } : {}); }
        catch (e) { r.got = { error: e.message, sure: false }; if (e.status === 401 || ai) stop = true; }
        draw(r);
        n++; bar.value = n; head.textContent = say + " " + n + " of " + which.length + "…";
      }
    };
    head.textContent = say + " 0 of " + which.length + "…";
    await Promise.all((ai ? [1] : [1, 2]).map(worker));       // two at a time; the AI one by one, so a refusal stops it at once
    for (const r of rows) if (r.tr && !r.person && same(r).length) r.tick.checked = false;      // the same number twice: a person looks first
    bar.hidden = true;
    reading = false;
    finish();
  };
  const save = async () => {
    const changes = ticked().map(r => {
      const t = r.title.value.trim(), n = r.no.value.trim(), g = r.got || {};
      const ch = { sheet_id: r.x.sheet, title: t, sheet_no: n };
      if (g.discipline && r.x.raw.discipline === "other" && g.discipline !== "other") ch.discipline = g.discipline;
      return ch;
    });
    go_.disabled = true;
    msg.replaceChildren();
    try { await renameSheets(eid, changes, () => msg.replaceChildren(el("p", { class: "muted" }, "The connection to AI-Prowler dropped; trying again…"))); }
    catch (e) { msg.replaceChildren(errorBox(e)); mark(); return; }
    toast(changes.length + " sheet" + (changes.length === 1 ? "" : "s") + " renamed.");
    box.replaceChildren();
    const g = $("drawing-gallery");
    if (g && g.redo) g.redo();
  };
  const finish = () => {
    go_ = el("button", { class: "primary", type: "button", id: "names-apply" }, "");
    go_.addEventListener("click", () => {
      const twice = [...new Set(ticked().filter(r => same(r).length).map(r => number(r).trim()))];
      if (!twice.length) { save(); return; }
      const yes = el("button", { class: "button", type: "button", id: "names-dup-yes" }, "Rename anyway"), back = el("button", { class: "primary", type: "button", id: "names-dup-back" }, "Go back and check");
      yes.addEventListener("click", save);
      back.addEventListener("click", () => { msg.replaceChildren(); const r = rows.find(z => same(z).length); if (r) r.no.focus(); });
      msg.replaceChildren(el("div", { class: "note warn" }, el("p", {}, "Sheet number " + twice.join(", ") + (twice.length > 1 ? " are each" : " is") + " on more than one sheet. Two sheets of one set usually don't share a number."), el("div", { class: "row" }, back, yes)));
    });
    aiBtn = el("button", { class: "button", type: "button", id: "names-ai", title: "Shows the AI the right edge and the corner of each of these sheets" }, "");
    aiBtn.addEventListener("click", () => run(unsure(), true, "The AI is looking at sheet"));
    const no = el("button", { class: "button", type: "button", id: "names-cancel" }, "Cancel");
    no.addEventListener("click", () => box.replaceChildren());
    acts.replaceChildren(go_, aiBtn, no);
    mark();
  };
  await run(rows, false, "Reading title block");
}

// 📏 Read the scales printed on the sheets that need one (same day, David: a profile's horizontal and vertical can differ). On this PC,
// no AI. Each sheet's scales are listed with the drawing they belong to; the ticked sheets get them.
function scaleButton(eid, box) {
  const b = el("button", { class: "button", type: "button", id: "scales-start", title: "Lists every sheet with its scale, and finds the scale printed on the ones that have none yet" }, "📏 Read the scales");
  b.addEventListener("click", async () => {
    b.disabled = true;
    try { await readScales(eid, box); } catch (e) { box.replaceChildren(errorBox(e)); }
    b.disabled = false;
  });
  return b;
}

// 🤖 The AI looks again at what this PC wasn't sure of (2026-12-23, David: "an AI calibrate default for drawings that have Errors"): on unless
// switched off; this browser remembers. Only the drawings with a warning are shown to it.
const AI_SCALES_STORE = "est_ai_scales";
let AI_SCALES = null;                               // this page's own answer, where the browser keeps nothing
function aiScalesOn() { if (AI_SCALES !== null) return AI_SCALES; try { return localStorage.getItem(AI_SCALES_STORE) !== "0"; } catch (e) { return true; } }
function aiScalesTick() {
  const t = el("input", { type: "checkbox", id: "scales-ai", checked: aiScalesOn() });
  t.addEventListener("change", () => { AI_SCALES = t.checked; try { localStorage.setItem(AI_SCALES_STORE, t.checked ? "1" : "0"); } catch (e) { /* storage off: this time only */ } });
  return el("label", { class: "small", title: "Only the drawings with a warning, one AI call each (a sheet with no scale found: one call). Uses your AI credits, within your AI budget. Everything else is read on this AI-Prowler for free." },
    t, " 🤖 Let the AI check the ones with a warning (uses AI credits)");
}
const scaleMark = v => v.fixed ? " 🔧 corrected" : v.sure ? (v.ai ? " 🤖" : "") : " ⚠";

// What was read on a sheet and isn't approved yet, so opening the drawing shows it (2026-12-23, David: "how do I approve right there the
// scale is good"), and the list of what was read, so nobody has to read the scales twice (David: "I have had to read the scales 3 times so
// far"). This browser keeps both, also when it's closed, for the person signed in; a sheet's part goes once it's approved.
const SCALES_STORE = "est_scales_read";
let SCALES_BOOK = null;
function scalesBook() {
  const me = state.me || {}, who = [me.company_id, me.user_id || me.id || me.email || me.name].join("|");
  if (!SCALES_BOOK || SCALES_BOOK.who !== who) {
    let kept = null;
    try { kept = JSON.parse(localStorage.getItem(SCALES_STORE) || "null"); } catch (e) { kept = null; }
    SCALES_BOOK = { who, found: {}, lists: {} };
    if (kept && kept.who === who) {
      SCALES_BOOK.found = kept.found || {};
      for (const [eid, rows] of Object.entries(kept.lists || {})) SCALES_BOOK.lists[eid] = { eid: Number(eid), rows, hidden: (kept.hidden || []).includes(eid), reading: false, ui: null };
    }
  }
  return SCALES_BOOK;
}
function scalesSave() {
  const b = scalesBook(), lists = Object.entries(b.lists);
  try { localStorage.setItem(SCALES_STORE, JSON.stringify({ who: b.who, found: b.found, hidden: lists.filter(l => l[1].hidden).map(l => l[0]),
    lists: Object.fromEntries(lists.map(([k, L]) => [k, L.rows.map(r => ({ ...r, busy: undefined }))])) })); } catch (e) { /* storage off or full: this page only */ }
}
function scalesKeep(sheet, got) {
  const f = scalesBook().found;
  if (got && (got.views.length || got.ai_views)) f[sheet] = { views: got.views, ai_views: got.ai_views || null, drawings: got.drawings, sure: got.sure, again: !!got.again }; else delete f[sheet];
  scalesSave();
}
function scalesRow(sheet, change) {                          // the sheet's line in the list, if there is one
  for (const L of Object.values(scalesBook().lists)) for (const r of L.rows) if (r.sheet === sheet) { change(r); scalesDraw(L, r); scalesTop(L); }
  scalesSave();
}
async function scalesApprove(sheet, got) {
  const ai = got.ai_views && !got.again;
  const r = await api("POST", "/sheets/" + sheet + (ai ? "/apply-views" : "/use-scales"), { views: ai ? got.ai_views : got.views, confirm: true, ...(got.again ? { replace_whole: true } : {}) });
  scalesKeep(sheet, null);
  let now = null;
  try { now = (await api("GET", "/sheets/" + sheet)).viewports; } catch (e) { now = null; }      // approved all the same
  scalesRow(sheet, o => scalesNow(o, now || (got.views || []).map(v => ({ label: v.title, scale_note: v.scale, scale_ratio: v.scale_ratio, scale_ratio_v: v.scale_ratio_v, is_nts: !!v.is_nts, measurable: !v.is_nts, drawn_by: "x" }))));
  return r;
}
// What a sheet has now: every drawing's scale. set: nothing left to do; part: some of its drawings still have none.
function scalesNow(r, now) {
  const left = now.filter(w => !w.measurable && !w.is_nts).length;
  Object.assign(r, { now, left, set: r.cad || (now.length > 0 && !left), part: !r.cad && left > 0 && now.some(w => w.measurable || w.drawn_by), again: false, why: "" });
  if (r.set || r.part) { r.tick = false; r.person = false; }
}
// The found drawings as views, to draw their boxes and give the ruler their scale before they're saved.
function scalesProposed(got) {
  const list = got.ai_views ? got.ai_views.filter(v => v.is_drawing).map(d => got.views.find(v => v.title === d.title && String(v.bbox) === String(d.bbox)) || { title: d.title, bbox: d.bbox }) : got.views;
  return list.map((v, i) => ({ id: "found-" + i, label: v.title || (list.length > 1 ? "Drawing " + (i + 1) : "The whole sheet"), bbox: v.bbox, scale_note: v.scale || null, scale_ratio: v.scale_ratio || null, scale_ratio_v: v.scale_ratio_v || null,
    is_nts: !!v.is_nts, measurable: !!v.scale_ratio && !v.is_nts, proposed: true, sure: !!v.sure, why: v.why || "" }));
}
async function scalesRead(sheet, say, again) {                     // this PC first; the AI only when it isn't sure and the person left it on
  let got = await api("POST", "/sheets/" + sheet + "/read-scales", {}), note = "";
  if (!got.sure && aiScalesOn()) {
    say("🤖 The AI is checking what this AI-Prowler isn't sure of…");
    try { got = await api("POST", "/sheets/" + sheet + "/read-scales", { ai: true }); } catch (e) { if (e.status === 401) throw e; note = "The AI didn't check it: " + e.message; }
  }
  scalesRow(sheet, r => {
    if (!again) { if (!r.set) { r.person = false; scalesTake(r, got, got.how === "ai"); } return; }
    r.person = false;                                         // it has a scale: what's read now is only offered beside it
    scalesTake(r, { ...got, ai_views: null }, got.how === "ai");
    r.again = got.views.length > 0; r.tick = false; r.why = r.again ? "" : "No other scale was found printed on it.";
  });
  scalesKeep(sheet, again ? (got.views.length ? { ...got, ai_views: null, again: true } : null) : got);
  return note;
}

// The drawings the AI found on a sheet where no scale could be read, one line each; none: a page of notes.
function aiFound(got) {
  return got.drawings ? got.ai_views.filter(v => v.is_drawing).map(v => el("li", {}, v.title + ": ", v.scale ? el("strong", {}, v.scale) : "no scale printed, so it gets a box to calibrate"))
    : [el("li", {}, "no drawings to measure (notes or schedules): it's marked not to scale")];
}

// The list: what was read on each sheet, to approve one by one or all together (2026-12-23, David: "an approve button after the read scales
// listing so the user can just approve them all or one by one without opening the view"). It belongs to the project, not to the page: a page
// drawn again shows it again, and the reading goes on while the person looks at something else.
function scalesTake(r, got, ai) {
  Object.assign(r, { views: got.views, sure: got.sure, read: true, why: "", ai: !!ai, found: got.ai_views ? { ai_views: got.ai_views, drawings: got.drawings } : null });
  if (!r.person) r.tick = r.found ? !r.found.drawings : !!r.views.length && r.views.every(v => v.sure);
}
const scalesReady = r => (r.again || (!r.set && !r.part)) && (r.views.length > 0 || !!r.found);
const scalesTodo = r => !r.set && !r.part && !r.read;      // still to be read
const scalesTicked = L => L.rows.filter(r => r.tick && scalesReady(r));

function scalesMatch(L, all) {                               // the list against the sheets as they are now
  // every sheet is on it, approved or not (2026-12-23, David: "the list should not skip a file that has been approved for scale")
  L.rows = all.filter(x => x.sheet && !x.old).map((x, i) => {
    const r = L.rows.find(o => o.sheet === x.sheet) || { sheet: x.sheet, views: [], why: "", sure: false, read: false, found: null, tick: false };
    const { again, why, tick, person } = r;
    Object.assign(r, { key: x.key, name: x.name, pos: i, cad: x.raw.units !== "paper_in" });
    scalesNow(r, x.raw.scales || []);
    r.why = why;
    if (again && r.set) r.again = true;
    if (scalesReady(r)) Object.assign(r, { tick, person });
    return r;
  });
}

async function readScales(eid, box, afresh) {
  const all = await drawingsLoad(eid), lists = scalesBook().lists;
  let L = lists[eid];
  if (!L) L = lists[eid] = { eid, rows: [], reading: false, ui: null };
  L.hidden = false;
  if (!L.reading) {
    if (afresh) for (const r of L.rows) if (!r.set && !r.part) { r.read = false; r.person = false; }      // what's there stays in sight until it's read again
    scalesMatch(L, all);
  }
  if (L.reading) { scalesShow(L, box); scalesSave(); return; }
  scalesShow(L, box);
  scalesSave();
  const todo = L.rows.filter(scalesTodo);                     // what was read before isn't read again, nor what's approved
  if (todo.length) await scalesRun(L, todo);
}

// The page was drawn again, or opened later: the list is there as it was.
function scalesResume(eid, box) {
  const L = scalesBook().lists[eid];
  if (!L || L.hidden || !L.rows.length || !canName()) return;
  scalesShow(L, box);
  if (L.back) { const r = L.rows.find(o => o.sheet === L.back); L.back = null; setTimeout(() => scalesSpot(r), 60); }
  drawingsLoad(eid).then(all => {
    if (L.reading || L.busy || L.rows.some(r => r.busy)) return;
    scalesMatch(L, all);
    if (L.ui && L.ui.box === box) scalesShow(L, box);
    scalesSave();
  }).catch(() => { /* as it was kept */ });
}
function scalesSpot(r) {                                     // the line of the sheet just looked at, in sight and marked for a moment
  if (!r || !r.tr || !r.tr.isConnected) return;
  r.tr.scrollIntoView({ block: "center" });
  r.tr.classList.add("just-seen");
  setTimeout(() => r.tr && r.tr.classList.remove("just-seen"), 2500);
}

async function scalesRun(L, todo) {
  L.reading = true; L.stop = false; L.note = "";
  let n = 0;
  const step = (text, value, max) => { L.at = { text, value, max }; scalesTop(L); };
  step("Reading 0 of " + todo.length + "…", 0, todo.length);
  const queue = [...todo];
  const worker = async () => {
    while (queue.length && !L.stop) {
      const r = queue.shift();
      if (!scalesTodo(r)) { n++; continue; }                   // approved, or read in its drawing, meanwhile
      try {
        const got = await api("POST", "/sheets/" + r.sheet + "/read-scales", {});
        if (!r.set && !r.part) { scalesTake(r, got); scalesKeep(r.sheet, got); }
      } catch (e) { r.why = "⚠ " + e.message; if (e.status === 401) L.stop = true; }
      scalesDraw(L, r);
      n++;
      step("Reading " + n + " of " + todo.length + "…", n, todo.length);
      scalesSave();
    }
  };
  await Promise.all([1, 2].map(worker));
  const odd = todo.filter(r => r.read && !r.set && !r.part && !r.sure && !r.person && !r.ai);      // not one the person ticked already
  for (const [i, r] of (aiScalesOn() ? odd : []).entries()) {        // one by one, so a refusal (AI off, budget reached) stops it at once
    if (L.stop || !aiScalesOn()) break;
    if (r.set || r.busy || r.person) continue;
    step("🤖 The AI is checking " + (i + 1) + " of " + odd.length + " (" + r.name + ")…", i, odd.length);
    try {
      const got = await api("POST", "/sheets/" + r.sheet + "/read-scales", { ai: true });
      if (r.set || r.busy) continue;                         // approved meanwhile
      scalesTake(r, got, true);
      scalesKeep(r.sheet, got);
      scalesDraw(L, r);
    } catch (e) { L.note = "The AI didn't check the rest: " + e.message + " What this AI-Prowler read itself stands."; break; }
  }
  L.reading = false; L.at = null;
  scalesTop(L);
  scalesSave();
}

function scalesShow(L, box) {
  const ui = L.ui = { box, bar: el("progress", { max: 1, value: 0 }), head: el("strong", { id: "scales-title" }, ""), list: el("tbody", {}), acts: el("div", { class: "row", id: "scales-acts" }), note: el("div", { id: "scales-ai-say", role: "status" }),
    every: el("input", { type: "checkbox", id: "scales-every", "aria-label": "Tick them all", title: "Tick every one that needs approving" }) };
  ui.every.addEventListener("change", () => { for (const r of L.rows) if (scalesReady(r) && !(r.again && ui.every.checked)) { r.tick = ui.every.checked; r.person = r.tick; scalesDraw(L, r); } scalesTop(L); scalesSave(); });
  box.replaceChildren(el("div", { class: "card section", id: "scales-box" },
    el("div", { class: "scales-top" }, el("div", { class: "row" }, ui.head), ui.bar, ui.acts),
    el("p", { class: "muted small" }, "Every sheet of the project, with the scale it has or still needs. Nothing changes until you approve. Press ✅ Approve on a line, or approve all the ticked ones together. 🔍 opens the drawing with its boxes and the ruler; closing it brings you back here. ↔ is across, ↕ is up and down (profiles stretch the heights). This list is kept, so you can leave this page and come back."),
    aiScalesTick(), ui.note, el("table", { class: "list", id: "scales-list" }, el("thead", {}, el("tr", {}, [ui.every, "Sheet", "Drawings and their scales", "Approved?"].map(h => el("th", {}, h)))), ui.list)));
  for (const r of L.rows) { r.tr = null; scalesDraw(L, r); }
  scalesTop(L);
}

function scalesDraw(L, r) {
  const ui = L.ui;
  if (!ui) return;
  const now = r.now || [], real = now.filter(w => w.measurable || w.drawn_by || (!w.is_nts && now.length > 1));       // not the rest of the sheet, round the boxes
  const saved = r.cad ? [el("div", {}, "Drawn at its real size: it needs no scale")] : r.set && !real.length ? [el("div", {}, "Not to scale: nothing to measure on it")]
    : real.map(w => el("div", {}, viewName(w, now) + ": ", w.measurable || w.is_nts ? el("strong", {}, scaleLabel(w)) : "⚠ no scale yet"));
  const why = r.why || (r.set && !r.again ? "" : r.part ? "⚠ " + (r.left === 1 ? "one drawing" : r.left + " drawings") + " on it still without a scale: open it with 🔍 and set it with the ruler" : !r.read ? (L.reading ? "waiting to be read" : "not read yet") : r.found ? (r.found.drawings ? "🤖 found by the AI: please check" : "🤖 found by the AI") : (!r.views.length ? "no scale found on it; open it with 🔍 and set it with the ruler" : r.sure ? (r.views.some(v => v.fixed) ? "🔧 the printed scale was wrong" : r.ai ? "🤖 checked by the AI" : "") : "⚠ please check the marked one"));
  const tick = el("input", { type: "checkbox", checked: !!r.tick && !r.set, disabled: !scalesReady(r), "aria-label": "Use the scales of " + r.name });
  tick.addEventListener("change", () => { r.tick = r.person = tick.checked; scalesTop(L); scalesSave(); });
  const look = el("button", { class: "button small", type: "button", title: "Look at this sheet" }, "🔍");
  look.addEventListener("click", () => openDrawings(L.eid, { key: r.key, list: true }));
  const ok = el("button", { class: "button small", type: "button", "data-approve": r.sheet, disabled: !!r.busy }, r.busy ? "Approving…" : r.again ? "✅ Use these instead" : "✅ Approve");
  ok.addEventListener("click", async () => { if (await scalesOne(L, r)) scalesAfter(L); });
  // approved, one scale for all of it: read again, to see whether its drawings have their own (sheet 86)
  const redo = r.set && !r.cad && !r.again && now.length === 1 && now[0].measurable && !now[0].drawn_by ? el("button", { class: "button small", type: "button", "data-again": r.sheet, disabled: !!r.busy, title: "Look for the scales printed on it. What's approved stays until you approve the new ones." }, r.busy ? "Reading…" : "📏 Read again") : null;
  if (redo) redo.addEventListener("click", async () => {
    r.busy = true; scalesDraw(L, r);
    let note = "";
    try { note = await scalesRead(r.sheet, () => {}, true); } catch (e) { note = "⚠ " + e.message; }
    r.busy = false; if (note) r.why = note;
    scalesDraw(L, r); scalesTop(L); scalesSave();
  });
  const read = r.again || (!r.set && !r.part);
  const tr = el("tr", { "data-sheet": r.sheet, class: r.set && !r.again ? "scales-done" : "" }, el("td", {}, tick), el("td", {}, look, " ", r.name),
    el("td", {}, saved, r.again ? el("div", { class: "small scales-new" }, "Read now:") : null, !read ? null : r.found ? el("ul", { class: "ai-found" }, aiFound(r.found)) : r.views.map(v => el("div", {}, (v.title || "Whole sheet") + ": ", el("strong", {}, v.scale), scaleMark(v), v.why ? el("div", { class: "small note" }, v.why) : null))),
    el("td", { class: "small scales-act" }, [r.set ? el("div", {}, "✅ approved") : !r.part && r.read && scalesReady(r) ? el("div", {}, "Needs approving") : null, scalesReady(r) ? ok : null, redo, why ? el("div", {}, why) : null]));
  if (r.tr && r.tr.parentNode === ui.list) r.tr.replaceWith(tr);
  else { const after = L.rows.find(o => o.pos > r.pos && o.tr && o.tr.parentNode === ui.list && !L.rows.some(q => q.pos > r.pos && q.pos < o.pos && q.tr && q.tr.parentNode === ui.list)); ui.list.insertBefore(tr, after ? after.tr : null); }      // in the sheets' order
  Object.defineProperty(r, "tr", { value: tr, writable: true, configurable: true, enumerable: false });      // never kept with the rest
}

async function scalesOne(L, r) {
  if (r.busy || !scalesReady(r)) return false;
  r.busy = true;
  scalesDraw(L, r);
  try { await scalesApprove(r.sheet, { views: r.views, ai_views: r.found ? r.found.ai_views : null, again: !!r.again }); return true; }
  catch (e) { r.why = "⚠ Not set: " + e.message; r.tick = false; return false; }
  finally { r.busy = false; scalesDraw(L, r); scalesTop(L); scalesSave(); }
}
function scalesAfter(L) { const g = $("drawing-gallery"); if (g && g.redo) g.redo(); }

function scalesTop(L) {                                      // what's going on, and the buttons over the list
  const ui = L.ui;
  if (!ui) return;
  const n = scalesTicked(L).length, ready = L.rows.filter(r => scalesReady(r) && !r.again).length, set = L.rows.filter(r => r.set).length, unread = L.rows.filter(scalesTodo).length;
  const fresh = L.rows.filter(r => !r.set && scalesReady(r)), odd = fresh.filter(r => !r.sure).length, hand = L.rows.length - set - unread - fresh.length;
  const btn = (id, cls, text, fn, off) => { const b = el("button", { class: cls, type: "button", id, disabled: !!off }, text); b.addEventListener("click", fn); return b; };
  ui.bar.hidden = !L.at;
  if (L.at) { ui.bar.max = L.at.max; ui.bar.value = L.at.value; }
  ui.head.textContent = L.at ? L.at.text : set && set === L.rows.length ? "✅ All " + set + " sheets approved"
    : [set + " of " + L.rows.length + " sheets approved", fresh.length > odd ? (fresh.length - odd) + " ready to approve" : "", odd ? odd + " to check first ⚠" : "", hand ? hand + " to set with the ruler" : "", unread ? unread + " not read yet" : ""].filter(Boolean).join(" · ");
  const some = L.rows.filter(r => r.tick && scalesReady(r) && !r.again).length;
  ui.every.checked = ready > 0 && some === ready; ui.every.indeterminate = some > 0 && some < ready; ui.every.disabled = !ready;
  ui.note.replaceChildren(...(L.note ? [el("p", { class: "note" }, L.note)] : []));
  const all = btn("scales-apply", "primary", L.busy || (!n ? "✅ Tick the ones to approve" : n === ready && L.rows.every(r => !(r.again && r.tick)) ? "✅ Approve all " + n : "✅ Approve the " + n + " ticked"), async () => {
    const list = scalesTicked(L);
    let good = 0;
    for (const [i, r] of list.entries()) { L.busy = "Approving " + (i + 1) + " of " + list.length + "…"; scalesTop(L); if (await scalesOne(L, r)) good++; }
    L.busy = null;
    scalesTop(L);
    toast(good + " sheet" + (good === 1 ? " has its" : "s have their") + " scales." + (good < list.length ? " " + (list.length - good) + " not set: see the list." : ""));
    scalesAfter(L);
  }, !n || L.busy);
  const again = () => readScales(L.eid, ui.box, false).catch(e => { L.note = e.message; scalesTop(L); });
  ui.acts.replaceChildren(...[!L.reading && (ready || n || L.busy) ? all : null,
    L.reading ? btn("scales-stop", "button", L.stop ? "Stopping…" : "Stop", () => { L.stop = true; scalesTop(L); }, L.stop) : null,
    !L.reading && unread ? btn("scales-rest", "button", "📏 Read the other " + unread, again) : null,
    !L.reading && fresh.length ? btn("scales-afresh", "button", "🔄 Read the unapproved again", () => readScales(L.eid, ui.box, true).catch(e => { L.note = e.message; scalesTop(L); }), L.busy) : null,
    L.reading ? null : btn("scales-cancel", "button", "✕ Close the list", () => { L.hidden = true; L.ui = null; ui.box.replaceChildren(); scalesSave(); drawnLate(); }, L.busy)].filter(Boolean));
}

// ------------------------------------------------------------------ drawings: what there is
const DRAWING_KIND_ORDER = ["architectural", "structural", "site", "civil", "landscape", "roof", "electrical", "plumbing", "mechanical", "fire", "general", "other"];
const MADE = "made";
let DV = null;                                      // the open viewer

async function drawingsLoad(eid) {
  const r = await api("GET", "/workspace/estimate/" + eid + "/drawings");
  const items = r.sheets.map(s => ({ key: "s" + s.id, sheet: s.id, group: DRAWING_KIND_ORDER.includes(s.discipline) ? s.discipline : "other",
    raw: s, name: sheetLabel(s), from: s.file + (s.revision > 1 ? " · rev " + s.revision : "") + (s.pages > 1 ? " · page " + s.page_no : "") + (s.replaced ? " · replaced by a newer one" : ""),
    thumb: s.has_image ? "/sheets/" + s.id + "/tiles/0/0/0.png?v=" + s.version : null, has_image: s.has_image, needs_scale: s.needs_scale, set: s.plan_set_id, old: s.replaced }));
  for (const d of r.drawings) items.push({ key: "d" + d.key, drawing: d, group: MADE, name: d.title, from: (d.note || "") , thumb: d.svg, has_image: true });
  // then by sheet number when they have one (62, 63 ... 114; A-101, A-102), else file and page order; replaced ones last
  const no = x => (x.raw && x.raw.sheet_no) || "";
  items.sort((a, b) => groupRank(a.group) - groupRank(b.group) || (a.old ? 1 : 0) - (b.old ? 1 : 0)
    || (no(a) && no(b) ? no(a).localeCompare(no(b), undefined, { numeric: true }) : no(a) ? -1 : no(b) ? 1 : 0));
  for (const x of items) x.peers = items;
  return items;
}
function groupRank(g) { return g === MADE ? 99 : DRAWING_KIND_ORDER.indexOf(g); }
function groupName(g) { return g === MADE ? "✨ Drawings AI-Prowler made" : (DISCIPLINE_ICON[g] || "📄") + " " + words(g).replace(/^./, c => c.toUpperCase()); }

// A picture that loads when it comes into view (the first look at a big set draws each page once on the PC).
function lazyPicture(url, alt) {
  const img = el("img", { alt: alt || "", draggable: "false" });
  img.addEventListener("error", () => img.replaceWith(el("span", { class: "dg-none", "aria-hidden": "true" }, "📄")), { once: true });
  if (!window.IntersectionObserver) { apiImage(img, API + url); return img; }
  const io = new IntersectionObserver(seen => {
    if (seen.some(x => x.isIntersecting)) { io.disconnect(); apiImage(img, API + url); }
  }, { rootMargin: "300px" });
  io.observe(img);
  return img;
}

function drawingCard(x, on, cls, eid) {
  if (!cls && x.sheet && eid) {                            // on a page: the picture opens it, the name can be changed by clicking it
    const pic = el("button", { class: "dg-open", type: "button", title: x.name + (x.from ? "\n" + x.from : "") },
      el("span", { class: "dg-pic" }, x.thumb ? lazyPicture(x.thumb, "") : el("span", { class: "dg-none", "aria-hidden": "true" }, "📄")));
    pic.addEventListener("click", () => on(x));
    const label = el("span", {}, x.name), edit = el("button", { class: "dg-name dg-edit", type: "button", title: "Click to rename", "data-rename": x.sheet }, label, el("span", { class: "dg-pen", "aria-hidden": "true" }, " ✏️"));
    edit.addEventListener("click", () => renameHere(eid, x, edit, () => { label.textContent = x.name; const g = $("drawing-gallery"); if (g && g.marks) g.marks(); }));
    return el("div", { class: "dg-card", "data-drawing-key": x.key }, pic, edit, el("span", { class: "muted small dg-from" }, x.from),
      x.old ? el("span", { class: "status" }, "older") : null, x.needs_scale && !x.old ? el("span", { class: "status sample" }, "needs a scale") : null);
  }
  const b = el("button", { class: "dg-card" + (cls ? " " + cls : ""), type: "button", "data-drawing-key": x.key, title: x.name + (x.from ? "\n" + x.from : "") },
    el("span", { class: "dg-pic" }, x.thumb ? lazyPicture(x.thumb, "") : el("span", { class: "dg-none", "aria-hidden": "true" }, "📄")),
    el("span", { class: "dg-name" }, x.name), cls ? null : el("span", { class: "muted small dg-from" }, x.from),
    x.old ? el("span", { class: "status" }, "older") : null,
    x.needs_scale && !x.old && !cls ? el("span", { class: "status sample" }, "needs a scale") : null);
  b.addEventListener("click", () => on(x));
  return b;
}

function canName() { return !!(state.me && ["owner", "manager", "staff"].includes(state.me.role)); }

// The pictures on a page. most: only the first few, with a link to all of them (the project's home page).
function drawingGallery(eid, most) {
  const box = el("div", { class: "dg", id: "drawing-gallery" }, el("p", { class: "muted small" }, "Loading the drawings…"));
  let all = [], nameBtn = null, scaleBtn = null, shownList = false;
  const names = most ? el("div", { id: "names" }) : null;
  const twins = el("div", {});
  box.marks = () => {                           // the same number on two sheets: said over the pictures and on each of them
    const groups = sameNumber(all), keys = new Set(groups.flat().map(x => x.key));
    const link = x => { const b = el("button", { class: "link-btn", type: "button" }, x.name); b.addEventListener("click", () => openDrawings(eid, { key: x.key, items: all })); return [b, " (" + x.from + ")"]; };
    twins.replaceChildren(...(groups.length ? [el("div", { class: "note warn", id: "same-number" }, el("strong", {}, "⚠ The same sheet number is on more than one sheet. Please check:"),
      el("ul", {}, groups.map(g => el("li", {}, el("strong", {}, g[0].raw.sheet_no + ": "), g.flatMap((x, i) => (i ? [", "] : []).concat(link(x)))))))] : []));
    for (const c of box.querySelectorAll("[data-drawing-key]")) {
      const has = c.querySelector(".same-no"), want = keys.has(c.dataset.drawingKey);
      if (want && !has) c.append(el("span", { class: "status sample same-no" }, "same number")); else if (!want && has) has.remove();
    }
  };
  const have = {};                              // card by drawing: a picture that's already there stays (files being added one by one)
  const load = async again => {
    let items;
    try { items = await drawingsLoad(eid); } catch (e) { if (e.status !== 401 && !again) box.replaceChildren(errorBox(e)); return; }
    all = items;
    if (!items.length) {
      box.replaceChildren(...(most ? [] : [el("div", { class: "card empty", id: "drawings-empty" }, "No sheets to look at yet. ",
        el("a", { href: "#/projects/" + eid + "?go=plans" }, "Upload plans"), " (PDF, DXF or DWG) and their pages show here as pictures once they're read.")]));
      return;
    }
    const open = x => openDrawings(eid, { key: x.key, items: all });
    if (most) {
      const card = x => { const k = [x.key, x.name, x.thumb, x.old, x.needs_scale].join("|"); return have[k] || (have[k] = drawingCard(x, open, null, canName() ? eid : null)); };
      box.replaceChildren(twins, el("div", { class: "dg-grid few" }, items.slice(0, most).map(card)),
        el("p", {}, el("a", { class: "button", id: "drawings-all", href: "#/projects/" + eid + "/plans" },
          items.length > most ? "🖼 See all " + items.length + " drawings, by trade" : "🖼 See them by trade"),
          canName() && items.some(x => x.sheet && !x.old && !sheetNamed(x.raw)) ? [" ", nameBtn = nameBtn || nameButton(eid, names)] : null,
          canName() && items.some(x => x.sheet && !x.old && x.raw.units === "paper_in") ? [" ", scaleBtn = scaleBtn || scaleButton(eid, names)] : null), names);
      if (!shownList) { shownList = true; scalesResume(eid, names); }
      box.marks();
      holdFix();
      return;
    }
    const groups = [...new Set(items.map(x => x.group))];
    const list = el("div", {});
    let only = "", text = "";
    const draw = () => {
      const shown = items.filter(x => (!only || x.group === only) && (!text || (x.name + " " + x.from).toLowerCase().includes(text)));
      list.replaceChildren(...groups.filter(g => shown.some(x => x.group === g)).map(g => el("section", { class: "dg-group", "data-group": g },
        el("h3", {}, groupName(g), el("span", { class: "muted small" }, " · " + shown.filter(x => x.group === g).length)),
        el("div", { class: "dg-grid" }, shown.filter(x => x.group === g).map(x => drawingCard(x, open, null, canName() ? eid : null))))),
        ...(shown.length ? [] : [el("p", { class: "muted" }, "No drawing matches.")]));
      for (const c of chips.children) c.classList.toggle("active", c.dataset.group === only);
      box.marks();
    };
    const chips = el("div", { class: "row dg-chips", id: "drawing-filters" }, [["", "All " + items.length]].concat(groups.map(g => [g, groupName(g)])).map(([g, label]) => {
      const c = el("button", { class: "chip", type: "button", "data-group": g }, label);
      c.addEventListener("click", () => { only = g; draw(); });
      return c;
    }));
    const find = el("input", { type: "search", id: "drawing-find", placeholder: "Find a sheet: E-1, foundation, wiring…", "aria-label": "Find a sheet" });
    find.addEventListener("input", () => { text = find.value.trim().toLowerCase(); draw(); });
    box.replaceChildren(twins, ...(items.length > 8 ? [find] : []), ...(groups.length > 1 ? [chips] : []), list);
    draw();
  };
  load(false);
  if (most) box.again = () => load(true);
  box.redo = () => load(true);                              // renamed: drawn again with the new names, in their new order
  return box;
}

// Thumbnails in a row over one sheet's page: every sheet of the project one click away.
function sheetStrip(eid, sheetId) {
  const box = el("div", { class: "dg-strip", id: "sheet-strip" });
  drawingsLoad(eid).then(items => {
    const sheets = items.filter(x => x.sheet);
    if (sheets.length < 2) { box.remove(); return; }
    box.replaceChildren(...sheets.map(x => {
      const b = drawingCard(x, () => go("#/sheets/" + x.sheet), "mini" + (x.sheet === sheetId ? " active" : ""));
      if (x.sheet === sheetId) b.setAttribute("aria-current", "true");
      return b;
    }));
    const now = box.querySelector(".active");
    if (now) box.scrollLeft = Math.max(0, now.offsetLeft - box.clientWidth / 2);
  }).catch(() => box.remove());
  return box;
}

// ------------------------------------------------------------------ the viewer, over whatever page is open
// o: {key | set: which one (or which file's first sheet) to show first, items: already loaded}
async function openDrawings(eid, o) {
  closeDrawings(true);
  const back = document.activeElement;
  const title = el("strong", { id: "dv-title" }, "Drawings"), pen = el("button", { class: "button small", type: "button", id: "dv-rename", title: "Rename this sheet", hidden: true }, "✏️ Rename"), from = el("span", { class: "muted small", id: "dv-from" });
  const stage = el("div", { class: "dv-stage", id: "dv-stage" }, el("p", { class: "muted" }, "Loading the drawings…"));
  const rail = el("div", { class: "dv-rail", id: "dv-rail", "aria-label": "Drawings" }), acts = el("span", { class: "dv-acts", id: "dv-acts" });
  const pct = el("span", { class: "zoom-pct", id: "dv-pct" }, "100%"), count = el("span", { class: "muted small", id: "dv-count" });
  const btn = (id, label, title_, fn) => { const b = el("button", { class: "button small", type: "button", id, title: title_, "aria-label": title_ }, label); b.addEventListener("click", fn); return b; };
  const v = DV = { eid, items: o.items || null, i: 0, zoom: null, urls: [], n: 0, back, pushed: false, list: !!o.list };
  const strip = el("div", { class: "dv-scale", id: "dv-scale", role: "status", hidden: true });
  // The boxes around the sheet's drawings with their scales, and the ruler (David: "when we view the drawing shouldn't they show the views?")
  const boxes = btn("dv-boxes", "", "Show or hide the box around each drawing, with its scale", () => { try { localStorage.setItem(BOXES_STORE, boxesOn() ? "0" : "1"); } catch (e) { /* storage off */ } sayBoxes(); });
  const sayBoxes = () => { boxes.textContent = "▣ Drawing boxes: " + (boxesOn() ? "on" : "off"); boxes.setAttribute("aria-pressed", String(boxesOn())); const st = v.box.querySelector(".sheet-stage"); if (st) st.classList.toggle("views-hidden", !boxesOn()); };
  const showRuler = on => { if (v.ruler) v.ruler.remove(); v.ruler = on && v.rulerHost ? makeRuler(v.rulerHost) : null; };
  const ruler = rulerButton("dv-ruler", showRuler, true);
  const showTape = on => { if (v.tape) v.tape.remove(); v.tape = on && v.rulerHost ? makeTape(v.rulerHost) : null; };
  const tape = tapeButton("dv-tape", showTape);
  const listOf = () => { const L = scalesBook().lists[eid]; return L && !L.hidden && L.rows.length && canName() ? L : null; };
  const toList = btn("dv-list", "☰ The scales list", "Close the drawing and go back to the list of the scales that were read", () => {
    const L = listOf(), it = v.items && v.items[v.i];
    if (!L) return;
    if (L.ui && L.ui.box.isConnected) { v.list = true; closeDrawings(); return; }
    L.back = it ? it.sheet : null;
    closeDrawings(true);
    location.replace("#/projects/" + eid + "/plans");
  });
  const step = d => { if (v.items && v.items.length) show((v.i + d + v.items.length) % v.items.length); };
  const x = btn("dv-close", "✕ Close", "Close (Esc) - back to where you were", () => closeDrawings());
  v.box = el("div", { class: "dv", id: "drawing-viewer", role: "dialog", "aria-modal": "true", "aria-label": "Drawings" },
    el("div", { class: "dv-head" }, el("div", { class: "dv-name" }, title, pen, from), x),
    el("div", { class: "dv-bar" }, btn("dv-prev", "◀", "Previous drawing", () => step(-1)), count, btn("dv-next", "▶", "Next drawing", () => step(1)),
      btn("dv-out", "−", "Zoom out", () => v.zoom && v.zoom.zoomOut()), pct, btn("dv-in", "+", "Zoom in", () => v.zoom && v.zoom.zoomIn()),
      btn("dv-fit", "Fit", "See the whole drawing", () => v.zoom && v.zoom.fit()), boxes, ruler, tape, toList, acts),
    strip,
    el("div", { class: "dv-body" }, rail, stage));
  v.keys = e => {
    if (DV !== v || (e.target.closest && e.target.closest(".rn"))) return;                  // typing a new name
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeDrawings(); }
    else if (e.target.closest && e.target.closest(".ruler-svg, .ruler-panel") && e.key !== "Tab") return;                // moving the ruler, or typing in its card
    else if ((e.key === "ArrowLeft" || e.key === "ArrowRight") && !(v.zoom && v.zoom.k > 1)) { e.preventDefault(); step(e.key === "ArrowLeft" ? -1 : 1); }
    else if (e.key === "Tab") {                                                // stay inside while it's open
      const f = [...v.box.querySelectorAll("button, a[href], input, [tabindex='0']")].filter(n => !n.disabled && n.offsetParent);
      const at = f.indexOf(document.activeElement);
      if (e.shiftKey && at <= 0) { e.preventDefault(); f[f.length - 1].focus(); }
      else if (!e.shiftKey && (at === f.length - 1 || at < 0)) { e.preventDefault(); f[0].focus(); }
    }
  };
  document.addEventListener("keydown", v.keys, true);
  document.body.append(v.box);
  document.documentElement.classList.add("dv-on");
  history.pushState({ drawings: 1 }, "", location.href);                       // Back closes it, instead of leaving the page
  v.pushed = true;
  x.focus();
  if (!v.items) {
    try { v.items = await drawingsLoad(eid); } catch (e) { if (DV === v && e.status !== 401) stage.replaceChildren(errorBox(e)); return; }
    if (DV !== v) return;
  }
  if (!v.items.length) { stage.replaceChildren(el("p", { class: "muted" }, "No drawings on this project yet.")); return; }
  let group = null;
  v.items.forEach((it, i) => {
    if (it.group !== group) { group = it.group; rail.append(el("div", { class: "dv-group" }, groupName(group))); }
    rail.append(drawingCard(it, () => show(i), "mini"));
  });
  const first = v.items.findIndex(i => i.key === o.key || (o.set && i.set === o.set));
  show(Math.max(0, first));

  async function show(i) {
    const it = v.items[i], n = ++v.n;                                          // a slower one asked for earlier never shows over it
    v.i = i; v.zoom = null; v.ruler = v.rulerHost = null;
    if (v.tape) { v.tape.remove(); v.tape = null; }
    boxes.hidden = ruler.hidden = tape.hidden = !it.sheet;
    toList.hidden = !listOf();
    strip.hidden = true;
    v.box.dataset.ready = "";
    const typing = v.box.querySelector(".rn");
    if (typing) typing.replaceWith(title);
    pen.hidden = !it.sheet || !canName();
    pen.onclick = () => { pen.hidden = true; renameHere(eid, it, title, x_ => { title.textContent = x_.name; const c = rail.querySelectorAll(".dg-card")[i]; if (c) c.querySelector(".dg-name").textContent = x_.name; const g = $("drawing-gallery"); if (g && g.redo) g.redo(); }); };
    title.textContent = it.name; from.textContent = it.from; count.textContent = (i + 1) + " of " + v.items.length; pct.textContent = "100%";
    rail.querySelectorAll(".dg-card").forEach((c, k) => { c.classList.toggle("active", k === i); if (k === i) c.scrollIntoView({ block: "nearest", inline: "nearest" }); });
    drawActs(it);
    stage.replaceChildren(el("p", { class: "muted" }, "Opening it…"));
    if (!it.has_image) { stage.replaceChildren(el("p", { class: "muted" }, "This sheet has no picture yet. Read the plans again to make one.")); return; }
    try {
      const [url, info] = await Promise.all([drawingBlob(it.sheet ? "/sheets/" + it.sheet + "/image" : it.drawing.svg), it.sheet ? api("GET", "/sheets/" + it.sheet) : null]);
      if (DV !== v || n !== v.n) { URL.revokeObjectURL(url); return; }
      v.urls.splice(0).forEach(u => URL.revokeObjectURL(u));
      v.urls.push(url);
      const img = el("img", { id: "dv-image", alt: it.name }), sheet = el("div", { class: "sheet-stage" }, img);
      const view = el("div", { class: "sheet-viewer dv-view" }, sheet);
      stage.replaceChildren(view);
      await new Promise((ok, no) => { img.addEventListener("load", ok, { once: true }); img.addEventListener("error", () => no(new Error("the picture couldn't be shown")), { once: true }); img.src = url; });
      if (DV !== v || n !== v.n) return;
      const shape = (img.naturalWidth || 1) / (img.naturalHeight || 1);
      v.size = () => { sheet.style.width = Math.max(1, Math.min(view.clientWidth, view.clientHeight * shape)) + "px"; };     // the whole drawing shows
      v.size();
      v.zoom = makeZoomable(view, sheet, img, it.sheet ? { tiles: info.tiles, sheetId: it.sheet } : { max: 24 });
      v.zoom.onChange = k => { pct.textContent = Math.round(k * 100) + "%"; };
      v.zoom.onView = () => { if (v.ruler) v.ruler.draw(); if (v.tape) v.tape.draw(); };
      if (it.sheet) {
        const mayEdit = canName() && info.can_edit !== false && info.sheet.units === "paper_in";
        const drawBoxes_ = () => {
          for (const o of sheet.querySelectorAll(".vp-box")) o.remove();
          for (const w of info.viewports) if (w.bbox && (!isWholeSheet(w) || (w.measurable && info.viewports.length === 1)) && info.sheet.width) sheet.append(placeBox(el("div", { class: "vp-box" + (w.proposed ? " proposed" : "") + (w.measurable ? "" : w.is_nts ? " nts" : " unscaled"), "data-vp": w.id },
            el("span", {}, viewName(w, info.viewports) + " · " + scaleLabel(w) + (w.proposed ? (w.sure ? " · not approved yet" : " · ⚠ please check") : ""))), w.bbox, info.sheet));
          sayBoxes();
        };
        const fresh = async () => {                          // as it's saved now
          const now = (await api("GET", "/sheets/" + it.sheet)).viewports;
          it.needs_scale = now.some(w => !w.measurable && !w.is_nts);
          scalesRow(it.sheet, o => scalesNow(o, now));         // set with the ruler counts too
          if (n === v.n) { info.viewports = now; look(); }
          const g = $("drawing-gallery"); if (g && g.redo) g.redo();
        };
        const saved = info.viewports;
        const approve = async () => {
          const got = scalesBook().found[it.sheet];
          if (!got) return false;
          try { await scalesApprove(it.sheet, got); } catch (e) { if (e.status !== 401) strip.append(errorBox(e)); return false; }
          toast(it.name + ": scales approved.");
          await fresh();
          return true;
        };
        const read = async b => {
          b.disabled = true;
          const say = t => { if (n === v.n) strip.replaceChildren(el("span", { class: "plan-spin" }), el("span", {}, t)); };
          say("Reading the scales printed on this sheet… (a few seconds, up to a minute or two for a busy one)");
          let note = "";
          const again = !it.needs_scale;
          try { note = await scalesRead(it.sheet, say, again); } catch (e) { if (n === v.n && e.status !== 401) { look(); strip.append(errorBox(e)); } return; }
          if (DV !== v || n !== v.n) return;
          look();
          if (!scalesBook().found[it.sheet]) strip.replaceChildren(el("span", {}, "⚠ No printed scale was found on this sheet. Put the ruler on something you know, type what the arms really are, and press Correct the scale."));
          if (note) strip.append(el("span", { class: "small" }, note));
        };
        // What there is to say about this sheet's scale, and the one button that comes next.
        const look = () => {
          const got = mayEdit && scalesBook().found[it.sheet] && (it.needs_scale || scalesBook().found[it.sheet].again) ? scalesBook().found[it.sheet] : null, had = info.viewports.some(w => w.measurable);
          if (got) info.viewports = scalesProposed(got); else if (info.viewports.some(w => w.proposed)) info.viewports = saved;
          drawBoxes_();
          if (v.ruler) { if (!had && info.viewports.some(w => w.measurable)) v.ruler.place(); else v.ruler.draw(); }      // from inches to feet: put on the first drawing
          const go_ = (id, text, fn) => { const b = el("button", { class: "primary small", type: "button", id }, text); b.addEventListener("click", () => fn(b)); return b; };
          const nice = info.viewports.filter(w => w.measurable), left = v.items.filter(o => o.sheet && !o.old && o.needs_scale), odd = info.viewports.filter(w => w.proposed && !w.sure);
          strip.hidden = info.sheet.units !== "paper_in";
          strip.className = "dv-scale" + (got ? " found" : it.needs_scale ? " none" : " set");
          if (got) strip.replaceChildren(el("span", {}, el("strong", {}, got.ai_views && !got.drawings ? "No drawings to measure here (notes)." : "Found " + info.viewports.length + (info.viewports.length === 1 ? " drawing" : " drawings") + " with " + (info.viewports.length === 1 ? "its scale" : "their scales") + "."),
            (got.again ? " Approving takes the place of the scale this sheet has now. " : " Not saved yet. ") + (rulerOn() ? "Check them with the ruler, then approve." : "Turn on the 📐 Ruler to check them, then approve.")),
            go_("dv-approve", got.ai_views && !got.drawings ? "✅ Mark it not to scale" : odd.length ? "✅ They're right, approve" : "✅ Approve these scales", async b => { b.disabled = true; if (!await approve()) b.disabled = false; }),
            ...info.viewports.filter(w => w.why).map(w => el("span", { class: "small" }, (w.sure ? "ℹ " : "⚠ ") + w.label + ": " + w.why)));
          else if (it.needs_scale) strip.replaceChildren(el("span", {}, el("strong", {}, "No scale on this sheet yet."), " So there are no boxes to show, and the ruler shows inches of paper."),
            ...(mayEdit ? [go_("dv-read", "📏 Read its scales", read)] : []));
          else strip.replaceChildren(el("span", {}, el("strong", {}, nice.length ? "✅ Scale approved" : "Not to scale"), nice.length > 1 ? " on " + nice.length + " drawings." : nice.length ? ": " + scaleLabel(nice[0]) : ": nothing to measure here."),
            // one scale for all of a sheet that may hold several drawings: read again, each gets its own box
            ...(mayEdit && info.viewports.length === 1 && isWholeSheet(info.viewports[0]) ? [el("button", { class: "button small", type: "button", id: "dv-again", onclick: ev => read(ev.target) }, "📏 Read its scales again")] : []),
            ...(mayEdit && left.length ? [go_("dv-next-scale", "Next sheet without a scale ▶ (" + left.length + ")", () => { const k = v.items.findIndex((o, j) => j > v.i && left.includes(o)); show(k >= 0 ? k : v.items.indexOf(left[0])); })] : []));
        };
        if (info.sheet.width) v.rulerHost = { ...pictureHost(sheet, view, v.zoom, info, fresh), approve };
        look();
        showRuler(rulerOn());
        showTape(tape.getAttribute("aria-pressed") === "true");
      }
      v.zoom.fit();
      v.box.dataset.ready = it.key;
    } catch (e) { if (DV === v && n === v.n && e.status !== 401) stage.replaceChildren(errorBox(e)); }
  }

  function drawActs(it) {
    const goTo = (id, label, hash) => btn(id, label, label, () => { const L = listOf(); if (L) L.back = it.sheet; closeDrawings(true); location.replace(hash); });
    const save = (id, label, path, name) => { const b = btn(id, label, "Save it on this computer", () => downloadDrawing(b, path, name)); return b; };
    acts.replaceChildren(...(it.sheet ? [
      canOpen("takeoffs") ? goTo("dv-measure", "📏 Measure on it", "#/takeoffs/" + eid + "?sheet=" + it.sheet) : null,
      goTo("dv-scales", "⚙ Views and scales", "#/sheets/" + it.sheet),
      it.has_image ? save("dv-save", "⬇ Picture", "/sheets/" + it.sheet + "/image", it.name.replace(/[^\w .-]+/g, "_") + ".png") : null]
      : [save("dv-dxf", "⬇ DXF", it.drawing.dxf, "drawing.dxf"), save("dv-pdf", "⬇ PDF", "/drawings/" + eid + "/" + it.drawing.key + "/pdf", "drawing.pdf")]).filter(Boolean));
  }
}

async function drawingBlob(path) {
  const r = await fetch(API + path, { credentials: "same-origin", headers: APP_TOKEN ? { Authorization: "Bearer " + APP_TOKEN } : {} });
  if (!r.ok) { let d = null; try { d = await r.json(); } catch (e) { d = null; } throw new ApiError(r.status, d); }
  return URL.createObjectURL(await r.blob());
}

// A drawing, or a list the person is checking, is open: a change elsewhere draws the page again when it's closed.
function somethingOpen() { return !!(DV || $("scales-box") || $("names-box")); }
function drawnLate() { if (state.stale && !somethingOpen()) route(); }

// keep: leave the browser's history alone (it was closed by Back, or the page is about to change)
function closeDrawings(keep) {
  const v = DV;
  if (!v) return;
  DV = null;
  v.box.remove();
  document.removeEventListener("keydown", v.keys, true);
  document.documentElement.classList.remove("dv-on");
  v.urls.forEach(u => URL.revokeObjectURL(u));
  if (!keep && v.pushed && history.state && history.state.drawings) history.back();
  if (v.back && v.back.isConnected && v.back.focus) v.back.focus({ preventScroll: true });
  const L = v.list && scalesBook().lists[v.eid], it = v.items && v.items[v.i];
  if (L && it) scalesSpot(L.rows.find(r => r.sheet === it.sheet));             // opened from the list: back on that sheet's line
  if (!keep) setTimeout(drawnLate, 50);
}
window.addEventListener("popstate", () => { if (DV) { closeDrawings(true); setTimeout(drawnLate, 50); } });
window.addEventListener("hashchange", () => { if (DV) closeDrawings(true); });
window.addEventListener("resize", () => { if (DV && DV.size && DV.zoom) { DV.size(); DV.zoom.refresh(); } });

// ------------------------------------------------------------------ the project's own pages
async function renderProjectPlans(main, eid) {
  const r = await api("GET", "/workspace/estimate/" + eid);
  if (!r.project) throw new Error("There's no project " + eid + ".");
  const names = el("div", { id: "names" }), nameBtn = canName() && (r.counts || {}).sheets ? [nameButton(eid, names), scaleButton(eid, names)] : null;
  main.replaceChildren(el("div", { class: "page-head" }, el("h2", {}, "📐 Plans & drawings"),
      el("div", { class: "row" }, ...(nameBtn || []), el("a", { class: "button", id: "drawings-files", href: "#/projects/" + eid + "?go=plans" },
        r.can_upload ? "⬆ Upload or manage the files" : "📁 The files"), helpLink("plans"))),
    el("p", { class: "muted" }, "Click a drawing to look at it. ◀ ▶ or the pictures at its side show another one; ✕ or Back brings you back here. Click a name to change it."),
    names,
    drawingGallery(eid, 0));
  scalesResume(eid, names);
  if (/[?&]scales=1\b/.test(location.hash)) {                // from the project's files: 📏 starts by itself, once
    history.replaceState(history.state, "", location.href.replace(/\?scales=1\b/, ""));
    if (nameBtn) nameBtn[1].click();
  }
}

async function renderProjectSymbols(main, eid) {
  const [ws, r] = await Promise.all([api("GET", "/workspace/estimate/" + eid), api("GET", "/symbol-reviews")]);
  const rows = (r.plan_sets || []).filter(p => (ws.plan_set_ids || []).includes(p.plan_set_id));
  if (rows.length === 1) { location.replace("#/reviews/" + rows[0].plan_set_id); return; }      // only one: straight to it
  main.replaceChildren(el("div", { class: "page-head" }, el("h2", {}, "✅ Plan symbol check"), helpLink("reviews")),
    rows.length ? el("table", { class: "list clickable", id: "project-symbols" },
      el("thead", {}, el("tr", {}, ["Plan set", "Found", "To check", "Approved"].map(t => el("th", {}, t)))),
      el("tbody", {}, rows.map(p => el("tr", { "data-id": p.plan_set_id, onclick: () => go("#/reviews/" + p.plan_set_id) },
        el("td", {}, el("a", { href: "#/reviews/" + p.plan_set_id }, p.original_name)), el("td", {}, p.found - p.rejected),
        el("td", {}, p.proposed ? el("span", { class: "chip warn" }, p.proposed) : "0"), el("td", {}, p.approved)))))
      : el("div", { class: "card empty", id: "project-symbols-empty" }, "No symbols were found on this project's plans. They're counted from a plan's legend when it's read."));
}

async function renderProjectQuotes(main, eid) {
  const r = await api("GET", "/workspace/estimate/" + eid);
  const bids = r.bids || [];
  if (bids.length === 1) { location.replace("#/bids/" + bids[0].id); return; }
  main.replaceChildren(el("div", { class: "page-head" }, el("h2", {}, "📨 Quotes"), helpLink("bids")),
    bids.length ? el("table", { class: "list clickable", id: "project-quotes" },
      el("thead", {}, el("tr", {}, ["Quote", "Status", "Total", "Made"].map(t => el("th", {}, t)))),
      el("tbody", {}, bids.map(b => el("tr", { "data-id": b.id, onclick: () => go("#/bids/" + b.id) },
        el("td", {}, el("a", { href: "#/bids/" + b.id }, b.number), b.version > 1 ? " (v" + b.version + ")" : ""),
        el("td", {}, el("span", { class: "status" }, words(b.status))), el("td", { class: "money" }, money(b.total_cents)), el("td", {}, when(b.created_at))))))
      : el("div", { class: "card empty", id: "project-quotes-empty" }, "No quote yet. Price the job, approve it, and the quote is made for you. ",
        el("a", { href: "#/projects/" + eid }, "The Director on the project's home page shows the next step"), "."));
}

PAGES.project_plans = renderProjectPlans;
PAGES.project_symbols = renderProjectSymbols;
PAGES.project_quotes = renderProjectQuotes;
