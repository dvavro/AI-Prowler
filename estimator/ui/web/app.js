/* AI-Prowler Estimator web app (Coder 2: Sprint 1 shell, Sprint 2 screens).
 *
 * Plain JavaScript, no libraries (spec: self-contained, works offline).
 * - Every call goes to /estimator-api with the X-Estimator-Request header on writes.
 * - 401 shows the sign-in form; same-PC Personal mode opens straight in.
 * - The left menu comes from the server (/me), already filtered by role. Buttons are hidden with the
 *   permissions from /me, but the server checks every call itself.
 * - Live updates: server-sent events, falling back to polling /updates.
 * - All text goes in as text nodes (never parsed as HTML), so names from users or plans can't inject script.
 *
 * Routes:  #/dashboard  #/projects  #/projects/<id> (project page)  #/quick  #/quick/<estimate id>
 *          Sprint 4: #/jobs (Jobs board)  #/jobs/<id> (one job's next step)  #/bids  #/bids/<id>  #/help  #/help/<guide>
 * Sending a quote and making a job ask a yes/no question first (the server returns needs_confirmation).
 */
"use strict";

const API = "/estimator-api";
const MAX_PLAN_BYTES = 300 * 1024 * 1024;
const PLAN_TYPES = [".pdf", ".dxf", ".dwg"];   // 2026-12-12 (David): photos of plans removed
const STATUSES = ["draft", "in_review", "approved", "sent", "won", "lost", "expired", "archived"];
const state = { me: null, screen: "dashboard", page: null, pageArg: null, cursor: null, es: null, pollTimer: null,
                busy: false };

// ------------------------------------------------------------------ helpers
function $(id) { return document.getElementById(id); }

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const k of kids.flat()) {
    if (k === null || k === undefined || k === false) continue;
    n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return n;
}

function money(cents) {
  const n = Number(cents || 0) / 100;
  return n.toLocaleString(undefined, { style: "currency", currency: "USD" });
}

// 2026-12-04 (David, UX review U2): the Director's `say` is written for the AI and carries its tool arguments
// ("approve=true", "(customer={email: ...}, then send=true)"). A person reads `show` when the Director gives one
// (`show_waiting` when they can't do the step themselves); otherwise the same text with the tool arguments taken out.
function peopleText(s) {
  if (!s) return s;
  return String(s)
    .replace(/,? or (approve again|approve) with confirm_sample_prices=true/g, ", or tick “Use the sample prices anyway” and $1")
    .replace(/\bsay reviewed=true\b/g, "press Sign off the review")
    .replace(/\s*\(send_to or customer\.email\)/g, "")
    .replace(/\bwith choose_scenario=<id>/g, "with Use this one")
    .replace(/\s*\([^()]*=[^()]*\)/g, "")                 // "(approve=true)", "(one tap, once they say yes: approve=true, ...)"
    .replace(/\s*\b[a-z_]+=(?:true|false)\b/g, "")
    .replace(/\s+([.,;:?!])/g, "$1").replace(/([.?!])\1+/g, "$1").replace(/\s{2,}/g, " ").trim();
}

// One of the Director's notices (U6/T2), with the link that fixes it (T4, 2026-12-04): markups → Settings (money),
// sample prices → that trade's samples in the Price Book.
function noticeEl(text, moduleId) {
  const p = el("p", { class: "note", "data-notice": "1" }, text);
  if (/markups/i.test(text)) {
    p.append(" ", el("a", { href: "#/settings?section=money", "data-notice-link": "markups" }, "Set your markups"));
  } else if (/sample prices/i.test(text)) {
    p.append(" ", el("a", { href: "#/price_book?" + new URLSearchParams({ module: moduleId || "", samples: "1" }),
                             "data-notice-link": "prices" }, "Set your prices"));
  }
  return p;
}

// The notices under a Director step; the margin / cost ones only reach roles that may see margins (the server drops
// cost_notices for the others).
function noticesOf(ns) { return [].concat((ns && ns.notices) || [], (ns && ns.cost_notices) || []); }

function mayDoStep(ns) {
  const roles = (ns && (ns.approver_roles || ns.reviewer_roles)) || [];
  return !roles.length || !state.me || roles.includes(state.me.role);
}

function sayFor(ns) {
  if (!ns) return "";
  if (ns.show_waiting && !mayDoStep(ns)) return ns.show_waiting;
  return ns.show || peopleText(ns.say);
}

function when(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString();
}

function words(s) { return String(s || "").replace(/_/g, " "); }

// Display words for ids that still say "takeoff" server-side (a Director stage or lane, a runner
// history action, a run error): the ids stay as they are, the UI reads "measure".
const TAKEOFF_WORDS = { takeoff: "measure", full_takeoff: "measure from plans",
  takeoff_failed: "measure failed", takeoff_submitted: "measure submitted",
  takeoff_approved: "measure approved", takeoff_sent_back: "measure sent back",
  takeoff_retried: "measure retried" };
function idWords(s) { return TAKEOFF_WORDS[s] || words(s); }

function mb(bytes) { return (Number(bytes || 0) / (1024 * 1024)).toFixed(1) + " MB"; }

let toastTimer = null;
function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 5000);
}

class ApiError extends Error {
  constructor(status, body) { super((body && body.message) || ("HTTP " + status)); this.status = status; this.body = body; }
}

// Sprint 3: inside AI-Prowler's own site (port 8000 / Remote Access) the Jobs app keeps its sign-in in
// localStorage "ap_auth" (same site, so this page can read it). Sending it as a Bearer token lets the
// Estimates tab open without a second sign-in. On the Estimator's own port there is no ap_auth.
const EMBEDDED = window.self !== window.top || new URLSearchParams(location.search).has("embed");
// 2026-12-24 (David: "I opened Lexi ... and asked to go to the estimator app and it ... asked for your username and password"): Lexi's and
// the CRM's sign-in are the same AI-Prowler sign-in, so they open it too. One that no longer works is passed over for the next.
// On a server only the same person's: a shared phone may hold someone else's. Opened from Lexi, it's the person Lexi is talking to.
// 2026-12-29 (the owner, on his phone: "I don't see log out in the right top corner"): opened with Lexi's, Jobs' or the CRM's sign-in there was
// no Sign out. Now there is, and it holds here until someone signs in, or it's opened from Lexi again. Only a checksum is kept of what not to use.
const OUT_KEY = "estimator_signed_out";
function sumOf(t) { let h = 5381; for (const c of String(t)) h = (h * 33 + c.charCodeAt(0)) >>> 0; return h; }
function signedOutOf(list) {
  try {
    if (list) { if (list.length) localStorage.setItem(OUT_KEY, JSON.stringify(list.map(sumOf))); else localStorage.removeItem(OUT_KEY); }
    return EMBEDDED ? [] : JSON.parse(localStorage.getItem(OUT_KEY) || "[]");
  } catch (e) { return []; }
}
function appTokens() {
  let fromLexi = false;
  try { fromLexi = Date.now() - Number(sessionStorage.getItem("lexi_left") || 0) < 15000; } catch (e) { /* no storage */ }
  const found = [], left = fromLexi ? signedOutOf([]) : signedOutOf();
  for (const key of fromLexi ? ["lexi_auth", "ap_auth", "crm_auth"] : ["ap_auth", "lexi_auth", "crm_auth"]) {
    try {
      const s = JSON.parse(localStorage.getItem(key) || "null");
      const token = s && ((s.mode === "server" && s.access_token) || s.token);
      if (!token || left.includes(sumOf(token)) || found.some(f => f.token === token)) continue;
      const name = s.userName || s.name || "", one = { token, name, server: s.mode ? s.mode === "server" : name !== "Owner" };
      if (!found.length || (!one.server && !found[0].server) || (name && name === found[0].name)) found.push(one);
    } catch (e) { /* that app isn't signed in */ }
  }
  return found.map(f => f.token);
}
const APP_TOKENS = appTokens();
// 2026-12-26 (David: "when I opened Lexi and then closed Lexi ... the estimator App sign in screen showed"): a sign-in screen left open under
// another app looks again when it's back in front. A sign-in made since then, in Lexi, Jobs or the CRM, opens it as if just started.
const OLD_SIGN_INS = new Set(APP_TOKENS);
function signedInSince() {
  if (document.visibilityState === "hidden" || $("login").hidden || $("login-pass").value) return;
  if (appTokens().some(t => !OLD_SIGN_INS.has(t))) location.reload();
}
["pageshow", "focus", "storage"].forEach(ev => window.addEventListener(ev, signedInSince));
document.addEventListener("visibilitychange", signedInSince);
let APP_TOKEN = APP_TOKENS.shift() || "";
// For the floating Lexi: she is the same person's as this page. Nothing until someone is signed in.
window.estimatorWho = () => (state.me ? { name: state.me.name, mode: state.me.mode, token: APP_TOKEN } : null);

// Answers that don't come from AI-Prowler but from the way to it (Cloudflare's 52x and 530, a proxy's 502-504): the connection to the PC
// dropped. 2026-12-23 (David): "HTTP 530" when saving sheet names told him nothing. NEVER_CAME: the PC surely never got the request.
const NO_WAY = [502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 527, 530], NEVER_CAME = [521, 523, 530];
const WAITS = window.__apiWaits || [1000, 2000, 4000, 8000, 10000];
function cutOff(status) {
  return { message: NEVER_CAME.includes(status) ? "The connection to AI-Prowler dropped, so this didn't reach it and nothing was saved. Please try again in a moment."
    : "The connection to AI-Prowler dropped before it answered. Please look whether this went through, then try again." };
}

// how: {again: true} - doing it twice is the same as once, so it may be sent again after a dropped connection; waiting: called when it is
async function api(method, path, body, how) {
  const sent = APP_TOKEN;
  const opts = { method, credentials: "same-origin", headers: {} };
  if (APP_TOKEN) opts.headers["Authorization"] = "Bearer " + APP_TOKEN;
  if (method !== "GET") {
    opts.headers["X-Estimator-Request"] = "1";
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body || {});
  }
  let r = null, data = null;
  for (let i = 0; ; i++) {
    try { r = await fetch(API + path, opts); } catch (e) {
      if (!(how && how.again) || i >= WAITS.length) throw method === "GET" ? e : new ApiError(0, cutOff(0));
      r = null;
    }
    data = null;
    if (r) try { data = await r.json(); } catch (e) { data = null; }
    const cut = !r || (!data && NO_WAY.includes(r.status));
    if (!cut) break;
    // something new is only sent again when the PC surely never got it
    if (i >= WAITS.length || !((how && how.again) || (method !== "GET" && NEVER_CAME.includes(r.status)))) throw new ApiError(r.status, cutOff(r.status));
    if (how && how.waiting) how.waiting();
    await new Promise(done => setTimeout(done, WAITS[i]));
  }
  if (r.status === 401) {
    // A Jobs app token that no longer works (signed out, idle timeout) must not hide the Estimator's own
    // sign-in cookie, so it's dropped and the sign-in form shows.
    if (APP_TOKEN !== sent) { if (APP_TOKEN) return api(method, path, body, how); }      // another request already moved on
    else if (sent) { APP_TOKEN = APP_TOKENS.shift() || ""; return api(method, path, body, how); }
    showLogin(data && data.message, data && data.mode);
    throw new ApiError(401, data);
  }
  if (!r.ok || (data && data.ok === false)) throw new ApiError(r.status, data);
  // Something on the project changed here (approved, measured, priced…): the Director panel looks again (2026-11-21).
  // Its own look (/director) doesn't count, or it would keep looking at itself.
  // A "needs your yes" answer changed nothing - and redrawing the panel would wipe the Yes/Cancel box the person is
  // about to press (2026-11-23, David: "a popup asking for yes but it closes before I press anything").
  if (method !== "GET" && !/\/director$/.test(path) && !/^\/job-pictures\/\d+\/quote$/.test(path) && !(data && data.needs_confirmation)) projectChanged(null);
  return data;
}

// 2026-11-21 (David: "my director list did not follow me, so the user gets lost"): every page of a project tells the
// Director panels on screen that something changed - this page's own actions (api) and other people's or agents'
// (live updates) - and each panel looks again, at most once a burst.
function projectChanged(estimateId) {
  window.dispatchEvent(new CustomEvent("estimator:changed", { detail: { estimate_id: estimateId } }));
}

// Sprint 13: a picture from the API. Inside the Jobs app the Estimator is signed in by that app's token (no cookie),
// and an <img src> can't send a token, so the picture is fetched with it and shown from a blob URL. Elsewhere the
// cookie or same-PC access is enough and src is set as usual. A failed load fires the img's "error" event.
function apiImage(img, url) {
  if (!APP_TOKEN) { img.src = url; return img; }
  fetch(url, { credentials: "same-origin", headers: { Authorization: "Bearer " + APP_TOKEN } })
    .then(r => (r.ok ? r.blob() : Promise.reject(new Error("HTTP " + r.status))))
    .then(b => {
      const u = URL.createObjectURL(b);
      img.addEventListener("load", () => URL.revokeObjectURL(u), { once: true });
      img.src = u;
    })
    .catch(() => img.dispatchEvent(new Event("error")));
  return img;
}

function can(perm) { return !!(state.me && state.me.permissions && state.me.permissions[perm]); }
function canOpen(screenId) { return !!(state.me && state.me.menu.some(s => s.id === screenId && s.status === "ready")); }

function go(hash) { if (location.hash === hash) route(); else location.hash = hash; }

function errorBox(e) { return el("p", { class: "error", role: "alert" }, e.message); }

// ------------------------------------------------------------------ sign in / out
// A personal AI-Prowler has one person, so it asks only for the password, like the Jobs app; a server asks who you are too.
let LOGIN_MODE = "";
function showLogin(msg, mode) {
  stopLive();
  $("app").hidden = true;
  $("login").hidden = false;
  LOGIN_MODE = mode || LOGIN_MODE || (state.me && state.me.mode) || "server";
  const personal = LOGIN_MODE === "personal";
  $("login-user-row").hidden = personal;
  $("login-user").required = !personal;
  $("login-where").textContent = personal ? "This is your personal AI-Prowler. Your password is the Bearer Token on your PC: Settings, Remote Access."
    : "This is your company's AI-Prowler Server. Use your AI-Prowler name and token, the same as in the Jobs app.";
  if (msg) $("login-hint").textContent = msg;
  $(personal ? "login-pass" : "login-user").focus();
}

// 2026-12-29 (the owner, on his phone: "I don't see Lexi in the estimate app ... I used the Icon on my cell front screen"): signed in here and in no
// other app (an iPhone keeps every icon's sign-ins apart), she had no sign-in to go by and stayed away. She gets the same person's, kept the
// way the Jobs app keeps its own, and dropped on signing out. Without Lexi on this AI-Prowler nothing happens.
const LEXI_KEY = "estimator_lexi";
const tellLexi = () => window.dispatchEvent(new Event("lexi:who"));             // at once, not at her next look in a few seconds
async function signLexiIn(me, name, pass) {
  if (!window.LexiWidget) return;
  try {
    let token = pass;
    if (me.mode === "server") {
      const r = await fetch("/lexi-login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name, token: pass }) });
      token = ((await r.json()) || {}).access_token;
    }
    if (token && state.me && state.me.name === me.name) localStorage.setItem(LEXI_KEY, JSON.stringify({ name: me.name, mode: me.mode, token }));
    tellLexi();
  } catch (e) { /* no Lexi here, or no storage */ }
}
function signLexiOut() {
  try {
    const s = JSON.parse(localStorage.getItem(LEXI_KEY) || "null");
    localStorage.removeItem(LEXI_KEY);
    if (s && s.mode === "server") fetch("/lexi-logout", { method: "POST", headers: { Authorization: "Bearer " + s.token } }).catch(() => {});
  } catch (e) { /* no storage */ }
  tellLexi();
}

async function doLogin(ev) {
  ev.preventDefault();
  const btn = $("login-btn"), err = $("login-error");
  btn.disabled = true; err.hidden = true;
  try {
    const name = LOGIN_MODE === "personal" ? "" : $("login-user").value.trim(), pass = $("login-pass").value;
    const r = await api("POST", "/auth/login", { username: name, password: pass });
    $("login-pass").value = "";
    signLexiOut();                                               // whoever was signed in here before
    signedOutOf([]);
    start(r.me);
    signLexiIn(r.me, name, pass);
  } catch (e) {
    err.textContent = e.message; err.hidden = false;
  } finally { btn.disabled = false; }
}

async function doLogout() {
  const theirs = [APP_TOKEN, ...appTokens()].filter(Boolean);
  APP_TOKENS.length = 0; APP_TOKEN = "";                          // another app's sign-in: that app stays signed in, this one is done with it
  try { await api("POST", "/auth/logout"); } catch (e) { /* signed out either way */ }
  const mode = state.me && state.me.mode;
  state.me = null;
  signLexiOut();
  theirs.forEach(t => OLD_SIGN_INS.add(t));                                         // signing out here stays signed out
  signedOutOf(theirs);
  showLogin("You're signed out.", mode);
}

// ------------------------------------------------------------------ shell
function start(me) {
  state.me = me;
  $("login").hidden = true;
  $("app").hidden = false;
  $("user").textContent = me.name + " · " + me.role + (me.mode === "server" ? "" : " · Personal");
  $("logout").hidden = !(me.can_sign_out || (me.signed_in_by === "app_token" && !EMBEDDED));      // inside the Jobs app, that's where you sign out
  buildNav();
  route();
  startLive();
}

function buildNav() {
  const nav = $("nav");
  nav.replaceChildren();
  if (typeof workspaceNav === "function" && workspaceNav(nav)) return;       // 2026-12-23: inside a project, its own steps
  for (const s of state.me.menu) {
    nav.append(el("a", { href: "#/" + s.id, "data-screen": s.id, class: s.status === "ready" ? "" : "coming",
                         title: s.status === "ready" ? s.label : s.label + " (coming in Sprint " + s.sprint + ")" },
      el("span", { "aria-hidden": "true" }, s.icon), s.label));
  }
}

function parseHash() {
  const parts = location.hash.replace(/^#\/?/, "").split("?")[0].split("/").filter(Boolean);
  // 2026-12-23: a project's own drawings, symbols and quotes (workspace.js)
  if (parts[0] === "projects" && /^\d+$/.test(parts[1] || "") && ["plans", "symbols", "quotes"].includes(parts[2])) {
    return { screen: { plans: "plans", symbols: "reviews", quotes: "bids" }[parts[2]], page: "project_" + parts[2], arg: +parts[1] };
  }
  if (parts[0] === "projects" && /^\d+$/.test(parts[1] || "")) return { screen: "projects", page: "project", arg: +parts[1] };
  if (parts[0] === "quick" && /^\d+$/.test(parts[1] || "")) return { screen: "quick", page: "quick", arg: +parts[1] };
  if (parts[0] === "quick") return { screen: "quick", page: null, arg: null };
  // 2026-11-12: the Director's "Start a new quote or estimate" (renderStart).
  if (parts[0] === "start") return { screen: "dashboard", page: "start", arg: null };
  // Sprint 4: Jobs board is a left-menu screen; a job page hangs off it, a bid page off Bids, a guide off Help.
  if (parts[0] === "jobs" && /^\d+$/.test(parts[1] || "")) return { screen: "jobs", page: "job", arg: +parts[1] };
  if (parts[0] === "jobs") return { screen: "jobs", page: null, arg: null };
  if (parts[0] === "bids" && /^\d+$/.test(parts[1] || "")) return { screen: "bids", page: "bid", arg: +parts[1] };
  if (parts[0] === "help" && /^[a-z0-9_]+$/.test(parts[1] || "")) return { screen: "help", page: "guide", arg: parts[1] };
  // Sprint 5: a plan set's sheets, and one sheet (viewports, scales, calibration).
  if (parts[0] === "plan-sets" && /^\d+$/.test(parts[1] || "")) return { screen: "plans", page: "plan_set", arg: +parts[1] };
  if (parts[0] === "sheets" && /^\d+$/.test(parts[1] || "")) return { screen: "plans", page: "sheet", arg: +parts[1] };
  // Sprint 7: Blueprint Review for one project (review.js); ?sheet=<id>&m=<measurement> open a sheet or measurement.
  if (parts[0] === "takeoffs" && /^\d+$/.test(parts[1] || "")) return { screen: "takeoffs", page: "takeoff", arg: +parts[1] };
  // Sprint 8: one estimate (estimates.js), linked to its measurements; ?line=<id> opens that line.
  if (parts[0] === "estimates" && /^\d+$/.test(parts[1] || "")) return { screen: "estimates", page: "estimate", arg: +parts[1] };
  // Sprint 11: one plan set's symbols to check (verify.js); ?type=&status=&sheet=&sort= filter the detection panel.
  if (parts[0] === "reviews" && /^\d+$/.test(parts[1] || "")) return { screen: "reviews", page: "symbol_review", arg: +parts[1] };
  // Sprint 12: one project's plan quantities (quantities.js); ?height=&proposed=1.
  if (parts[0] === "quantities" && /^\d+$/.test(parts[1] || "")) return { screen: "takeoffs", page: "quantities", arg: +parts[1] };
  // 2026-12-11 (David): 📐 Estimate from the plans, trade by trade - sheets, measure, approve, price; ?module=<trade>.
  if (parts[0] === "plan-estimate" && /^\d+$/.test(parts[1] || "")) return { screen: "takeoffs", page: "plan_estimate", arg: +parts[1] };
  // Sprint 13: reviews on a phone or tablet (mobile.js), from the Jobs app's Estimates tab; ?kind=&estimate=&i=.
  if (parts[0] === "m" && parts[1] === "reviews") return { screen: "reviews", page: "mobile_reviews", arg: null };
  // Sprint 17: one plan revision report drawn over the sheets (reports.js); ?sheet=<n>&old=1.
  if (parts[0] === "revisions" && /^\d+$/.test(parts[1] || "")) return { screen: "reports", page: "revision", arg: +parts[1] };
  // AI Log (from the Agents screen, verify.js): what the AI was sent and what it returned; ?auto_run_id=<id> shows one run's calls.
  if (parts[0] === "agents" && parts[1] === "ai-log") return { screen: "agents", page: "ai_log", arg: null };
  // 2026-12-03 takeoff parity F5: the company's assemblies (from the Price Book); #/assemblies/<key> opens one.
  if (parts[0] === "assemblies") return { screen: "price_book", page: "assemblies", arg: parts[1] ? decodeURIComponent(parts[1]) : null };
  return { screen: parts[0] || "dashboard", page: null, arg: null };
}

let routedTo = null;
function route() {
  if (!state.me) return;
  const want = parseHash();
  const screen = state.me.menu.find(s => s.id === want.screen) || state.me.menu[0];
  state.screen = screen.id;
  state.page = want.page && PAGES[want.page] ? want.page : null;
  state.pageArg = want.arg;
  for (const a of $("nav").querySelectorAll("a")) a.classList.toggle("active", a.dataset.screen === screen.id);
  $("nav").classList.remove("open");
  // 2026-12-05 (human-style step 5): each screen draws into a box of its own inside <main>. Before, a slow screen
  // still loading when the person moved on (Price Book, then Reports) finished last and drew itself over the new one;
  // now a screen that's been left draws into a box no longer on the page, and nobody sees it.
  const shell = $("main");
  const main = el("div", { class: "view" }, el("p", { class: "muted" }, "Loading…"));
  // 2026-12-23 (David: "the screen page go to the top"): the same page drawn again stays where the person had scrolled to. It
  // keeps its height until the new one is in, so there is something to be scrolled down on.
  const y = routedTo === location.hash ? shell.scrollTop : 0;
  if (y > 0) { main.style.minHeight = shell.scrollHeight + "px"; shell.classList.add("still"); }
  routedTo = location.hash;
  state.stale = false;
  shell.replaceChildren(main);
  shell.scrollTop = y;
  if (typeof workspaceRoute === "function") workspaceRoute(want);      // 2026-12-23: which project this page belongs to
  const render = state.page ? (m => PAGES[state.page](m, state.pageArg)) : (SCREENS[screen.id] || renderComing);
  // 2026-11-21: tours no longer start on their own after a screen renders — the Director guides the work, and
  // "🎓 Show me this screen" (helpLink) starts a screen's tour when the user asks.
  Promise.resolve(render(main, screen)).catch(e => {
    if (e.status === 401) return;
    main.replaceChildren(el("h2", {}, state.page ? "Estimator" : screen.label), errorBox(e),
      el("p", {}, el("a", { href: "#/dashboard" }, "Back to the dashboard")));
  }).finally(() => { if (y > 0) setTimeout(() => { main.style.minHeight = ""; if (HOLD.seen !== main) shell.classList.remove("still"); }, 1500); });      // its slower parts are in by then
  shell.focus();
}

// ------------------------------------------------------------------ Dashboard
async function renderDashboard(main, screen) {
  const d = await api("GET", "/dashboard");
  const head = el("div", { class: "page-head" }, el("h2", {}, screen.label),
    el("div", { class: "row" },
      d.can_quick ? el("a", { class: "primary button", href: "#/start", id: "dash-start" }, "🧭 AI Director Agent — get estimate started") : null,
      el("a", { class: "button", href: "#/jobs", id: "dash-jobs" }, "📋 Jobs board"),
      d.can_quick ? el("a", { class: "button", href: "#/quick", id: "dash-quick" }, "⚡ Quick estimate") : null,
      helpLink("dashboard")));
  const tiles = el("div", { class: "tiles" },
    el("div", { class: "card tile" }, el("div", { class: "num" }, d.total), el("div", { class: "lbl" }, "estimates")),
    ...Object.entries(d.counts).map(([k, v]) =>
      el("a", { class: "card tile", href: "#/projects?status=" + k },
        el("div", { class: "num" }, v), el("div", { class: "lbl" }, words(k)))));
  const parts = [head, tiles];

  const attention = [];
  for (const e of d.attention || []) {
    attention.push(el("li", {}, el("a", { href: "#/projects/" + e.id }, e.title || "Estimate " + e.id), " — waiting for review"));
  }
  const mine = d.my_work;
  if (mine) {
    for (const e of mine.estimates) {
      attention.push(el("li", {}, el("a", { href: "#/projects/" + e.id }, e.title || "Estimate " + e.id),
        " — assigned to you" + (e.due_date ? ", due " + e.due_date : "")));
    }
    for (const n of mine.notices) {
      // A notice about a Director job opens the job, where its Approve / Send buttons are (2026-11-12, David).
      const href = n.job_id ? "#/jobs/" + n.job_id : n.estimate_id ? "#/projects/" + n.estimate_id : null;
      attention.push(el("li", {}, href ? el("a", { href }, n.message) : n.message));
    }
  }
  parts.push(el("div", { class: "card section", id: "attention" }, el("strong", {}, "Needs attention"),
    attention.length ? el("ul", { class: "checklist" }, attention) : el("p", { class: "muted" }, "Nothing waiting on you.")));

  if (d.setup && Array.isArray(d.setup.steps)) {
    const todo = d.setup.steps.filter(s => s.status !== "done");
    if (todo.length) {
      parts.push(el("div", { class: "card section" },
        el("strong", {}, "Setup checklist"),
        el("p", { class: "muted" }, "Finish setup in the 🏗 Estimator tab of AI-Prowler."),
        el("ul", { class: "checklist" }, todo.map(s => el("li", {}, (s.label || s.step) + " — " + words(s.status))))));
    }
  }
  parts.push(el("h3", {}, "Recent"), estimateTable((d.recent || []).filter(e => e.status !== "archived" && !e.newer_id)));
  // 2026-12-27: the line at the very bottom, as other AI apps have it (on a short page too: .home in app.css)
  main.classList.add("home");
  main.replaceChildren(el("div", {}, ...parts), el("p", { class: "muted small ai-foot", id: "ai-foot" }, "AI can make mistakes. Please check important information."));
}

// ------------------------------------------------------------------ Projects
async function renderProjects(main, screen) {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const status = STATUSES.includes(q.get("status")) ? q.get("status") : "";
  const list = await api("GET", "/estimates?limit=500" + (status ? "&status=" + status : ""));
  const parts = [el("div", { class: "page-head" }, el("h2", {}, screen.label),
    can("quick_estimate") ? el("a", { class: "primary button", href: "#/start", id: "projects-start" }, "🧭 AI Director Agent — get estimate started") : null,
    can("quick_estimate") ? el("a", { class: "button", href: "#/quick" }, "⚡ Quick estimate") : null,
    helpLink("projects"))];

  if (can("create_estimate")) {
    const title = el("input", { id: "new-title", placeholder: "e.g. Miller – 123 Main St", maxlength: 200, required: true });
    const addr = el("input", { id: "new-address", placeholder: "Job address", maxlength: 500 });
    const due = el("input", { id: "new-due", type: "date" });
    const btn = el("button", { class: "primary", type: "submit", id: "new-create" }, "Create project");
    // 2026-11-14, David: a new project asks which trades it quotes - one or more, all in the one quote.
    const picker = tradePicker("new", []);
    const newMsg = el("div", { id: "new-message", role: "status" });
    const form = el("form", { class: "card section", id: "new-project" },
      el("strong", {}, "New project"),
      el("div", { class: "row" }, el("label", {}, "Name", title), el("label", {}, "Address", addr),
         el("label", {}, "Due date", due)),
      el("p", { class: "muted small" }, "Which trades or services does this project need? Tick everything you're quoting — " +
        "each is priced on its own and they go out together in one quote. You can change them later on the project page."),
      picker.node, newMsg, el("div", { class: "row" }, btn));
    form.addEventListener("submit", async ev => {
      ev.preventDefault();
      const trades = picker.value();
      if (!trades.length) { newMsg.replaceChildren(el("p", { class: "error" }, "Tick at least one trade or service for this project.")); return; }
      newMsg.replaceChildren();
      btn.disabled = true;
      try {
        const est = await api("POST", "/estimates", { title: title.value, address: addr.value, due_date: due.value, trades });
        toast("Created " + est.title);
        go("#/projects/" + est.id);
      } catch (e) { if (e.status !== 401) toast(e.message); }
      finally { btn.disabled = false; }
    });
    parts.push(form);
  }

  const pick = el("select", { id: "filter-status", "aria-label": "Status" },
    el("option", { value: "" }, "All statuses"),
    STATUSES.map(s => el("option", { value: s, selected: s === status }, words(s))));
  pick.addEventListener("change", () => { location.hash = "#/projects" + (pick.value ? "?status=" + pick.value : ""); });
  const find = el("input", { id: "filter-text", type: "search", placeholder: "Filter by name or #", "aria-label": "Filter" });
  // Archived projects stay out of "All statuses"; pick Archived to see them (2026-11-12).
  let rows = status ? list.estimates : list.estimates.filter(e => e.status !== "archived");
  const hidden = list.estimates.length - rows.length;
  // 2026-12-02 (David: "I have two projects with the same name, when I try to archive the first one it archives both"):
  // they were two versions of one project. A project is listed once, as its newest version ("v2 · 1 older version");
  // "Show older versions" brings the history back, each older row saying which version replaced it.
  const byId = Object.fromEntries(list.estimates.map(e => [e.id, e]));
  const older = {};
  for (const e of list.estimates) {
    if (!e.newer_id) continue;
    let top = e, guard = 0;
    while (top.newer_id && byId[top.newer_id] && guard++ < 50) top = byId[top.newer_id];
    older[top.id] = (older[top.id] || 0) + 1;
  }
  const showOld = new URLSearchParams((location.hash.split("?")[1] || "")).get("versions") === "all";
  const oldCount = rows.filter(e => e.newer_id).length;
  if (!showOld) rows = rows.filter(e => !e.newer_id);
  const table = estimateTable(rows, { older, byId });
  const oldBox = el("input", { type: "checkbox", id: "filter-old-versions", checked: showOld });
  oldBox.addEventListener("change", () => {
    const q = new URLSearchParams((location.hash.split("?")[1] || ""));
    if (oldBox.checked) q.set("versions", "all"); else q.delete("versions");
    location.hash = "#/projects" + (q.toString() ? "?" + q : "");
  });
  find.addEventListener("input", () => {
    const t = find.value.trim().toLowerCase();
    for (const tr of table.querySelectorAll("tbody tr")) {
      tr.hidden = !!t && !tr.textContent.toLowerCase().includes(t);
    }
  });
  parts.push(el("div", { class: "row filters" }, el("label", {}, "Status", pick), el("label", {}, "Find", find),
    oldCount || showOld ? el("label", { class: "inline", title: "Older versions of a project are kept as its history; " +
      "the list shows each project once, as its newest version" }, oldBox, " Show older versions") : null), table);
  if (hidden) parts.push(el("p", { class: "muted small", id: "archived-hidden" },
    el("a", { href: "#/projects?status=archived" }, hidden + " archived project(s)"), " not shown."));
  main.replaceChildren(...parts);
}

function estimateTable(rows, versions) {
  if (!rows || !rows.length) return el("div", { class: "card empty" }, "No projects yet — create one to start.");
  const see = can("see_margins");
  // 2026-12-02: which version a row is - "v2 · 1 older version" on the newest, "v1 · replaced by v2" on an older one
  const vNote = r => {
    if (!versions) return null;
    const n = (versions.older || {})[r.id];
    if (r.newer_id) {
      const nw = (versions.byId || {})[r.newer_id];
      return el("span", { class: "muted small version-note" }, " v" + (r.revision || 1) + " · replaced by v" +
        (nw ? nw.revision : (r.revision || 1) + 1));
    }
    return n ? el("span", { class: "muted small version-note" }, " v" + (r.revision || 1) + " · " + n + " older version" +
      (n > 1 ? "s" : "")) : null;
  };
  return el("table", { class: "list clickable" },
    el("thead", {}, el("tr", {}, el("th", {}, "#"), el("th", {}, "Project"), el("th", {}, "Status"),
      el("th", {}, "Total"), el("th", {}, "Updated"))),
    el("tbody", {}, rows.map((r, i) => el("tr", { "data-id": r.id, onclick: () => go("#/projects/" + r.id) },
      el("td", {}, i + 1),   // # is the row position in the displayed list, not the estimate id (2026-11-19)
      el("td", {}, el("a", { href: "#/projects/" + r.id }, r.title || "(untitled)"), r.practice ? " 🎓" : "", vNote(r)),
      el("td", {}, el("span", { class: "status" }, words(r.status))),
      el("td", { class: "money" }, r.total_cents === undefined && !see ? "—" : money(r.total_cents)),
      el("td", {}, when(r.updated_at))))));
}

// ------------------------------------------------------------------ Project page (Sprint 2)
// The plan files' table and the buttons for all of them; drawn again by itself while files are being added.
function projectFiles(p, est) {
  const parts = [], planMsg = el("div", { id: "plan-remove-message", role: "status" });
  if (canOpen("plans") && p.plan_sets.length) parts.push(el("h4", { id: "project-files" }, "The files"));
  parts.push(planTable(p.plan_sets, planMsg, p.can_edit, est.id));
  const readAll = p.can_edit ? readAllAgainButton(p.plan_sets.filter(ps => ps.status !== "uploaded"), planMsg) : null;
  // 2026-12-23 (David: "Why do we have a separate button to find the views ... shouldn't that be part of the calibration run?"): it is now -
  // 📏 Read the scales boxes every drawing with its scale, and the AI only looks at the sheets it can't read.
  const findAll = p.can_edit && p.plan_sets.some(ps => ps.status === "processed") ? el("a", { class: "button", id: "plan-read-scales", href: "#/projects/" + est.id + "/plans?scales=1",
    title: "Finds each drawing on every sheet that still needs a scale, puts a box around it and reads its scale. You check them before anything is set." }, "📏 Find the drawings and read their scales…") : null;
  if (readAll || findAll) parts.push(el("p", { class: "row", id: "plan-reread-all-row" }, findAll, readAll));
  parts.push(planMsg);
  return parts;
}

// 2026-12-29 (David: a trade's images "available on the cell phone to view just like you did for the services"): the plan sheets with what was
// measured on them, large, one after the other. The Jobs app shows them on the job too.
function markedSheetsButton(eid) {
  const b = el("button", { type: "button", class: "button", id: "project-see-sheets", title: "The plan sheets with what was measured on them, large on the screen" }, "🗺 Marked-up drawings");
  b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      const r = await api("GET", "/job-pictures/" + eid + "/sheets");
      if (!r.sheets.length) toast("There's no drawing to show yet. The plans have to be read first.");
      else showDrawingViewer(document.body, r.sheets.map(s => () => jpFetch("/job-pictures/" + eid + "/sheet/" + s.sheet_id)), 0, r.sheets.map(s => s.name));
    } catch (e) { if (e.status !== 401) toast(e.message || String(e)); }
    b.disabled = false;
  });
  return b;
}

async function renderProject(main, id) {
  const p = await api("GET", "/estimates/" + id + "/project");
  const est = p.estimate, st = p.status;
  const services = (p.services || []).length > 0, noPlans = services && !p.plan_sets.length;      // 2026-12-28: a service job has pictures, not plans
  const parts = [
    el("div", { class: "page-head" }, el("h2", {}, est.title || "Estimate " + est.id),
      projectEditButton(est),
      el("span", { class: "status big" }, words(est.status)), helpLink("project"),
      topDeleteButton(est)),
  ];
  if (est.practice) parts.push(el("p", { class: "note" }, "🎓 Practice project — not a real job."));
  if (est.editing_warning) parts.push(el("p", { class: "note warn" }, est.editing_warning));
  const editForm = projectEditForm(est);
  if (editForm) parts.push(editForm);
  const work = p.work || [], workBox = projectWorkBox(est, p);
  if (workBox) parts.push(workBox);
  const editQs = projectEditQuestions(est, p);
  if (editQs) parts.push(editQs);
  parts.push(el("div", { class: "tiles" },
    tile(money(st.estimate.total_cents), "total"),
    Object.assign(tile(work.length, workLabel(work)), { id: "tile-trades" }),
    noPlans ? null : Object.assign(tile(p.plan_sets.length, "plan sets"), { id: "tile-plan-sets" }),
    tile(est.due_date || "—", "due"),
    est.address ? tile(est.address, "address", "wide") : null));
  if (!est.practice) parts.push(directorPanel(est.id));
  const go2 = el("p", { class: "row" });
  if (canOpen("estimates")) go2.append(el("a", { class: "button", id: "project-estimate", href: "#/estimates/" + est.id }, "🧮 Open the estimate"));
  if (canOpen("takeoffs") && p.plan_sets.length) {
    // 2026-12-11 (David): each trade measured and priced from the plans, step by step, and which sheets each one uses
    go2.prepend(el("a", { class: "primary", id: "project-plan-estimate", href: "#/plan-estimate/" + est.id }, "📐 Estimate from the plans (trade by trade)"));
    go2.append(el("a", { class: "button", id: "project-review", href: "#/takeoffs/" + est.id }, "📏 Measure from plans (takeoff)"));
  }
  if (services) go2.append(el("button", { type: "button", class: "button", id: "project-see-pictures",
    onclick: () => { const t = $("project-pictures"); if (t) t.scrollIntoView({ behavior: "smooth", block: "start" }); } }, "🗺 Pictures and maps of the job"));
  if (p.plan_sets.length) go2.append(markedSheetsButton(est.id));
  if (go2.childNodes.length) parts.push(go2);
  // 2026-12-16 (Vicki: "I don't know if I should hit Edit at the top or open estimate"): which one does what.
  if (p.editable && st.trades.length) parts.push(el("div", { class: "note", id: "project-how-to-change" },
    el("strong", {}, "🔁 Want to change this job and price it again?"),
    el("ul", { class: "plain" },
      el("li", {}, "Sizes, materials or options (the quick-estimate answers): press ✏️ Edit at the top, change the answers, then Price it. ",
        "That re-prices every line and looks up the job site's sales tax again."),
      el("li", {}, "One line, a price or a quantity — or to re-run the tax and code reviews: press 🧮 Open the estimate. ",
        "Recalculate there re-prices after price or tax changes; each review card has its own Run again button."),
      el("li", {}, "A new job-site address (different zip = different tax): ✏️ Edit, change the address and Save, then Price it."))));

  // Trades: per-trade subtotal and headline quantities (est_project_status)
  const trades = st.trades.length
    ? el("table", { class: "list", id: "trades" },
        el("thead", {}, el("tr", {}, el("th", {}, work.every(isService) ? "Service" : work.some(isService) ? "Trade or service" : "Trade"), el("th", {}, "Biggest lines"), el("th", {}, "Subtotal"))),
        el("tbody", {}, st.trades.map(t => el("tr", {},
          el("td", {}, t.name), el("td", {}, el("ul", { class: "plain" }, t.headline.map(h => el("li", {}, h)))),
          el("td", { class: "money" }, money(t.subtotal_cents))))))
    : el("div", { class: "card empty" }, work.length && work.every(isService) ? "No services priced yet. " : "No trades priced yet. ",
      el("a", { href: "#/estimates/" + est.id }, "Open the estimate"),
      " and price it there, or ", el("a", { href: "#/quick/" + est.id }, "start a quick estimate"), ".");
  const tradeHead = el("div", { class: "page-head" }, el("h3", {}, workHeading(work)),
    workBox && (p.editable || p.can_reopen) ? el("button", { class: "button", type: "button", id: "add-work", onclick: () => projectGo("work") }, "➕ Add a service or trade") : null,
    p.can_quick && p.editable ? el("a", { class: "button", href: "#/quick/" + est.id, id: "add-quick" }, "⚡ Add a quick estimate") : null,
    // 2026-12-05 (A1): a company assembly is added from here too (the estimate page opens with its form ready)
    p.editable && state.me && ["owner", "manager", "staff"].includes(state.me.role) && canOpen("estimates")
      ? el("a", { class: "button", href: "#/estimates/" + est.id + "?assembly=1", id: "add-assembly-link" }, "🧩 Add an assembly")
      : null);
  parts.push(tradeHead, trades);
  if (st.summary) parts.push(el("p", { class: "muted" }, st.summary));
  if (st.run) {
    parts.push(el("h3", {}, "Measure run"), el("table", { class: "list" },
      el("thead", {}, el("tr", {}, el("th", {}, "Trade"), el("th", {}, "State"), el("th", {}, "Next"))),
      el("tbody", {}, st.run.tasks.map(t => el("tr", {}, el("td", {}, t.module_id),
        el("td", {}, el("span", { class: "status" }, words(t.state))), el("td", {}, t.next || ""))))));
  }
  if (st.job) parts.push(el("p", { class: "muted" }, "Director: " + idWords(st.job.lane) + " lane, " + idWords(st.job.stage) +
    (st.job.waiting_on ? " — waiting on " + st.job.waiting_on : "")));

  // Plans: list + upload (Documents)
  if (services) parts.push(el("h3", { id: "project-pictures" }, "Pictures of the job"), jobPicturesCard(est, p));
  if (!noPlans) parts.push(el("h3", { id: "project-plans" }, "Plans and documents"));
  // 2026-12-23 (David: "we need thumbnails for the drawings ... the plan sheets seem disorganized"): the pictures first,
  // each opens over this page; the files themselves (status, read again, delete) are the table under them.
  if (!noPlans && canOpen("plans") && typeof drawingGallery === "function") parts.push(drawingGallery(est.id, 6));
  if (!noPlans) parts.push(el("div", { id: "project-files-part" }, ...projectFiles(p, est)));
  p.plan_sets.filter(planBusy).forEach(ps => watchPlanRead(ps.id, ps.file, est.id));   // told when done
  if (!noPlans && canOpen("takeoffs")) parts.push(madeDrawings(est.id));
  if (p.can_upload && !services) parts.push(uploadBox(est.id, p.plan_sets));
  if (canOpen("takeoffs") && !services) parts.push(aiPlansCard(est.id, p.plan_sets.length > 0));

  // History
  const hist = el("details", { class: "card section", id: "history" }, el("summary", {}, "History"));
  hist.addEventListener("toggle", async () => {
    if (!hist.open || hist.dataset.loaded) return;
    hist.dataset.loaded = "1";
    try {
      const ev = await api("GET", "/estimates/" + est.id + "/events");
      hist.append(el("ul", { class: "plain" }, ev.events.slice().reverse().map(e =>
        el("li", {}, when(e.at) + " — " + idWords(e.action || "change") + " by " + (e.actor || "?") +
          (e.on_behalf_of ? " for " + e.on_behalf_of : "")))));
    } catch (e) { hist.append(errorBox(e)); }
  });
  parts.push(hist);
  parts.push(changeFeedCard(est.id));                                // 2026-12-04 F9: the change feed, since I left
  if (state.me && state.me.role === "owner" && !est.practice) parts.push(projectAdminBox(est));
  main.replaceChildren(...parts);
  projectGo();
}

// 2026-11-24 (David: "when I click that it takes me no where. We need all the steps from the director to be a link to
// take me to the next page"): a Director step's link "#/projects/<id>?go=<part>" jumps to that part of the project page
// - plans (the upload box), trades (the trade picker), customer (the name box) - highlights it for a moment and puts
// the cursor there. The Director panel loads after the page, so it runs again once the panel is drawn.
const PROJECT_GO = {
  plans: () => { const f = $("plan-file"); return (f && (f.closest("form") || f.parentNode)) || $("project-plans") || $("job-pictures-card"); },
  trades: () => { const d = $("director-trades-edit"); if (d) d.open = true; return $("director-trades"); },
  customer: () => $("director-customer"),
  work: () => { const b = $("proj-edit-work"); if (b) { b.hidden = false; b._load(); } return b; },
  design: () => { const d = $("ai-plans"); if (d) d.open = true; return d || $("job-pictures-card"); },
};
function projectGo(want) {
  const part = want || new URLSearchParams(location.hash.split("?")[1] || "").get("go");
  if (!part || !PROJECT_GO[part]) return false;
  if (!want && state.projectWent === location.hash) return false;      // once per click, not on every panel refresh
  const target = PROJECT_GO[part]();
  if (!target) return false;                                            // not drawn yet (the Director panel): try again then
  state.projectWent = location.hash;
  target.scrollIntoView({ behavior: "smooth", block: "center" });
  target.classList.add("go-flash");
  setTimeout(() => target.classList.remove("go-flash"), 2000);
  const field = target.querySelector("input:not([type=hidden]), select, button");
  if (field && field.focus) field.focus({ preventScroll: true });
  return true;
}

// Open a step's page and light up the button it's done with (2026-12-23, David: "it did not light the button it thinks I should hit"). The
// Director's links and Lexi's list both come here. The page may still be loading, so it waits for the button.
let SHOW_WAIT = null;
function lightUp(node) {
  for (let d = node.closest("details"); d; d = d.parentElement && d.parentElement.closest("details")) d.open = true;
  node.scrollIntoView({ behavior: "smooth", block: "center" });
  node.classList.remove("show-me");
  void node.offsetWidth;                                       // starts the light again when it's asked twice
  node.classList.add("show-me");
  clearTimeout(node.showMe);
  node.showMe = setTimeout(() => node.classList.remove("show-me"), 6000);
}
function estimatorShow(link, target) {
  clearInterval(SHOW_WAIT);
  const page = link.split("?")[0], here = () => { const at = location.hash.split("?")[0]; return at === page || (page.endsWith("/symbols") && at.startsWith("#/reviews")); };      // that one goes on to the plan set
  if (location.hash !== link) location.hash = link;
  const until = Date.now() + 20000;
  const look = () => {
    const n = target && $(target);
    if (n && n.getClientRects().length && here()) { clearInterval(SHOW_WAIT); lightUp(n); return true; }
    if (Date.now() > until || (Date.now() > until - 19000 && !here())) clearInterval(SHOW_WAIT);      // not there, or the person went on
    return false;
  };
  // On another page the button of the one being left can still be there for a moment, so the first look waits.
  SHOW_WAIT = setInterval(look, 200);
}

// ✨ AI design: describe the job (2026-11-24, David: "If the user does not have plans I want the user to be able to use AI
// Design button so the user can just describe the plans and have AI Design it for him" - every trade, as a drawn plan).
// The AI lays out the job from the description, the app draws the sheets (site, floor, foundation, roof, demolition),
// the person looks them over and changes them in plain words, and approving makes them the project's plans: read,
// measured, approved and priced like a designer's (estimator/design/runs.py, trade "plans"; /design/<id>/plans).
const AIP = { draft: {}, open: {} };
function aiPlansCard(eid, hasPlans) {
  if (AIP.eid !== eid) AIP.draft = {};
  AIP.eid = eid; AIP.fresh = false;
  // open when there are no plans yet; after that it stays the way the person left it (the page redraws often)
  const open = AIP.open[eid] !== undefined ? AIP.open[eid] : !hasPlans;
  const card = el("details", { class: "card section", id: "ai-plans", open: open ? "" : null },
    el("summary", {}, el("strong", {}, "✨ AI design: describe the job"),
      el("span", { class: "muted small" }, hasPlans ? " — or start from a description instead of the plans"
        : " — no plans? Describe it and the AI draws them")),
    el("div", { id: "ai-plans-body" }, el("p", { class: "muted small" }, "Loading…")));
  card.addEventListener("toggle", () => { AIP.open[eid] = card.open; });
  aiPlansLoad(eid);
  return card;
}

async function aiPlansLoad(eid) {
  const before = AIP.eid === eid ? aiPlansJob() : null;
  try { AIP.d = await api("GET", "/design/" + eid); }
  catch (e) { if (e.status === 401) return; AIP.d = { error: e }; }
  aiPlansDraw();
  // 2026-11-25: the drawing goes on the project while the job runs, so the page can redraw (and load the card again)
  // just as it finishes - the finish is still announced, once
  const j = aiPlansJob();
  if (before && before.status === "working" && j && j.status !== "working") aiPlansFinished(j);
}

function aiPlansFinished(j) {
  const key = [AIP.eid, j.id, j.rev, j.status, j.approved_at || ""].join(":");
  if (AIP.announced === key) return;
  AIP.announced = key;
  if (j.status === "approved") aiPlansApproved(j);
  else if (j.status === "proposed") aiPlansReady(j);
  else if (j.status === "failed") { aiPlansShow(); toast("The AI design didn't finish — see why in ✨ AI design."); }
}

function aiPlansJob() { return AIP.d && AIP.d.designs ? AIP.d.designs.plans : null; }

function aiPlansKeep(t, key) {
  if (AIP.draft[key] !== undefined) t.value = AIP.draft[key];
  t.addEventListener("input", () => { AIP.draft[key] = t.value; });
  return t;
}

function aiPlansDraw() {
  const body = $("ai-plans-body");
  if (!body) return;
  const d = AIP.d;
  if (d.error) { body.replaceChildren(errorBox(d.error)); return; }
  const j = aiPlansJob();
  aiPlansBadge(j);
  const parts = [el("p", { class: "muted small" },
    "Say what the job is in your own words — sizes, materials, where things go — and pick what AI design does: " +
    "draw the plans (site plan, floor plan, foundation, roof, demolition — whatever the job needs; each drawing goes on " +
    "the Measure screen right away and every trade is measured from it), price the estimate (it fills in each trade from " +
    "your description — a demolition job needs no drawing), and include permits and inspections. You look it over and " +
    "change it in plain words — nothing is priced until you approve it. " +
    "Uses the agent API key" + (d.ai_label ? " (" + d.ai_label + ")" : "") + ".")];
  if (!d.ai_on) parts.push(el("p", { class: "note warn small", id: "ai-plans-off" }, d.why_off));
  parts.push(el("div", { id: "ai-plans-msg", role: "status" }));
  if (j && j.status === "working") {
    parts.push(aiPlansBusy(j));
  } else if (j && (j.status === "proposed" || j.status === "approved") && !AIP.fresh) {
    parts.push(...aiPlansResult(j, d));
  } else {
    if (j && j.status === "failed") parts.push(el("p", { class: "error", id: "ai-plans-failed" }, "The last design didn't finish: " + j.error));
    parts.push(d.can_run ? aiPlansForm(j, d) : el("p", { class: "muted small" }, "An owner or estimator can start an AI design."));
  }
  if (!(j && j.status === "working")) { clearInterval(AIP.tick); AIP.since = null; }
  body.replaceChildren(...parts);
  aiPlansPoll();
}

// 2026-11-25 (David: "it would be nice if there is an AI Busy so the user knows that its working"): the same blue
// "working, please wait" banner as AI Auto Measure/Count, with what the AI is doing and how long it has been at it.
function aiPlansBusy(j) {
  if (!AIP.since) AIP.since = Date.now();
  const clock = el("span", { id: "ai-plans-clock" }, "0:00");
  const tickNow = () => {
    const s = Math.max(0, Math.round((Date.now() - AIP.since) / 1000));
    const c = $("ai-plans-clock");
    if (c) c.textContent = Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
    else clearInterval(AIP.tick);
  };
  clearInterval(AIP.tick);
  AIP.tick = setInterval(tickNow, 1000);
  setTimeout(tickNow, 0);
  const approving = (j.step || "").startsWith("approving");
  return el("div", { class: "bp-running", id: "ai-plans-working", role: "status", "aria-live": "polite" },
    el("span", { class: "bp-spinner", "aria-hidden": "true" }),
    el("div", {},
      el("strong", {}, approving ? "⏳ Making them the project's plans…" : "⏳ AI busy — drawing your plans…"),
      el("div", { id: "ai-plans-step" }, (j.step ? j.step.charAt(0).toUpperCase() + j.step.slice(1) : "The AI is working") + " · ", clock),
      el("div", { class: "muted small" }, approving ? "Reading, measuring and pricing — a few seconds."
        : "Usually under a minute. You can keep working or leave this page — the plans open here when they're ready, and the 🧭 Director says so too.")));
}

// The card's heading says where the design is, so it shows with the card closed too
function aiPlansBadge(j) {
  const s = $("ai-plans") && $("ai-plans").querySelector("summary");
  if (!s) return;
  let b = $("ai-plans-badge");
  if (!b) {
    b = el("span", { id: "ai-plans-badge", class: "chip" });
    // 2026-11-27 (David: "when I hit the plans ready look them over button it takes me to a blank page with no
    // drawings"): the chip sits in the card's heading, so a click folded the card shut. It opens the card and the
    // newest drawing now (the rest of the heading still folds and unfolds the card).
    b.addEventListener("click", ev => {
      const cur = aiPlansJob();
      if (!cur || !["proposed", "approved"].includes(cur.status)) return;      // busy or failed: just the heading
      ev.preventDefault();
      ev.stopPropagation();
      aiPlansShow();
      const i = (cur.sheets || []).findIndex(x => x.ready);       // nothing drawn (2026-11-27): the card shows the answers
      if (i >= 0 && !$("bp-wiring-viewer")) aiPlansView(i);
    });
    s.append(" ", b);
  }
  const drawn = !!(j && (j.sheets || []).length);
  const st = j ? (j.status === "working" ? ["⏳ AI busy", "busy"]
    : j.status === "proposed" ? [drawn ? "✅ Plans ready — look them over" : "✅ Ready — look it over", "ready"]
    : j.status === "approved" ? ["Approved", "done"] : j.status === "failed" ? ["⚠ Didn't finish", "failed"] : null) : null;
  b.hidden = !st;
  if (st) { b.textContent = st[0]; b.dataset.state = st[1]; }
  const canLook = !!(j && ["proposed", "approved"].includes(j.status));
  b.classList.toggle("link", canLook);
  if (canLook) { b.setAttribute("role", "button"); b.title = drawn ? "Open the newest drawing" : "Open AI design"; }
  else { b.removeAttribute("role"); b.removeAttribute("title"); }
}

function aiPlansForm(j, d) {
  const ex = (d.trades.find(t => t.id === "plans") || {}).example || "";
  // 2026-11-25 (David: "I took a screen clip of the area where I want a fence ... there is no way to Ctrl V add an image"):
  // screenshots and photos go with the description - 📎 or pasted into the box, the same as AI design on Measure
  const req = designPaste(aiPlansKeep(el("textarea", { id: "ai-plans-request", rows: "5", maxlength: "3000",
    placeholder: "e.g. " + ex + "  —  paste a screenshot here (Ctrl+V): an aerial view with the fence line marked, a plot plan…" },
    (j && j.request) || ""), "request"), "plans-start");
  const specs = aiPlansKeep(el("textarea", { id: "ai-plans-specs", rows: "3", maxlength: "3000",
    placeholder: "e.g. posts 8 ft on center, cap and trim on the fence, 4 in slab with a thickened edge, 4:12 roof" },
    (j && j.specs) || ""), "specs");
  // 2026-11-27 (David: "The draw the plans button should say run AI Design and add a selection to draw plans and other
  // options like include pricing and inspections and that would help the user control what gets done"): what it does is
  // picked here, so the button says what it is
  const go = el("button", { class: "primary", type: "button", id: "ai-plans-go", disabled: d.ai_on ? null : "" }, "✨ Run AI design");
  go.addEventListener("click", () => aiPlansStart(go, req, specs));
  const back = AIP.fresh && j ? el("button", { class: "button", type: "button", id: "ai-plans-back" }, "Back to the design") : null;
  if (back) back.addEventListener("click", () => { AIP.fresh = false; aiPlansDraw(); });
  return el("div", { id: "ai-plans-form" },
    el("label", { for: "ai-plans-request", class: "small" }, "Describe the job"), req, designShotBox("plans-start"),
    el("details", { id: "ai-plans-specs-box", open: (j && j.specs) ? "" : null },
      el("summary", { class: "small" }, "Specs and preferences (optional)"), specs),
    aiPlansDoBox(AIP.fresh ? null : j, d), el("div", { class: "row" }, go, back), aiPlansAutoBox(j));
}

// What ✨ Run AI design does (2026-11-27): draw the plans, price the estimate, permits and inspections. Starts from this
// project's last choices, else the defaults (no drawing for a demolition-only job); what's ticked here is kept while the
// page redraws.
const AIP_DO = [
  ["draw", "📐 Draw the plans", "Draw the sheets the job needs and put them on the Measure screen; every trade they show is measured from them."],
  ["price", "💲 Price the estimate", "Fill in each of the project's trades from your description (square feet, counts, choices) and price them when you approve — a trade the drawing measures is priced from the drawing."],
  ["permits", "📋 Include permits and inspections", "Answer each trade's permit and inspection questions as this job needs them. Off: they stay as the estimate has them."]];
function aiPlansDoValues(j, d) {
  const base = (j && j.do) || (d && d.do_default) || { draw: true, price: true, permits: false };
  return { ...base, ...(AIP.doDraft || {}) };
}
function aiPlansDoBox(j, d) {
  const v = aiPlansDoValues(j, d);
  const boxes = AIP_DO.map(([k, label, help]) => {
    const box = el("input", { type: "checkbox", id: "ai-plans-do-" + k, checked: v[k] ? "" : null });
    box.addEventListener("change", () => {
      AIP.doDraft = { ...(AIP.doDraft || {}), [k]: box.checked };
      const say = $("ai-plans-do-none");
      if (say) say.hidden = !!(aiPlansDo().draw || aiPlansDo().price);
    });
    return el("label", { class: "small", title: help }, box, " " + label);
  });
  return el("fieldset", { class: "ai-plans-do", id: "ai-plans-do" },
    el("legend", { class: "small" }, "What should AI design do?"), ...boxes,
    el("span", { class: "note warn small", id: "ai-plans-do-none", hidden: (v.draw || v.price) ? "" : null },
      "Pick Draw the plans, Price the estimate, or both."));
}
function aiPlansDo() {
  const out = {};
  for (const [k] of AIP_DO) {
    const box = $("ai-plans-do-" + k);
    if (box) out[k] = box.checked;
  }
  return out;
}

const AIP_COUNTS = [["fence_lf", " ft of fence"], ["gates", " gates"], ["zones_sqft", " sq ft of planting"],
  ["concrete_sqft", " sq ft of flatwork"], ["rooms", " rooms"], ["floor_sqft", " sq ft floor"], ["doors", " doors"],
  ["windows", " windows"], ["fixtures", " fixtures"], ["slab_sqft", " sq ft slab"], ["roof_squares", " roofing squares"],
  ["demolition", " demolition items"]];

function aiPlansResult(j, d) {
  const ds = j.design || {}, c = j.counts || {}, eid = AIP.eid;
  const out = [];
  if (j.status === "approved") out.push(el("p", { class: "ok", id: "ai-plans-approved" },
    "✅ " + ((j.approval && j.approval.say) || "Approved — these are the project's plans now.")));
  if (j.status === "approved" && j.error) out.push(el("p", { class: "note warn small", id: "ai-plans-todo" }, j.error));
  const onScreen = aiPlansOnScreen(j);
  if (onScreen) out.push(onScreen);
  out.push(el("p", { id: "ai-plans-summary" }, el("strong", {}, ds.summary || "The AI's plans"),
    el("span", { class: "muted small" }, " · revision " + j.rev)));
  out.push(el("div", { class: "chips", id: "ai-plans-counts" },
    ...AIP_COUNTS.filter(([k]) => c[k]).map(([k, w]) => el("span", { class: "chip" }, c[k] + w))));
  const answers = aiPlansAnswers(j);
  if (answers) out.push(answers);
  const sheets = j.sheets || [];
  if (sheets.length) out.push(el("p", { class: "small", id: "ai-plans-sheets-say" },
    el("strong", {}, "📐 " + sheets.length + " sheet" + (sheets.length === 1 ? "" : "s") + " drawn"),
    " — click one to look at it (zoom, move around, ⬇ download the DXF)."));
  out.push(el("div", { class: "row", id: "ai-plans-sheets" }, ...sheets.map((s, i) => {
    const b = el("button", { class: i === 0 ? "primary" : "button", type: "button", id: "ai-plans-sheet-" + s.key,
      disabled: s.ready ? null : "" }, "👁 " + s.title);
    b.addEventListener("click", () => aiPlansView(i));
    return b;
  })));
  out.push(designFindings(j));
  const notes = [...(ds.assumptions || []).map(a => "Assumed: " + a), ...(ds.notes || [])];
  if (notes.length) out.push(el("details", { id: "ai-plans-notes" }, el("summary", { class: "small" }, "Assumptions and notes (" + notes.length + ")"),
    el("ul", { class: "small" }, ...notes.map(n => el("li", {}, n)))));
  if ((ds.changes || []).length && j.rev > 1) out.push(el("div", { class: "small", id: "ai-plans-changes" },
    el("strong", {}, "What changed: "), el("ul", {}, ...ds.changes.map(x => el("li", {}, x)))));
  if (d.can_run) out.push(aiPlansActions(j, eid));
  if (j.cost_usd) out.push(el("p", { class: "muted small", id: "ai-plans-cost" },
    "AI cost of this design: $" + (j.cost_usd || 0).toFixed(2) + (j.model ? " (" + j.model + ")" : "") +
    " · " + (j.revisions || []).length + " revision" + ((j.revisions || []).length === 1 ? "" : "s")));
  return out;
}

// 2026-11-27: what AI design filled in for the estimate (Price the estimate) - priced when it's approved
function aiPlansAnswers(j) {
  const ta = j.trade_answers || [];
  const drawn = (j.sheets || []).length > 0;
  if (!ta.length) {
    if (!drawn && (j.do || {}).price) return el("p", { class: "note warn small", id: "ai-plans-answers-none" },
      "AI design didn't fill in any trade from the description — say more about the job (sizes, counts, what comes out), or fill the trades in on the estimate.");
    return null;
  }
  return el("div", { id: "ai-plans-answers" },
    el("p", { class: "small" }, el("strong", {}, "💲 Fills in the estimate"),
      j.status === "approved" ? " — priced when you approved it." : " — priced when you approve it" +
        (drawn ? " (a trade the drawing measures is priced from the drawing)." : ".")),
    ...ta.map(t => el("details", { class: "ai-plans-trade", id: "ai-plans-answers-" + t.trade, open: "" },
      el("summary", { class: "small" }, el("strong", {}, t.name), el("span", { class: "muted" }, " · " + t.answers.length + " answer" + (t.answers.length === 1 ? "" : "s"))),
      el("table", { class: "small" }, el("tbody", {}, ...t.answers.map(a => el("tr", {},
        el("td", { class: "muted" }, a.label), el("td", {}, a.value))))))));
}

function aiPlansView(i) {
  const j = aiPlansJob(), s = (j.sheets || [])[i], n = (j.sheets || []).length;
  if (!s) return;
  openDrawingViewer({
    title: "AI design — " + s.title + " (revision " + j.rev + ")",
    url: "/design/" + AIP.eid + "/plans/sheet/" + s.key + "/svg",
    download: b => aiPlansDownload(b, s.key),
    other: n > 1 ? { label: "▶ Next sheet", title: "Show the next sheet", go: () => aiPlansView((i + 1) % n) } : null });
}

// 2026-12-02 (David: "I have to go all the way back to measure and click on the electrical drawing then click on wiring to
// see it ... all the drawing should be there easy to find ... for all trades"): the drawings the app made for this project
// (wiring drawing and schematic, AI designs not approved yet) listed under Plans and documents, each one click to view or
// download. Uploaded plans and approved AI designs are plan sets, so they're in the table above already.
function madeDrawings(eid) {
  const box = el("div", { id: "project-drawings" });
  (async () => {
    let d;
    try { d = await api("GET", "/drawings/" + eid); } catch (e) { if (e.status !== 401) box.replaceChildren(errorBox(e)); return; }
    const rows = d.drawings || [];
    if (!rows.length) return;                                   // nothing made yet: no empty table
    box.replaceChildren(
      el("p", { class: "muted small" }, "Drawings made from this project (wiring runs and AI designs):"),
      el("table", { class: "list", id: "project-drawings-table" },
        el("thead", {}, el("tr", {}, el("th", {}, "Drawing"), el("th", {}, "Trade"), el("th", {}, "Made"), el("th", {}, ""))),
        el("tbody", {}, rows.map(r => {
          const view = el("button", { class: "button", type: "button", "data-drawing": r.key }, "👁 View");
          view.addEventListener("click", () => openDrawings(eid, { key: "d" + r.key }));      // 2026-12-23: one viewer for all
          const dl = el("button", { class: "button", type: "button", title: "Save it as a DXF for any CAD program" }, "⬇ DXF");
          dl.addEventListener("click", () => downloadDrawing(dl, r.dxf));
          // 2026-12-02 (David): the same drawing as a PDF too - to print, email or open on any phone
          const pdf = el("button", { type: "button", class: "button", "data-drawing-pdf": r.key,
                                     title: "Save it as a PDF - to print, email, or open on any phone or PC" }, "⬇ PDF");
          pdf.addEventListener("click", () => downloadDrawing(pdf, "/drawings/" + eid + "/" + r.key + "/pdf", "drawing.pdf"));
          return el("tr", {},
            el("td", {}, el("strong", {}, r.title), el("div", { class: "muted small" }, r.note || "")),
            el("td", {}, idWords(r.trade)),
            el("td", {}, r.made_at ? new Date(r.made_at).toLocaleString() : ""),
            el("td", {}, view, " ", dl, " ", pdf));
        }))),
      // 2026-12-02 (David): every drawing is also saved as a DXF in the project's folder, next to its plans and quotes
      d.folder ? el("p", { class: "muted small", id: "project-drawings-folder" },
        "A copy of each drawing is saved automatically in " + d.folder + " (the DXF right away; the PDF the first time " +
        "you download it)") : null);
  })();
  return box;
}

async function downloadDrawing(btn, path, fallbackName) {
  btn.disabled = true;
  const label = btn.textContent;
  if (path.endsWith("/pdf")) btn.textContent = "⏳ Making PDF…";       // the first time takes a few seconds
  try {
    const opts = { credentials: "same-origin", headers: {} };
    if (APP_TOKEN) opts.headers["Authorization"] = "Bearer " + APP_TOKEN;
    const r = await fetch(API + path, opts);
    if (!r.ok) {
      let data = null;
      try { data = await r.json(); } catch (e) { data = null; }
      throw new ApiError(r.status, data);
    }
    const name = ((r.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/) || [])[1]
      || fallbackName || "drawing.dxf";
    const url = URL.createObjectURL(await r.blob());
    const a = el("a", { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (e) {
    if (e.status !== 401) toast("The download didn't work — " + (e.message || "unknown error"));
  } finally { btn.disabled = false; btn.textContent = label; }
}

async function aiPlansDownload(btn, key) {
  btn.disabled = true;
  try {
    const opts = { credentials: "same-origin", headers: {} };
    if (APP_TOKEN) opts.headers["Authorization"] = "Bearer " + APP_TOKEN;
    const r = await fetch(API + "/design/" + AIP.eid + "/plans/sheet/" + key, opts);
    if (!r.ok) {
      let data = null;
      try { data = await r.json(); } catch (e) { data = null; }
      throw new ApiError(r.status, data);
    }
    const name = ((r.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/) || [])[1] || "ai_plans_" + key + ".dxf";
    const url = URL.createObjectURL(await r.blob());
    const a = el("a", { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (e) {
    if (e.status !== 401) toast("The download didn't work — " + (e.message || "unknown error"));
  } finally { btn.disabled = false; }
}

// 2026-11-25 (David: "lets always show the latest drawing ... the user still need to approve the new drawing, dont auto
// approve unless the user selects that and also conform to the keep approved items on rerun"): every drawing goes on the
// Measure screen at once and waits for approval. The page sends Measure's "Keep approved items on rerun" (remembered in
// this browser) and this project's "Approve each new drawing automatically".
function aiPlansKeepApproved() {
  if (typeof keepApproved === "function") return keepApproved();
  try { return localStorage.getItem("est_auto_keep_approved") !== "0"; } catch (e) { return true; }
}
function aiPlansOptions() {
  const box = $("ai-plans-auto");
  const j = aiPlansJob();
  // 2026-11-27: and what it does (only the choices on the page - the job keeps the rest)
  return { keep_approved: aiPlansKeepApproved(), auto_approve: box ? box.checked : !!(j && j.auto_approve), ...aiPlansDo() };
}
function aiPlansAutoBox(j) {
  const box = el("input", { type: "checkbox", id: "ai-plans-auto", checked: j && j.auto_approve ? "" : null });
  return el("label", { class: "small", id: "ai-plans-auto-row",
    title: "Off: each new design waits for you to approve it. On: it's approved as soon as it's ready (measured, approved and priced, as you picked above)." },
    box, " Approve each new design automatically");
}
function aiPlansOnScreen(j) {
  const p = j.placed;
  if (j.status !== "proposed" || !p || p.rev !== j.rev) return null;
  const go = location.hash.startsWith("#/takeoffs/") ? null
    : el("a", { href: "#/takeoffs/" + AIP.eid, id: "ai-plans-measure-link" }, "📏 See it in Measure");
  return el("p", { class: "note warn small", id: "ai-plans-on-screen" },
    el("strong", {}, "📏 Revision " + j.rev + " is on the Measure screen now — not approved yet. "),
    "Its measurements wait for your review" + (p.gone ? " (" + p.gone + " approved item(s) aren't on it any more — they're taken off when you approve)" : "") +
    ". Approve it to price it" + (j.approved_rev ? "; 🗑 Discard puts revision " + j.approved_rev + " back" : "") + ". ", go);
}

function aiPlansActions(j, eid) {
  const text = designPaste(aiPlansKeep(el("textarea", { id: "ai-plans-change", rows: "3", maxlength: "3000",
    placeholder: j.errors ? "e.g. fix the errors" : "e.g. make the fence 8 ft tall · move the drive gate to the left side · add a 10 x 12 patio off the back door · or paste a marked-up screenshot (Ctrl+V)" }),
    "change"), "plans-change");
  const change = el("button", { class: "button", type: "button", id: "ai-plans-change-go" }, "✏️ Make the change");
  change.addEventListener("click", () => aiPlansPost(change, "change",
    { text: text.value, images: designShots("plans-change").map(s => s.url), ...aiPlansOptions() },
    () => { AIP.draft.change = ""; RV.designShotList["plans-change"] = []; }));
  const approve = el("button", { class: "primary", type: "button", id: "ai-plans-approve",
    disabled: j.can_approve ? null : "", title: j.errors ? "Fix the errors first (ask for it above)" : null },
    j.status === "approved" ? "✅ Approved" : (j.sheets || []).length ? "✅ Approve this drawing" : "✅ Approve and price");
  approve.addEventListener("click", () => aiPlansApprove(approve, false));
  const fresh = el("button", { class: "button", type: "button", id: "ai-plans-new" }, "＋ Start over");
  fresh.addEventListener("click", () => { AIP.fresh = true; aiPlansDraw(); });
  const drop = el("button", { class: "button", type: "button", id: "ai-plans-discard",
    title: j.approved_rev ? "Forget this drawing and put the approved one (revision " + j.approved_rev + ") back" : "Forget this drawing" }, "🗑 Discard");
  drop.addEventListener("click", () => aiPlansPost(drop, "discard", {}, () => {
    toast(j.approved_rev ? "Discarded — revision " + j.approved_rev + " is back on the Measure screen." : "Discarded.");
    if (location.hash.startsWith("#/takeoffs/" + AIP.eid) && typeof reloadReview === "function") reloadReview();
  }));
  // 2026-11-25: the page can redraw while the approve question is up (the new drawing's sheets finish reading) -
  // the question stays, for the same drawing
  const ask = AIP.ask && AIP.ask.key === aiPlansAskKey(j) && j.status === "proposed" ? AIP.ask : null;
  if (ask) approve.disabled = true;
  return el("div", { id: "ai-plans-actions" },
    el("label", { for: "ai-plans-change", class: "small" }, "Change it in plain words"), text, designShotBox("plans-change"),
    aiPlansDoBox(j, AIP.d),                 // 2026-11-27: a change can draw the plans, price the estimate or not, too
    el("div", { class: "row" }, change, approve, fresh, j.status === "proposed" ? drop : null), aiPlansAutoBox(j),
    el("div", { id: "ai-plans-confirm-slot" }, ask ? aiPlansConfirmBox(ask.question, approve) : null));
}

function aiPlansAskKey(j) { return [AIP.eid, j.id, j.rev].join(":"); }

function aiPlansConfirmBox(question, btn) {
  const yes = el("button", { class: "primary", type: "button", id: "ai-plans-confirm" }, "Yes, approve them");
  const no = el("button", { class: "button", type: "button", id: "ai-plans-confirm-cancel" }, "Cancel");
  yes.addEventListener("click", () => aiPlansApprove(yes, true));
  no.addEventListener("click", () => {
    AIP.ask = null;
    const slot = $("ai-plans-confirm-slot");
    if (slot) slot.replaceChildren();
    const b = $("ai-plans-approve");
    if (b) b.disabled = false;
  });
  return el("div", { class: "confirm", id: "ai-plans-confirm-box" }, el("p", {}, el("strong", {}, question)),
    el("div", { class: "row" }, yes, no));
}

async function aiPlansStart(btn, req, specs) {
  const doing = aiPlansDo();
  if (doing.draw === false && doing.price === false) {                     // 2026-11-27: it has to do something
    toast("Pick what AI design should do: Draw the plans, Price the estimate, or both.");
    return;
  }
  await aiPlansPost(btn, "", { request: req.value, specs: specs.value, images: designShots("plans-start").map(s => s.url),
                               ...aiPlansOptions() },
    () => { AIP.fresh = false; AIP.draft = {}; AIP.doDraft = null; RV.designShotList["plans-start"] = []; });
}

// start / change / discard: the job comes back (working while the AI thinks); the card polls until it's done
async function aiPlansPost(btn, action, body, after) {
  const msg = $("ai-plans-msg");
  btn.disabled = true;
  if (msg) msg.replaceChildren();
  try {
    const r = await api("POST", "/design/" + AIP.eid + "/plans" + (action ? "/" + action : ""), body);
    AIP.d.designs = AIP.d.designs || {};
    AIP.d.designs.plans = r.design;
    if (after) after();
    aiPlansDraw();
    const busy = $("ai-plans-working");                               // the AI is on it: show that, right where they look
    if (busy) busy.scrollIntoView({ behavior: "smooth", block: "center" });
  } catch (e) {
    if (e.status !== 401 && $("ai-plans-msg")) $("ai-plans-msg").replaceChildren(errorBox(e));
    btn.disabled = false;
  }
}

async function aiPlansApprove(btn, confirmed) {
  const slot = $("ai-plans-confirm-slot"), msg = $("ai-plans-msg");
  btn.disabled = true;
  msg.replaceChildren();
  try {
    const r = await api("POST", "/design/" + AIP.eid + "/plans/approve",
      { keep_approved: aiPlansKeepApproved(), ...(confirmed ? { confirm: true } : {}) });
    if (r.needs_confirmation) {
      const j = aiPlansJob();
      AIP.ask = j ? { key: aiPlansAskKey(j), question: r.question } : null;
      const now = $("ai-plans-confirm-slot") || slot;                     // the card may have been drawn again meanwhile
      now.replaceChildren(aiPlansConfirmBox(r.question, btn));
      const yes = $("ai-plans-confirm");
      if (yes) yes.focus();
      return;
    }
    AIP.ask = null;
    AIP.d.designs.plans = r;
    aiPlansDraw();
    if (r.status === "approved") aiPlansApproved(r);
  } catch (e) {
    if (e.status !== 401) ($("ai-plans-msg") || msg).replaceChildren(errorBox(e));
    btn.disabled = false;
    const b = $("ai-plans-approve");
    if (b) b.disabled = false;
  }
}

// Approved: the plans, trades and totals on this page changed - draw the page again (the card stays open)
// The card is on the project page, and (2026-11-25) in the ✨ AI design window on the Measure screen
function aiPlansHere(eid) {
  const h = location.hash;
  return h.startsWith("#/projects/" + eid) || h.startsWith("#/takeoffs/" + eid);
}

function aiPlansApproved(j) {
  toast((j.approval && j.approval.say) || "Approved — the plans are the project's plans now.");
  if (location.hash.startsWith("#/takeoffs/" + AIP.eid)) {            // Measure: the new plans, sheets and drawing show
    if (typeof reloadReview === "function") reloadReview();           // (2026-11-25: not only the measurements list)
    return;
  }
  if (location.hash.startsWith("#/projects/" + AIP.eid)) {
    state.projectWent = location.hash;                                 // don't jump around the page again
    AIP.open[AIP.eid] = true;                                          // the card stays open to show what was done
    route();
  }
}

function aiPlansPoll() {
  clearTimeout(AIP.timer);
  const j = aiPlansJob();
  if (!j || j.status !== "working") return;
  const eid = AIP.eid;
  AIP.timer = setTimeout(async () => {
    if (AIP.eid !== eid || !aiPlansHere(eid) || !$("ai-plans-body")) return;                     // left the page
    try {
      const r = await api("GET", "/design/" + eid + "/plans");
      AIP.d.designs.plans = r.design;
      aiPlansDraw();
      // approved: by the person, or as soon as it was drawn (Approve each new drawing automatically)
      if (r.design && r.design.status !== "working") aiPlansFinished(r.design);
    } catch (e) { if (e.status === 401) return; aiPlansPoll(); }
  }, 2000);
}

// Open the card and bring it into view, highlighted for a moment
function aiPlansShow() {
  const card = $("ai-plans");
  if (!card) return;
  card.open = true;
  AIP.open[AIP.eid] = true;
  card.scrollIntoView({ behavior: "smooth", block: "start" });
  card.classList.add("go-flash");
  setTimeout(() => card.classList.remove("go-flash"), 2500);
}

// 2026-11-25 (David: "where is the plan that I can look at, the user is not notified of a plan to look at"): when the
// AI's plans (or a change) are ready, the card opens with them and the first sheet opens in the viewer by itself.
async function aiPlansReady(j) {
  const drawn = (j.sheets || []).length > 0;
  toast(!drawn ? (j.rev > 1 ? "✅ The AI made the change — look over what it filled in, then approve it to price it."
                            : "✅ AI design is ready — look over what it filled in for the estimate, then approve it to price it.")
    : j.rev > 1 ? "✅ The AI made the change — here's the new plan. It's on the Measure screen; approve it to price it."
    : "✅ The AI's plans are ready — here they are. They're on the Measure screen; approve them to price them.");
  // Measure: the new drawing is the one there now (2026-11-25) - the screen shows it (the design window stays open),
  // then the plan opens on top
  if (location.hash.startsWith("#/takeoffs/" + AIP.eid) && typeof reloadReview === "function") {
    try { await reloadReview(); } catch (e) { /* the screen stays as it was; the plan still opens */ }
  }
  aiPlansShow();
  if (!$("bp-wiring-viewer") && (j.sheets || []).some(s => s.ready)) aiPlansView((j.sheets || []).findIndex(s => s.ready));
}

// Archive / restore / delete the project (owner; 2026-11-12, David). Every action asks first; delete needs the name.
// Top-of-page Delete button (2026-11-17, David): the admin box sits at the bottom of the
// page and owners could not find it. This button reuses the existing delete flow exactly:
// it scrolls to the admin box and clicks #proj-delete, so the endpoint and the
// type-the-name confirm are unchanged.
function topDeleteButton(est) {
  if (!state.me || state.me.role !== "owner" || est.practice) return null;
  const b = el("button", { class: "button danger", type: "button", id: "proj-delete-top" }, "🗑 Delete…");
  b.addEventListener("click", () => {
    const box = $("project-admin");
    if (box) box.scrollIntoView({ behavior: "smooth", block: "start" });
    const del = $("proj-delete");
    if (del) del.click();
  });
  return b;
}

// Fix the project's name, address or due date in place (2026-11-17, David: a typo in the title
// had no fix except re-running the quick estimate, which made a duplicate). Owner and estimator
// only; the form sits at the top of the page, hidden until Edit is clicked. Saving re-renders
// the page; nothing priced changes, so no confirm is needed.
function projectEditButton(est) {
  if (!can("edit_estimate")) return null;
  const b = el("button", { class: "button", type: "button", id: "proj-edit-top" }, "✏️ Edit");
  b.addEventListener("click", () => {
    const form = $("proj-edit");
    if (!form) return;
    form.hidden = false;
    const qs = $("proj-edit-questions");
    if (qs) { qs.hidden = false; if (qs._load) qs._load(); }
    const wb = $("proj-edit-work");
    if (wb) { wb.hidden = false; wb._load(); }
    form.scrollIntoView({ behavior: "smooth", block: "start" });
    const title = $("proj-edit-title");
    if (title) title.focus();
  });
  return b;
}

function projectEditForm(est) {
  if (!can("edit_estimate")) return null;
  const title = el("input", { id: "proj-edit-title", maxlength: 200, required: true, "aria-label": "Project name" });
  title.value = est.title || "";
  const addr = el("input", { id: "proj-edit-address", maxlength: 500, "aria-label": "Address" });
  addr.value = est.address || "";
  const dueOk = /^\d{4}-\d{2}-\d{2}$/.test(est.due_date || "");
  const due = el("input", { id: "proj-edit-due", type: "date", "aria-label": "Due date" });
  if (dueOk) due.value = est.due_date;
  const msg = el("div", { id: "proj-edit-message", role: "status" });
  const save = el("button", { class: "primary", type: "submit", id: "proj-edit-save" }, "Save changes");
  const cancel = el("button", { class: "button", type: "button", id: "proj-edit-cancel" }, "Cancel");
  const form = el("form", { class: "card section", id: "proj-edit", hidden: true },
    el("strong", {}, "Edit this project"),
    el("div", { class: "row" }, el("label", {}, "Name", title), el("label", {}, "Address", addr),
      el("label", {}, "Due date", due)),
    el("p", { class: "muted small", id: "project-edit-note" }, "Save changes saves the name, address and due date. " +
      "The job's quick-estimate questions are right below - change the answers, then press Price it to save and re-price. " +
      // 2026-12-01 (David): adding items to a quote that went out wasn't findable from here
      "To quote another service or trade too, tick it under Services and trades in this quote. " +
      "To add, remove or change items (more windows, blinds...): a quote that went out - click ✏️ Customer wants changes… " +
      "on the Director card below; a draft - use the Change links or Open the estimate."),
    msg, el("div", { class: "row" }, save, cancel));
  cancel.addEventListener("click", () => {
    form.hidden = true; msg.replaceChildren();
    const qs = $("proj-edit-questions");
    if (qs) qs.hidden = true;
    if ($("proj-edit-work")) $("proj-edit-work").hidden = true;
  });
  form.addEventListener("submit", async ev => {
    ev.preventDefault();
    if (!title.value.trim()) {
      msg.replaceChildren(el("p", { class: "error" }, "Give the project a name."));
      return;
    }
    const body = { title: title.value.trim(), address: addr.value.trim() || null };
    if (due.value) body.due_date = due.value;
    else if (dueOk && est.due_date) body.due_date = null;   // cleared; an odd stored date is left alone
    msg.replaceChildren();
    save.disabled = true;
    try {
      const out = await api("POST", "/estimates/" + est.id + "/edit", body);
      toast("Saved " + out.title);
      route();
    } catch (e) { if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
    finally { save.disabled = false; }
  });
  return form;
}

// 2026-12-29 (the owner: "what if the business does pressure washing and window cleaning, we should allow multiple services/trades as possible when
// hitting the edit button to add that"): everything the quote is for, ticked. The server asks before a price goes or an approved one is reopened.
function projectWorkBox(est, p) {
  if (!can("edit_estimate")) return null;
  const have = (p.work || []).map(w => w.id), box = el("div", { class: "card section", id: "proj-edit-work", hidden: true },
    el("strong", {}, "Services and trades in this quote"));
  let started = false;
  box._load = () => {
    if (started) return;
    started = true;
    if (!p.editable && !p.can_reopen) {
      box.append(el("p", { class: "note small", id: "proj-work-locked" }, "This project is " + words(est.status) + ". For more or different work, press ➕ Customer wants more work… on the Director card below."));
      return;
    }
    const picker = tradePicker("edit", have), msg = el("div", { id: "proj-work-message", role: "status" });
    const save = el("button", { class: "primary", type: "button", id: "proj-work-save" }, "Save the services and trades");
    save.addEventListener("click", () => {
      const t = picker.value();
      if (!t.length) { msg.replaceChildren(el("p", { class: "error" }, "Tick at least one service or trade.")); return; }
      if (t.length === have.length && t.every(x => have.includes(x))) { msg.replaceChildren(el("p", { class: "muted" }, "Nothing changed yet: tick what to add, or untick what to take off.")); return; }
      askThen(msg, save, "/estimates/" + est.id + "/work", { trades: t },
        r => (r.added || []).length ? "Added. The Director shows what to price next." : "Saved.", "work");
    });
    box.append(el("p", { class: "muted small" }, "Tick everything this quote is for, for example pressure washing and window cleaning. Each one gets its own price, and they go out together in one quote."),
      picker.node, msg, el("div", { class: "row" }, save));
    picker.node.addEventListener("change", () => msg.replaceChildren());          // an answer about the old ticks
  };
  return box;
}

// 2026-12-15 (David: "I hit edit and it just seem to allow only the project name ... I want it to change the quick
// quote questions and it hard to find it ... I want the quick questions to show under the edit this project"): Edit
// also opens the project's quick-estimate questions with its saved answers - the same form and the same saves as
// ⚡ Quick estimate on this project (answers save a moment after you type; Price it re-prices). One trade at a time;
// a project with several trades picks which. Loaded on the first Edit, not with every page view. A quote that went
// out can't be changed here - the Director's ✏️ Customer wants changes… does that.
function projectEditQuestions(est, p) {
  if (!can("edit_estimate") || !can("quick_estimate")) return null;
  const secs = (est.sections || []).filter(x => x.module_id && x.answers && Object.keys(x.answers).length);
  const box = el("div", { class: "card section", id: "proj-edit-questions", hidden: true });
  const head = el("strong", {}, "Quick-estimate questions");
  if (!secs.length) {
    box.append(head, el("p", { class: "muted small", id: "proj-edit-questions-none" }, "This project has no quick-estimate answers yet. ",
      el("a", { href: "#/quick/" + est.id, id: "proj-edit-questions-add" }, "⚡ Add a quick estimate"), " to answer a trade's questions."));
    return box;
  }
  if (p && p.editable === false) {
    const ask = el("div", {}), re = el("button", { class: "button", type: "button", id: "proj-edit-reopen" }, "✏️ Reopen it for changes…");
    re.addEventListener("click", () => askThen(ask, re, "/estimates/" + est.id + "/reopen", { rev: est.rev }, () => "Reopened for changes", "proj-reopen"));
    box.append(head, el("p", { class: "note small", id: "proj-edit-questions-locked" },
      est.status === "approved" ? "This estimate is approved, so its answers can't change as it is. Reopen it first: it goes back to draft, and you approve it again."
        : "This quote went out, so its answers can't change here. Use ✏️ Customer wants changes… on the Director card below - " +
          "it makes a new version you can change."), est.status === "approved" && p.can_reopen ? el("div", { class: "row" }, re) : null, ask);
    return box;
  }
  const form = el("form", { id: "quick-form", class: "proj-edit-qform" });
  const result = el("div", { id: "quick-result" });
  const next = el("p", { class: "muted small", id: "quick-next-hint" },
    "Change any answers, then press Price it - nothing is saved or re-priced until you do.");
  let pick = null;
  if (secs.length > 1) {
    pick = el("select", { id: "proj-edit-trade", "aria-label": "Trade" },
      secs.map(x => el("option", { value: x.module_id }, x.module_name || x.name || x.module_id)));
  }
  box.append(...[head, pick ? el("label", {}, "Trade", pick) : null, next, form, result].filter(Boolean));
  const load = async moduleId => {
    if (form._stopAutosave) form._stopAutosave();
    form.replaceChildren(el("p", { class: "muted" }, "Loading the questions…"));
    result.replaceChildren();
    try {
      const fresh = (await api("GET", "/estimates/" + est.id + "/project")).estimate;   // the newest answers and rev
      const q = await api("GET", "/modules/" + encodeURIComponent(moduleId) + "/questions");
      buildQuickForm(form, result, q, fresh, next, { priceOnly: true });
    } catch (e) { if (e.status !== 401) form.replaceChildren(errorBox(e)); }
  };
  if (pick) pick.addEventListener("change", () => load(pick.value));
  let loaded = false;
  box._load = async () => {
    if (loaded) return;
    loaded = true;
    if (pick) {                                         // sections carry no name: the trade picker shows the module names
      try {
        const names = Object.fromEntries((await api("GET", "/modules")).modules.map(m => [m.id, m.name]));
        for (const o of pick.options) if (names[o.value]) o.textContent = names[o.value];
      } catch (e) { /* the ids still work */ }
    }
    load(pick ? pick.value : secs[0].module_id);
  };
  return box;
}

function projectAdminBox(est) {
  const msg = el("div", { id: "proj-admin-message", role: "status" });
  const kids = [el("h3", {}, "Archive or delete this project")];
  if (est.status === "archived") {
    const restore = el("button", { class: "primary", type: "button", id: "proj-restore" }, "↩ Restore project…");
    restore.addEventListener("click", () => askConfirm(msg, restore, "/estimates/" + est.id + "/restore", {},
      r => { toast(r.message); route(); }, "proj-restore"));
    kids.push(el("p", { class: "muted" }, "This project is archived: it's hidden from Projects and the Dashboard."),
      el("div", { class: "row" }, restore));
  } else {
    const archive = el("button", { class: "button", type: "button", id: "proj-archive" }, "🗄 Archive project…");
    archive.addEventListener("click", () => askConfirm(msg, archive, "/estimates/" + est.id + "/archive", {},
      r => { toast(r.message); go("#/projects"); }, "proj-archive"));
    kids.push(el("p", { class: "muted" }, "Archive hides the project and keeps everything; you can restore it any time. " +
      "Delete removes it and its plans, measurements, quotes and history for good (a backup is made first)."),
      el("div", { class: "row" }, archive));
  }
  const del = el("button", { class: "button danger", type: "button", id: "proj-delete" }, "🗑 Delete project…");
  del.addEventListener("click", async () => {
    del.disabled = true;
    msg.replaceChildren();
    try {
      const r = await api("POST", "/estimates/" + est.id + "/delete", {});
      if (!r.needs_confirmation) { toast(r.message); go("#/projects"); return; }
      const name = el("input", { id: "proj-delete-name", maxlength: 200, placeholder: est.title, "aria-label": "Project name" });
      const yes = el("button", { class: "primary danger", type: "button", id: "proj-delete-confirm" }, "Delete for good");
      const no = el("button", { class: "button", type: "button", id: "proj-delete-cancel" }, "Cancel");
      const err = el("div", { id: "proj-delete-error", role: "alert" });
      no.addEventListener("click", () => msg.replaceChildren(el("p", { class: "muted" }, "Cancelled — nothing was deleted.")));
      yes.addEventListener("click", async () => {
        yes.disabled = no.disabled = true;
        try {
          const done = await api("POST", "/estimates/" + est.id + "/delete", { confirm: true, title: name.value });
          toast(done.message);
          go("#/projects");
        } catch (e) { yes.disabled = no.disabled = false; if (e.status !== 401) err.replaceChildren(errorBox(e)); }
      });
      msg.replaceChildren(el("div", { class: "confirm", id: "proj-delete-box" }, el("p", {}, el("strong", {}, r.question)),
        (r.changes || []).length ? el("ul", {}, r.changes.map(c => el("li", {}, c))) : null,
        el("label", {}, "Type the project's name to confirm: " + est.title, name), err, el("div", { class: "row" }, yes, no)));
      name.focus();
    } catch (e) { if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
    finally { del.disabled = false; }
  });
  kids[kids.length - 1].append(del);
  kids.push(msg);
  return el("div", { class: "card section", id: "project-admin" }, ...kids);
}

// 2026-12-29 (the owner: "it says 1 trade, but this is a service quote, it should track both"): construction is a trade, the rest are services.
const isService = w => w.category === "service";
function workLabel(work) {
  const s = work.filter(isService).length, t = work.length - s, say = (n, w) => w + (n === 1 ? "" : "s");
  return s && t ? t + " " + say(t, "trade") + " · " + s + " " + say(s, "service") : s ? say(s, "service") : say(t, "trade");
}
function workHeading(work) {
  const s = work.some(isService), t = work.some(w => !isService(w));
  return s && t ? "Trades and services" : s ? "Services" : "Trades";
}

// What a line is for, as people read it: the real size or count (service.shown). What it's priced as (dirt, height, vehicle size) is said beside it on the
// estimate, where the unit cost is (2026-12-29, the owner: "Why do you not only show the real square feet, where does the 12,161 come from?").
function shownQty(ln) {
  const c = ln.calc || {};
  const hand = (c.override && c.override.changed) || {};
  if (!c.show_quantity || !c.show_unit || "quantity" in hand || "unit" in hand) return null;
  const q = Number(c.show_quantity), same = ["sq ft", "ft"].includes(c.show_unit);
  return q.toLocaleString("en-US", { maximumFractionDigits: 2 }) + " " + c.show_unit + (q === 1 || same ? "" : "s");
}

function tile(value, label, cls) {
  return el("div", { class: "card tile" + (cls ? " " + cls : "") }, el("div", { class: "num" }, value),
    el("div", { class: "lbl" }, label));
}

// Removing a plan set asks first and lists everything that goes with it (the same question
// the plan-set page asks); once it is gone the page re-renders without it. The Plans list
// rows navigate on click, so that button stops the click reaching the row.
function planSetDelCell(ps, msg, canEdit, stopNav) {
  if (!canEdit || planBusy(ps)) return el("td", {});
  const del = el("button", { class: "button small danger", type: "button", "data-remove-plan-set": ps.id,
    "aria-label": "Remove plan set " + ps.file, title: "Remove this plan set and everything from it" }, "🗑️");
  del.addEventListener("click", ev => {
    if (stopNav) ev.stopPropagation();          // the row itself opens the plan set
    askConfirm(msg, del, "/plan-sets/" + ps.id + "/remove", {},
      done => { toast(done.summary || "Plan set removed."); route(); }, "plan-remove");
  });
  return el("td", {}, del);
}

function planTable(rows, msg, canEdit, eid) {
  if (!rows.length) return el("div", { class: "card empty", id: "plans-empty" }, "No plans yet — upload a PDF, DXF or DWG to start.");
  return el("table", { class: "list", id: "plans" },
    el("thead", {}, el("tr", {}, el("th", {}, "#"), el("th", {}, "File"), el("th", {}, "Type"), el("th", {}, "Rev"),
      el("th", {}, "Status"), el("th", {}, "Sheets"), el("th", {}, "Uploaded"), el("th", {}, ""), el("th", {}, ""))),
    el("tbody", {}, rows.map(r => el("tr", {},
      el("td", {}, r.number ?? r.id),
      el("td", {}, planFileCell(r, eid), sheetNamesLine(r),
        r.warnings && r.warnings.length ? el("div", { class: "muted small" }, "⚠ " + r.warnings.join(" · ")) : null),
      el("td", {}, String(r.file_type || "").toUpperCase()),
      el("td", {}, r.revision),
      el("td", {}, planStatusCell(r),
        r.error ? el("div", { class: "error small" }, r.error) : null),
      el("td", {}, r.sheets || "—"),
      el("td", {}, when(r.created_at) + " · " + (r.uploaded_by || "")), planSetDelCell(r, msg, canEdit, false),
      el("td", {}, canEdit && !planBusy(r) && r.status !== "uploaded" ? readAgainButton(r, msg) : null)))));
}

// 2026-12-23 (David: "when selecting a plan or drawing [I] get redirected out of the current page"): a file's name opens its
// drawings over this page; its own page (read it again, scales, takeoff switches) is the small link beside it.
function planFileCell(r, eid) {
  if (!canOpen("plans")) return r.file;
  if (!r.sheets) return el("a", { href: "#/plan-sets/" + r.id }, r.file);          // nothing read yet: its page reads it
  const one = r.sheets === 1 && (r.sheet_names || [])[0], named = one && (one.title || one.sheet_no) && typeof sheetLabel === "function";
  const b = el("button", { class: "link-btn plan-open", type: "button", "data-plan-open": r.id, title: "Look at its sheets" }, "🔍 " + (named ? sheetLabel(one) : r.file));
  b.addEventListener("click", () => openDrawings(eid, { set: r.id }));
  return [b, named ? el("span", { class: "muted small" }, " " + r.file) : null, " ", el("a", { class: "small", href: "#/plan-sets/" + r.id, title: "Read it again, set scales, choose which sheets count" }, "⚙ Sheets and scales")];
}

// 2026-12-11 (David): under each file, the sheets in it ("H-2 Floor Plan and Details · 🏛") - a photo's file name says
// nothing about what is on it, and a renamed sheet should show where the plans are listed.
function sheetNamesLine(ps) {
  const names = (ps.sheet_names || []).map(s => [(DISCIPLINE_ICON[s.discipline] || ""), s.sheet_no, s.title].filter(Boolean).join(" "))
    .filter(Boolean);
  if (!names.length) return null;
  const more = (ps.sheets || 0) > names.length ? " · +" + (ps.sheets - names.length) + " more" : "";
  return el("div", { class: "muted small sheet-names" }, names.join(" · ") + more);
}

// 2026-12-11 (David): read a plan set again right from the project's list (it was only on the plan set's own page and
// behind "This is" in the upload box), and read every plan set of the project again with one question.
function readAgainButton(ps, msg) {
  const b = el("button", { class: "button small", type: "button", "data-reread": ps.id,
    title: "Read " + ps.file + " again from the copy kept in the project (your sheet names, views and scales are kept)" }, "📖 Read again");
  b.addEventListener("click", () => askThen(msg, b, "/plan-sets/" + ps.id + "/process", {},
    () => "Reading " + ps.file + " again in the background…", "plan-reread-" + ps.id));
  return b;
}

function readAllAgainButton(planSets, msg) {
  const ready = planSets.filter(p => !planBusy(p));
  if (ready.length < 2) return null;
  const b = el("button", { class: "button", type: "button", id: "plan-reread-all" }, "📖 Read all " + ready.length + " plan sets again…");
  b.addEventListener("click", () => {
    const yes = el("button", { class: "primary", type: "button", id: "plan-reread-all-confirm" }, "Yes, read them all");
    const no = el("button", { class: "button", type: "button", id: "plan-reread-all-cancel" }, "Cancel");
    msg.replaceChildren(el("div", { class: "confirm", id: "plan-reread-all-box" },
      el("p", {}, el("strong", {}, "Read all " + ready.length + " plan sets again? Each is read from the copy kept in the project. "
        + "Sheet names, views and scales you set are kept; approved measurements are flagged to check, never lost.")),
      el("div", { class: "row" }, yes, no)));
    no.addEventListener("click", () => msg.replaceChildren());
    yes.addEventListener("click", async () => {
      yes.disabled = no.disabled = b.disabled = true;
      let started = 0;
      const failed = [];
      for (const p of ready) {
        try { await api("POST", "/plan-sets/" + p.id + "/process", { confirm: true }); started++; watchPlanRead(p.id, p.file, p.estimate_id); }
        catch (e) { failed.push(p.file + ": " + (e.message || e)); }
      }
      msg.replaceChildren(el("p", { class: failed.length ? "error" : "note" }, "Reading " + started + " plan set(s) again in the background."
        + (failed.length ? " Couldn't start: " + failed.join("; ") : "")));
      toast("Reading " + started + " plan set(s) again…");
      route();
    });
  });
  return b;
}

// ------------------------------------------------------------------ many plan files at once (2026-12-23, David: "I have a many
// doc upload"). The files are sent one after another and read one at a time on the server, so the page stays usable; a problem
// with one never stops the others, and what needs an answer waits in the list. The list outlives page redraws, not a reload:
// files already sent are safe in the project, the ones not sent yet must be chosen again (the browser asks before leaving).
const PLAN_UPS = {};         // estimate id -> {items, running}
const UP_SAY = { waiting: "Waiting to upload", uploading: "Uploading", adding: "Adding", ask: "Needs an answer", queued: "Waiting its turn to be read",
  reading: "Reading\u2026", done: "Read", pc: "Waiting for a processing PC", added: "Added, not read", failed: "Not added", unread: "Couldn't be read", skipped: "Skipped" };
const UP_OPEN = ["waiting", "uploading", "adding", "ask", "queued", "reading"];

function planFileProblem(f) {
  const ext = (f.name.match(/\.[^.]+$/) || [""])[0].toLowerCase();
  if (!PLAN_TYPES.includes(ext)) return (ext || "That file") + " can't be used; plans can be PDF, DXF or DWG (photos of plans aren't supported).";
  if (f.size > MAX_PLAN_BYTES) return f.name + " is " + mb(f.size) + "; the limit is 300 MB.";
  if (!f.size) return f.name + " is empty.";
  return null;
}

function planUpsAdd(eid, files) {
  let q = PLAN_UPS[eid];
  if (!q || !q.items.some(x => UP_OPEN.includes(x.state))) q = PLAN_UPS[eid] = { items: [], running: false };      // the last lot is over
  const seen = f => q.items.some(x => x.file && x.file.name === f.name && x.file.size === f.size && x.file.lastModified === f.lastModified);
  for (const f of files) {
    if (seen(f)) continue;
    const bad = planFileProblem(f);
    q.items.push({ file: f, name: f.name, size: f.size, state: bad ? "failed" : "waiting", say: bad || "", pct: 0 });
  }
  planUpsRun(eid);
}

async function planUpsRun(eid) {
  const q = PLAN_UPS[eid];
  planUpsDraw(eid);
  if (q.running) return;
  q.running = true;
  let x;
  while ((x = q.items.find(i => i.state === "waiting"))) {
    x.state = "uploading";
    planUpsDraw(eid);
    try {
      const staged = await uploadRaw(eid, x.file, "", pct => { x.pct = pct; planUpsDraw(eid); });
      const warn = (staged.details || {}).warnings || [];
      x.staged = staged.stage_id;
      if (warn.length) { x.state = "ask"; x.say = warn.join(" \u00b7 "); } else await planUpsAttach(eid, x);
    } catch (e) {
      x.state = "failed"; x.say = e.status === 401 ? "You were signed out. Sign in and choose it again." : (e.message || String(e));
      if (e.status === 401) for (const y of q.items) if (y.state === "waiting") { y.state = "failed"; y.say = x.say; }
    }
    x.file = null;                                                  // sent (or refused): let go of it
    planUpsDraw(eid);
    planUpsRefresh(eid);
  }
  q.running = false;
  planUpsDraw(eid);
  planUpsRefresh(eid);
}

async function planUpsAttach(eid, x) {
  x.state = "adding";
  planUpsDraw(eid);
  try {
    const r = await api("POST", "/estimates/" + eid + "/plans/attach", { stage_id: x.staged, supersedes_plan_set_id: null });
    x.id = r.plan_set_id; x.say = "";
  } catch (e) { x.state = "failed"; x.say = e.message || String(e); planUpsDraw(eid); return; }
  try {
    const p = await api("POST", "/plan-sets/" + x.id + "/process", { confirm: true });
    if (p.status === "waiting_for_processing_pc") { x.state = "pc"; x.say = p.say || ""; }
    else { x.state = "queued"; watchPlanRead(x.id, x.name, eid); }
  } catch (e) { x.state = "added"; x.say = e.message || String(e); }
  planUpsDraw(eid);
}

// Called by the watcher while a plan set is read, and when it's over. True when it belongs to a list (no notice of its own).
function planUpsSaw(id, ps, sheets, list) {
  for (const eid of Object.keys(PLAN_UPS)) {
    const q = PLAN_UPS[eid], x = q.items.find(i => i.id === +id);
    if (!x) continue;
    if (sheets === undefined) x.state = ps.reading === "reading" ? "reading" : "queued";
    else if (ps.status === "processed") { x.state = "done"; x.say = sheets + " sheet" + (sheets === 1 ? "" : "s"); x.sheets = list || []; x.read_at = ps.processed_at; }
    else { x.state = "unread"; x.say = ps.error || ps.say || "Open the plan set to see why."; }
    planUpsDraw(eid);
    if (sheets !== undefined && !q.told && !q.items.some(i => UP_OPEN.includes(i.state))) {
      q.told = true;
      const ok = q.items.filter(i => i.state === "done").length, not = q.items.length - ok;
      toast((not ? "\u26a0 " : "\u2705 ") + ok + " of " + q.items.length + " plan files are read" + (not ? "; see the list for the rest." : "."));
    }
    return true;
  }
  return false;
}

// The project page follows without being drawn again: its files, its pictures and the "This is" list (the Director looks for itself).
let planUpsLook = null;
function planUpsRefresh(eid) {
  clearTimeout(planUpsLook);
  planUpsLook = setTimeout(async () => {
    const here = () => state.page === "project" && String(state.pageArg) === String(eid) && $("project-files-part");
    if (!here()) return;
    let p;
    try { p = await api("GET", "/estimates/" + eid + "/project"); } catch (e) { return; }          // the next one tries again
    const part = here();
    if (!part) return;
    if (!part.querySelector(".confirm") && !part.querySelector(".bp-running")) part.replaceChildren(...projectFiles(p, p.estimate));     // a question there stays
    const n = $("tile-plan-sets");
    if (n) n.querySelector(".num").textContent = p.plan_sets.length;
    if ($("drawing-gallery") && $("drawing-gallery").again) $("drawing-gallery").again();
    if ($("upload-box") && $("upload-box").plans) $("upload-box").plans(p.plan_sets);
    holdFix();
  }, 250);
}
// Files being added right now, or just finished: a live update refreshes those parts, never the whole page.
function planUpsBusy(eid) {
  const q = PLAN_UPS[eid];
  if (!q) return false;
  if (q.items.some(x => UP_OPEN.includes(x.state))) q.last = Date.now();
  return Date.now() - (q.last || 0) < 15000;
}

function planUpsDraw(eid) {
  const box = $("plan-uploads"), q = PLAN_UPS[eid];
  if (!box || box.dataset.estimate !== String(eid)) return;
  box.hidden = !q || !q.items.length;
  if (box.hidden) { box.replaceChildren(); return; }
  holdPlace();
  const n = s => q.items.filter(x => s.includes(x.state)).length;
  const open = n(UP_OPEN), asks = q.items.filter(x => x.state === "ask");
  const btn = (label, fn, attrs) => { const b = el("button", { class: "button small", type: "button", ...attrs }, label); b.addEventListener("click", fn); return b; };
  const add = async xs => { for (const x of xs) x.state = "adding"; for (const x of xs) await planUpsAttach(eid, x); planUpsRefresh(eid); };
  const skip = xs => {
    for (const x of xs) {
      if (x.staged && x.state === "ask") api("DELETE", "/estimates/" + eid + "/plans/stage/" + x.staged).catch(() => { /* expires anyway */ });
      x.state = "skipped"; x.say = ""; x.file = null;
    }
    planUpsDraw(eid);
  };
  // Only what changed is drawn again, so pictures don't blink and a button keeps its place under the mouse.
  const head = JSON.stringify([n(["done"]), q.items.length, !!open, asks.length, n(["waiting"]) > 0]);
  let top = box.querySelector(".plan-ups-head"), list = box.querySelector(".plan-ups-list");
  if (!list || list.lot !== q) { top = el("div", { class: "row plan-ups-head" }); list = el("ul", { class: "plan-ups-list" }); list.lot = q; box.replaceChildren(top, list); }
  if (top.dataset.is !== head) {
    top.dataset.is = head;
    top.replaceChildren(...[
      el("strong", { id: "plan-ups-title" }, n(["done"]) + " of " + q.items.length + " files read" + (open ? "" : " \u2014 finished")),
      asks.length > 1 ? btn("Add all " + asks.length + " anyway", () => add(q.items.filter(x => x.state === "ask")), { id: "plan-ups-add-all" }) : null,
      n(["waiting"]) ? btn("Stop the rest", () => skip(q.items.filter(x => x.state === "waiting")), { id: "plan-ups-stop" }) : null,
      open ? null : btn("Clear the list", () => { delete PLAN_UPS[eid]; planUpsDraw(eid); }, { id: "plan-ups-clear" })].filter(Boolean));
  }
  q.items.forEach((x, i) => {
    if (!x.row) x.row = el("li", {}, el("span", { class: "plan-ups-name" }), el("span", { class: "plan-ups-say" }), el("span", { class: "row plan-ups-ask" }), el("div", { class: "plan-ups-pics" }));
    if (x.row.parentNode !== list) list.append(x.row);
    const [name, say, ask, pics] = x.row.children;
    const words_ = " " + UP_SAY[x.state] + (x.state === "uploading" ? " " + Math.round(x.pct || 0) + "%" : "") + (x.say ? ": " + x.say : "");
    const is = x.state + words_;
    if (x.row.dataset.is !== is) {
      if (x.row.dataset.state !== x.state) {
        x.row.dataset.state = x.state;
        name.replaceChildren(x.id && x.state === "done" ? el("a", { href: "#/plan-sets/" + x.id }, x.name) : x.name, el("span", { class: "muted small" }, " " + mb(x.size)));
        ask.replaceChildren(...(x.state === "ask" ? [btn("Add it anyway", () => add([x]), { id: "plan-ups-add-" + i }), btn("Skip", () => skip([x]), { id: "plan-ups-skip-" + i })] : []));
        say.classList.toggle("error", ["failed", "unread"].includes(x.state));
        say.replaceChildren(["uploading", "adding", "reading"].includes(x.state) ? el("i", { class: "plan-spin", "aria-hidden": "true" })
          : x.state === "done" ? "\u2705 " : ["failed", "unread", "ask", "added"].includes(x.state) ? "\u26a0 " : "", el("span", {}));
      }
      say.lastChild.textContent = words_;
      x.row.dataset.is = is;
    }
    if (x.sheets && !pics.childNodes.length && typeof drawingCard === "function") {
      const some = x.sheets.filter(s => s.has_image).slice(0, 12), more = x.sheets.length - some.length;
      const cards = some.map(s => drawingCard({ key: "s" + s.id, name: sheetLabel(s), from: x.name,
        thumb: "/sheets/" + s.id + "/tiles/0/0/0.png?v=" + encodeURIComponent(x.read_at || "") }, d => openDrawings(eid, { key: d.key }), "mini"));
      pics.replaceChildren(...cards, ...(more > 0 && some.length ? [el("a", { class: "small", href: "#/plan-sets/" + x.id }, "+ " + more + " more")] : []));
    }
  });
  holdFix();
}

// ------------------------------------------------------------------ the page stays still (2026-12-23, David: "after each file upload
// the screen go to the top of the page ... the screen scroll should be active and not allowing the screen to jump around")
// While a list of files is on the page, what the person is looking at keeps its place on the screen as things above it grow
// (thumbnails, the table, the Director). Their own scrolling always wins: it just sets the new place to keep.
const HOLD = { shell: null, seen: null, what: null, at: 0, top: 0 };
function holdPick() {
  const s = HOLD.shell, a = s.getBoundingClientRect(), on = n => { const r = n.getBoundingClientRect(); return r.height > 0 && r.bottom > a.top + 8 && r.top < a.bottom; };
  const box = $("upload-box"), v = s.querySelector(".view");
  let n = null;
  if (box && on(box)) n = [...box.querySelectorAll(".plan-ups-list li")].find(on) || box;        // the rows are what is being watched
  if (!n && v) n = [...v.children].find(on) || null;
  HOLD.what = n; HOLD.at = n ? n.getBoundingClientRect().top - a.top : 0;
  HOLD.top = s.scrollTop;
}
// The person scrolled: the place to keep moves by exactly that much. (Measuring it again here would also take in anything that
// grew above at the same moment, and the page would creep.)
function holdScrolled() {
  if (!HOLD.seen || !HOLD.seen.isConnected) return;
  HOLD.at -= HOLD.shell.scrollTop - HOLD.top;
  HOLD.top = HOLD.shell.scrollTop;
  holdFix();
}
function holdPlace() {
  const s = $("main"), v = s && s.querySelector(".view");
  if (!v || HOLD.seen === v) return;
  if (HOLD.watch) HOLD.watch.disconnect();
  if (HOLD.shell !== s) { HOLD.shell = s; s.addEventListener("scroll", holdScrolled, { passive: true }); }
  HOLD.seen = v;
  s.classList.add("still");
  holdPick();
  if (!window.ResizeObserver) return;
  HOLD.watch = new ResizeObserver(() => {
    if (!v.isConnected) { HOLD.watch.disconnect(); HOLD.seen = null; s.classList.remove("still"); return; }
    holdFix();
  });
  HOLD.watch.observe(v);
}
function holdFix() {
  const s = HOLD.shell;
  if (!HOLD.seen || !HOLD.seen.isConnected) return;
  if (HOLD.what && HOLD.what.isConnected) {
    const moved = HOLD.what.getBoundingClientRect().top - s.getBoundingClientRect().top - HOLD.at;
    if (Math.abs(moved) > 0.5) s.scrollTop += moved;
  }
  holdPick();
}

window.addEventListener("beforeunload", ev => {
  if (Object.values(PLAN_UPS).some(q => q.items.some(x => ["waiting", "uploading", "adding", "ask"].includes(x.state)))) { ev.preventDefault(); ev.returnValue = ""; }
});

// Being read or waiting its turn (a reading that a restart cut off is neither: it can be read again).
function planBusy(ps) { return ps.status === "processing" && ps.reading !== "stopped"; }
function planStatusCell(ps) {
  if (planBusy(ps)) return planReadingBadge(ps.id, ps.reading);
  return el("span", { class: "status" }, ps.reading === "stopped" ? "Stopped \u2014 read it again" : words(ps.status));
}

const UPLOAD_PICK = {};      // estimate id -> the plan set picked in "This is" (kept while the page redraws)
function uploadBox(estimateId, planSets) {
  const file = el("input", { type: "file", id: "plan-file", accept: PLAN_TYPES.join(","), multiple: true });
  const replaces = el("select", { id: "plan-replaces", "aria-label": "Replaces" },
    el("option", { value: "" }, "New plan set"));
  const thisIs = el("label", {}, "This is", replaces);
  const updated = el("p", { class: "muted" }, "Got updated plans? Choose the file, pick “New revision of …” in “This is”, and upload. The old plans and everything measured on them are removed, so measure the new plans from scratch (AI Auto Measure/Count, ⚡ Run wiring), approve, then click 🔄 Update from the plans on the estimate.");
  const fill = sets => {
    const was = replaces.value;
    planSets = sets;
    replaces.replaceChildren(replaces.options[0], ...sets.map(ps => el("option", { value: ps.id }, "New revision of #" + (ps.number ?? ps.id) + " " + ps.file + " (removes the old one)")));
    replaces.value = sets.some(ps => String(ps.id) === was) ? was : "";
    thisIs.hidden = updated.hidden = !sets.length;
  };
  fill(planSets);
  const send = el("button", { class: "primary", type: "submit", id: "plan-upload" }, "📖 Upload and read");
  const bar = el("progress", { id: "plan-progress", max: 100, value: 0, hidden: true });
  const msg = el("div", { id: "plan-message", role: "status" });
  // 2026-11-20 (David): the project keeps its own copy of every plan file, so a plan set picked in "This is" can be
  // read again from that copy - no file to find and choose again.
  const reread = el("button", { class: "button", type: "button", id: "plan-reread", hidden: true });
  const chosen = el("p", { class: "muted small", id: "plan-chosen" });
  const picked = () => planSets.find(ps => String(ps.id) === replaces.value);
  const syncReread = () => {
    const ps = picked();
    reread.hidden = !ps || planBusy(ps);
    if (ps) reread.textContent = "📖 Read #" + (ps.number ?? ps.id) + " again (same file)";
  };
  // The page redraws on live updates: keep what was picked in "This is" for this project.
  const kept = UPLOAD_PICK[estimateId];
  if (kept && planSets.some(ps => String(ps.id) === kept)) replaces.value = kept;
  syncReread();
  replaces.addEventListener("change", () => { UPLOAD_PICK[estimateId] = replaces.value; msg.replaceChildren(); syncReread(); });
  reread.addEventListener("click", () => {
    const ps = picked();
    if (ps) askThen(msg, reread, "/plan-sets/" + ps.id + "/process", {},
      () => "Reading " + ps.file + " again in the background…", "plan-reread");
  });
  const box = el("form", { class: "card section", id: "upload-box" },
    el("strong", {}, "Upload design plans"),
    el("p", { class: "muted" }, "PDF, DXF or DWG, up to 300 MB each (photos of plans can't be used). Choose as many files as you like, or drop them here. One click: each file is checked, added to the project and read, one at a time, on this AI-Prowler (no AI credits). It only stops to ask if the check finds a problem. To read plans already in the project again, pick them in “This is” and press Read again — no new file needed."),
    el("div", { class: "row" }, el("label", {}, "Files", file), thisIs, send, reread),
    chosen, bar, msg, el("div", { id: "plan-uploads", "data-estimate": estimateId, role: "status", "aria-live": "off", hidden: true }),
    updated);                                // under the list: it appears with the first plans, and must not push the list down
  const showChosen = () => {
    const fs = Array.from(file.files || []);
    chosen.textContent = fs.length > 1 ? fs.length + " files chosen (" + mb(fs.reduce((n, f) => n + f.size, 0)) + ")" : "";
  };
  file.addEventListener("change", showChosen);
  for (const ev of ["dragenter", "dragover"]) box.addEventListener(ev, e => { if (e.dataTransfer && [...e.dataTransfer.types].includes("Files")) { e.preventDefault(); box.classList.add("dropping"); } });
  box.addEventListener("dragleave", e => { if (!box.contains(e.relatedTarget)) box.classList.remove("dropping"); });
  box.addEventListener("drop", e => {
    if (!e.dataTransfer || !e.dataTransfer.files.length) return;
    e.preventDefault();
    box.classList.remove("dropping");
    file.files = e.dataTransfer.files;
    msg.replaceChildren();
    showChosen();
  });
  box.plans = sets => { fill(sets); syncReread(); };                 // files were added meanwhile
  setTimeout(() => planUpsDraw(estimateId));                       // a list from before this redraw
  box.addEventListener("submit", async ev => {
    ev.preventDefault();
    const f = file.files && file.files[0];
    msg.replaceChildren();
    if (!f) {
      const ps = picked();
      msg.append(el("p", { class: "error" }, ps
        ? "Choose the revised file to upload — or press “Read #" + (ps.number ?? ps.id) + " again” to read the saved " + ps.file + " again."
        : "Choose a file first."));
      return;
    }
    const many = Array.from(file.files), going = PLAN_UPS[estimateId] && PLAN_UPS[estimateId].running;
    if (many.length > 1 && replaces.value) {
      msg.append(el("p", { class: "error" }, "A new revision replaces one plan set with one file. Choose just that file, or pick “New plan set” to add all " + many.length + "."));
      return;
    }
    if (many.length > 1 || (going && !replaces.value)) {
      planUpsAdd(estimateId, many);
      file.value = "";
      showChosen();
      return;
    }
    const bad = planFileProblem(f);
    if (bad) { msg.append(el("p", { class: "error" }, bad)); return; }
    send.disabled = true; bar.hidden = false; bar.value = 0;
    state.busy = true;
    try {
      const staged = await uploadRaw(estimateId, f, replaces.value, pct => { bar.value = pct; });
      showConfirm(msg, estimateId, staged, replaces.value, () => { send.disabled = false; });
    } catch (e) {
      if (e.status !== 401) msg.append(errorBox(e));
      send.disabled = false;
      state.busy = false;
    } finally { bar.hidden = true; }
  });
  return box;
}

function uploadRaw(estimateId, f, replaces, onProgress) {
  // XMLHttpRequest (not fetch) so a big plan set shows upload progress. The file goes as the raw body.
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    const qs = "?name=" + encodeURIComponent(f.name) + (replaces ? "&supersedes=" + encodeURIComponent(replaces) : "");
    x.open("POST", API + "/estimates/" + estimateId + "/plans/stage" + qs);
    x.withCredentials = true;
    if (APP_TOKEN) x.setRequestHeader("Authorization", "Bearer " + APP_TOKEN);
    x.setRequestHeader("X-Estimator-Request", "1");
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.upload.onprogress = ev => { if (ev.lengthComputable) onProgress(Math.round(ev.loaded * 100 / ev.total)); };
    x.onload = () => {
      let data = null;
      try { data = JSON.parse(x.responseText); } catch (e) { data = null; }
      if (x.status === 401) { showLogin(data && data.message, data && data.mode); reject(new ApiError(401, data)); return; }
      if (x.status >= 400 || !data || data.ok === false) { reject(new ApiError(x.status, data)); return; }
      resolve(data);
    };
    x.onerror = () => reject(new ApiError(0, { message: "the upload didn't reach the Estimator; check the connection and try again" }));
    x.send(f);
  });
}

function uploadPriceList(f) {
  // Like uploadRaw, but for a supplier price list: the file goes as the raw body and the server
  // stages it, checks it reads, and returns its columns and sheet names.
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("POST", API + "/price-book/import/stage?name=" + encodeURIComponent(f.name));
    x.withCredentials = true;
    if (APP_TOKEN) x.setRequestHeader("Authorization", "Bearer " + APP_TOKEN);
    x.setRequestHeader("X-Estimator-Request", "1");
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.onload = () => {
      let data = null;
      try { data = JSON.parse(x.responseText); } catch (e) { data = null; }
      if (x.status === 401) { showLogin(data && data.message, data && data.mode); reject(new ApiError(401, data)); return; }
      if (x.status >= 400 || !data || data.ok === false) { reject(new ApiError(x.status, data)); return; }
      resolve(data);
    };
    x.onerror = () => reject(new ApiError(0, { message: "the upload did not reach the Estimator; check the connection and try again" }));
    x.send(f);
  });
}

// 2026-12-03 takeoff parity: a PlanSwift / zzTakeoff / Bluebeam CSV or Excel export, staged like a price list.
function uploadTakeoffExport(planSetId, f) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("POST", API + "/plan-sets/" + planSetId + "/import-takeoff/stage?name=" + encodeURIComponent(f.name));
    x.withCredentials = true;
    if (APP_TOKEN) x.setRequestHeader("Authorization", "Bearer " + APP_TOKEN);
    x.setRequestHeader("X-Estimator-Request", "1");
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.onload = () => {
      let data = null;
      try { data = JSON.parse(x.responseText); } catch (e) { data = null; }
      if (x.status === 401) { showLogin(data && data.message, data && data.mode); reject(new ApiError(401, data)); return; }
      if (x.status >= 400 || !data || data.ok === false) { reject(new ApiError(x.status, data)); return; }
      resolve(data);
    };
    x.onerror = () => reject(new ApiError(0, { message: "the upload did not reach the Estimator; check the connection and try again" }));
    x.send(f);
  });
}
// ------------------------------------------------------------------ plans being read (2026-12-10, David)
// "the reading and processing of the plans had no busy/status icon to alert the user its done, it just says processing
// but then later when I clicked off page and back it said processed". A plan set being read shows a spinning "Reading…"
// badge, and a watcher checks it every few seconds wherever the person is in the app. When it's done a notice says so
// with "Open the plans" (or why it failed), and the project or plan-set page on screen redraws.
const PLAN_WATCH = {};             // plan set id -> {file, estimateId}
let planWatchTimer = null;
// Sooner while someone watches a list of files being read, so they are seen one by one.
function planWatchWait() { return Object.keys(PLAN_UPS).some(e => String(state.pageArg) === e && planUpsBusy(e)) ? 1000 : 3000; }
function planReadingBadge(id, how) {
  if (how === "waiting") return el("span", { class: "status", "data-reading": id, title: "Plans are read one at a time" }, "⏳ Waiting its turn");
  return el("span", { class: "status plan-reading", "data-reading": id, title: "The plan engine is reading this plan set" },
    el("i", { class: "plan-spin", "aria-hidden": "true" }), "Reading…");
}
function watchPlanRead(id, file, estimateId) {
  if (!id) return;
  PLAN_WATCH[id] = { file: file || ("plan set " + id), estimateId: estimateId || null };
  if (!planWatchTimer) planWatchTimer = setTimeout(checkPlanReads, planWatchWait());
}
async function checkPlanReads() {
  planWatchTimer = null;
  for (const id of Object.keys(PLAN_WATCH)) {
    let r;
    try { r = await api("GET", "/plan-sets/" + id); }
    catch (e) { if (e.status === 404) delete PLAN_WATCH[id]; continue; }
    const ps = r.plan_set || {};
    if (planBusy(ps)) { planUpsSaw(id, ps); continue; }
    const w = PLAN_WATCH[id];
    delete PLAN_WATCH[id];
    planReadDone(+id, ps.file || w.file, ps, (r.sheets || []).length, (r.estimate || {}).id || w.estimateId, r.sheets);
  }
  if (Object.keys(PLAN_WATCH).length) planWatchTimer = setTimeout(checkPlanReads, planWatchWait());
}
function planReadDone(id, file, ps, sheets, estimateId, list) {
  const ok = ps.status === "processed";
  if (ps.reading === "stopped") ps.error = ps.say;
  if (planUpsSaw(id, ps, sheets, list)) { planUpsRefresh(estimateId); return; }        // one of many: the list says so
  const old = $("plan-read-done");
  if (old) old.remove();
  const close = el("button", { class: "button small", type: "button", "aria-label": "Close" }, "✕");
  const box = el("div", { id: "plan-read-done", class: "plan-read-done " + (ok ? "ok" : "bad"), role: "status" },
    el("div", {}, el("strong", {}, ok ? "✅ " + file + " is read" : "⚠ " + file + " couldn't be read"),
      el("div", { class: "small" }, ok ? sheets + " sheet(s) ready — open the plans to set the scale and measure."
        : (ps.error || "Reading failed — open the plan set to see why."))),
    el("div", { class: "row" }, el("a", { class: "button primary", href: "#/plan-sets/" + id, id: "plan-read-open",
      onclick: () => box.remove() }, ok ? "📐 Open the plans" : "Open the plan set"), close));
  close.addEventListener("click", () => box.remove());
  // 2026-12-18: the box is a way to the plans - not when the person is already on them (it sat over the sheet's own
  // buttons, 📏 Calibrate… among them, until closed); it also goes by itself when they open that plan set or a sheet
  // another way. The read is checked every 3 s, so by then the person may already be on one of its sheets.
  if (!((state.page === "plan_set" && state.pageArg === id) || state.page === "sheet")) {
    document.body.append(box);
    const gone = () => {
      if (!box.isConnected || location.hash === "#/plan-sets/" + id || location.hash.startsWith("#/sheets/")) {
        box.remove(); window.removeEventListener("hashchange", gone);
      }
    };
    window.addEventListener("hashchange", gone);
  }
  toast(ok ? "✅ " + file + " is read — " + sheets + " sheet(s)." : "⚠ " + file + " couldn't be read.");
  // Redraw the page it shows on, unless the person is in the middle of something there (same rules as live updates).
  const here = (state.page === "plan_set" && state.pageArg === id) || (state.page === "project" && state.pageArg === estimateId)
    || (!state.page && state.screen === "plans");
  const a = document.activeElement;
  if (here && !state.busy && !(a && $("main").contains(a) && (a.tagName === "INPUT" || a.tagName === "SELECT" || a.tagName === "TEXTAREA"))
      && !$("main").querySelector(".confirm")) route();
}

// One click (2026-11-15, David): "Upload and read" attaches the checked file and starts reading it straight away.
// It only stops to ask when the check found a problem (a warning); clicking the button is the go-ahead otherwise.
async function attachAndRead(msg, estimateId, staged, replaces) {
  const r = await api("POST", "/estimates/" + estimateId + "/plans/attach",
    { stage_id: staged.stage_id, supersedes_plan_set_id: replaces || null });
  const no = "#" + (r.number ?? r.plan_set_id);     // the project's own numbering, as the table shows it
  try {
    await api("POST", "/plan-sets/" + r.plan_set_id + "/process", { confirm: true });
    toast("Added " + r.file + " as plan set " + no + " — reading it now. You'll be told when it's done.");
    watchPlanRead(r.plan_set_id, r.file, estimateId);
  } catch (e) {
    if (e.status === 401) return r;
    toast("Added " + r.file + " as plan set " + no + ", but reading didn't start");
  }
  return r;
}

function showConfirm(msg, estimateId, staged, replaces, done) {
  const d = staged.details || {};
  const finish = () => { state.busy = false; done(); };
  // A new revision removes the old plans and their measurements (2026-11-21, David), so that always asks first.
  if (!(d.warnings && d.warnings.length) && !d.replaces) {
    // Nothing to ask about: attach and read without a second click.
    attachAndRead(msg, estimateId, staged, replaces)
      .then(() => { finish(); route(); })
      .catch(e => { finish(); if (e.status !== 401) msg.replaceChildren(errorBox(e)); });
    return;
  }
  const yes = el("button", { class: "primary", type: "button", id: "plan-attach" },
    d.replaces ? "Replace the old plans and read the new ones" : "Add and read it anyway");
  const no = el("button", { class: "button", type: "button", id: "plan-cancel" }, "Cancel");
  yes.addEventListener("click", async () => {
    yes.disabled = no.disabled = true;
    try {
      await attachAndRead(msg, estimateId, staged, replaces);
      finish();
      route();
    } catch (e) {
      finish();
      if (e.status !== 401) msg.replaceChildren(errorBox(e));
    }
  });
  no.addEventListener("click", async () => {
    yes.disabled = no.disabled = true;
    try { await api("DELETE", "/estimates/" + estimateId + "/plans/stage/" + staged.stage_id); } catch (e) { /* expires anyway */ }
    finish();
    msg.replaceChildren(el("p", { class: "muted" }, "Cancelled — nothing was attached."));
  });
  msg.replaceChildren(el("div", { class: "confirm", id: "plan-confirm" },
    el("p", {}, el("strong", {}, staged.question)),
    (d.warnings && d.warnings.length) ? el("ul", { class: "warn" }, d.warnings.map(w => el("li", {}, "⚠ " + w))) : null,
    el("div", { class: "row" }, yes, no)));
  yes.focus();
}

// ------------------------------------------------------------------ Start a new quote or estimate (2026-11-12, David)
// The Director asks, one question at a time: what's the job, are there plans, who's it for. Then it starts the right
// job (a quick quote, or a project with its own Director job) and goes to the next page.
async function renderStart(main) {
  const parts = [el("p", {}, el("a", { href: "#/dashboard" }, "← Dashboard")),
    el("div", { class: "page-head" }, el("h2", {}, "🧭 Start a new quote or estimate"), helpLink("dashboard"))];
  if (!can("quick_estimate")) {
    main.replaceChildren(...parts, el("p", { class: "error" }, "Your role can't start quotes or estimates."));
    return;
  }
  const talk = el("div", { class: "card section director-panel", id: "start-talk" });
  const msg = el("div", { id: "start-message", role: "status" });
  parts.push(talk, msg);
  main.replaceChildren(...parts);
  const said = [];
  const st = { request: "", preview: null, has_plans: null };
  // 2026-12-10 (CRM "Start an estimate" on a lead): #/start?request=&name=&email=&phone=&address= fills the boxes in;
  // nothing is sent until the person presses Next and Start.
  const pre = new URLSearchParams(location.hash.split("?")[1] || "");
  const preVal = (k, n) => (pre.get(k) || "").slice(0, n);
  const director = text => said.push(el("p", { class: "start-director" }, el("strong", {}, "🧭 Director: "), text));
  const you = text => said.push(el("p", { class: "start-you muted" }, "You: " + text));
  const show = (...controls) => talk.replaceChildren(...said, ...controls);

  // 1. What's the job?
  director("Hi! What's the job? Describe it the way the customer did, e.g. \"pour a 30 x 70 ft shed slab with fill\", " +
           "\"wash a driveway and the house\", or \"bid the framing and drywall from the plans\".");
  const job = el("textarea", { id: "start-request", rows: 3, maxlength: 2000, "aria-label": "What's the job?" });
  job.value = preVal("request", 2000);
  const next1 = el("button", { class: "primary", type: "button", id: "start-next" }, "Next →");
  next1.addEventListener("click", async () => {
    const text = job.value.trim();
    if (!text) { msg.replaceChildren(el("p", { class: "error" }, "Tell me what the job is first.")); job.focus(); return; }
    next1.disabled = true; msg.replaceChildren();
    try {
      st.request = text;
      st.preview = await api("POST", "/director/intake", { request: text, preview: true });
      you(text);
      director(peopleText(st.preview.say));
      const offers = st.preview.assembly_offers || [];
      if (offers.length) askAssembly(offers);                           // A3 (2026-12-05): the company's own first
      else st.preview.ask_plans ? askPlans() : askCustomer();
    } catch (e) { next1.disabled = false; if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
  });
  show(el("label", {}, "The job", job), el("div", { class: "row" }, next1));
  job.focus();

  // 1b. One of the company's own assemblies fits (A3): use it, or go on with the trade's questions.
  function askAssembly(offers) {
    const btns = offers.map(a => {
      const b = el("button", { class: "primary", type: "button", "data-start-assembly": a.key }, "🧩 Use my " + a.name);
      b.addEventListener("click", () => { st.assembly = a.key; you("Use my " + a.name + "."); director("Good — I'll open it on the new project's estimate."); askCustomer(); });
      return b;
    });
    const no = el("button", { class: "button", type: "button", id: "start-assembly-no" },
      st.preview.name ? "No, ask the " + st.preview.name + " questions" : "No, go on");
    no.addEventListener("click", () => { you("No, go on."); st.preview.ask_plans ? askPlans() : askCustomer(); });
    show(el("div", { class: "row", id: "start-assembly" }, ...btns, no));
  }

  // 2. Do you have plans?
  function askPlans() {
    const yes = el("button", { class: "primary", type: "button", id: "start-plans-yes" }, "📐 Yes, I have plans to upload");
    const no = el("button", { class: "button", type: "button", id: "start-plans-no" }, "✏ No, I'll type the measurements");
    yes.addEventListener("click", () => { st.has_plans = true; you("Yes, I have plans."); director("Good — after this I'll take you to the project page to upload them (PDF, DWG or DXF)."); askCustomer(); });
    no.addEventListener("click", () => { st.has_plans = false; you("No plans."); director("No problem — I'll take you to the form to type the measurements."); askCustomer(); });
    show(el("div", { class: "row", id: "start-plans" }, yes, no));
  }

  // 3. Who's it for?
  function askCustomer() {
    director("Who's it for? I need their email to send the quote later. You can skip this and add it later.");
    const name = el("input", { id: "start-cust-name", maxlength: 200, placeholder: "Customer name" });
    const email = el("input", { id: "start-cust-email", type: "email", maxlength: 200, placeholder: "customer@example.com" });
    const phone = el("input", { id: "start-cust-phone", maxlength: 40, placeholder: "Phone" });
    const addr = el("input", { id: "start-address", maxlength: 500, placeholder: "Job address" });
    const due = el("input", { id: "start-due", type: "date" });
    name.value = preVal("name", 200); email.value = preVal("email", 200);
    phone.value = preVal("phone", 40); addr.value = preVal("address", 500);
    const go1 = el("button", { class: "primary", type: "button", id: "start-go" }, "Start →");
    go1.addEventListener("click", async () => {
      go1.disabled = true; msg.replaceChildren(el("p", { class: "muted" }, "Starting…"));
      const customer = { name: name.value.trim(), email: email.value.trim(), phone: phone.value.trim(), address: addr.value.trim() };
      try {
        const r = await api("POST", "/director/intake", { request: st.request, has_plans: st.has_plans === true,
          customer, address: addr.value.trim() || null, due_date: due.value || null,
          ...(st.assembly ? { assembly_key: st.assembly } : {}) });
        toast(peopleText(r.say));
        go(r.route);
      } catch (e) { go1.disabled = false; if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
    });
    show(el("div", { class: "row", id: "start-customer" }, el("label", {}, "Customer", name), el("label", {}, "Email", email),
           el("label", {}, "Phone", phone)),
         el("div", { class: "row" }, el("label", {}, "Job address", addr), el("label", {}, "Due date (optional)", due)),
         el("div", { class: "row" }, go1));
    name.focus();
  }
}

// ------------------------------------------------------------------ Quick estimate (Sprint 2)
async function renderQuick(main, estimateId) {
  const mods = await api("GET", "/modules?path=quick");
  let est = null;
  if (estimateId) est = (await api("GET", "/estimates/" + estimateId + "/project")).estimate;
  const parts = [el("p", {}, est ? el("a", { href: "#/projects/" + est.id }, "← " + (est.title || "Estimate " + est.id))
                                : el("a", { href: "#/dashboard" }, "← Dashboard")),
                 el("div", { class: "page-head" },
                   el("h2", {}, "⚡ Quick estimate" + (est ? " for " + (est.title || "estimate " + est.id) : "")), helpLink("quick"))];
  if (!can("quick_estimate")) {
    main.replaceChildren(...parts, el("p", { class: "error" }, "Your role can't give quick quotes."));
    return;
  }
  const services = mods.modules.filter(m => m.category === "service");
  const others = mods.modules.filter(m => m.category !== "service");
  const pick = el("select", { id: "quick-module", "aria-label": "Service" },
    el("option", { value: "" }, "Choose a service…"),
    services.length ? el("optgroup", { label: "Services" }, services.map(m => el("option", { value: m.id }, m.name))) : null,
    others.length ? el("optgroup", { label: "Trades" }, others.map(m => el("option", { value: m.id }, m.name))) : null);
  // 2026-12-05 (A1): the company's own assemblies are jobs too - picked here, they're added on the estimate page.
  let mine = [];
  if (state.me && ["owner", "manager", "staff"].includes(state.me.role)) {     // the roles that open and apply assemblies
    try { mine = (await api("GET", "/assemblies")).company || []; } catch (e) { mine = []; }
  }
  if (mine.length) pick.append(el("optgroup", { label: "Your assemblies", id: "quick-assemblies" },
    mine.map(a => el("option", { value: "asm:" + a.key }, "🧩 " + a.name))));
  const form = el("form", { class: "card section", id: "quick-form" });
  const result = el("div", { id: "quick-result" });
  const steps = el("p", { class: "muted", id: "quick-steps" }, "1 Pick a service → 2 Answer the questions → 3 Price it → 4 Approve and send");
  const next = el("p", { class: "note", id: "quick-next-hint" }, "Next: choose a service above.");
  parts.push(el("p", { class: "muted" }, "Price a small service job in a few taps — no plans needed. Pick a service, answer a few questions, and get a price from your Price Book."),
             steps, next,
             el("div", { class: "card section" }, el("label", {}, "What's the job?", pick)), form, result);
  main.replaceChildren(...parts);

  pick.addEventListener("change", async () => {
    if (form._stopAutosave) form._stopAutosave();      // the emptied form must not be auto-saved as the old trade
    form.dataset.unsaved = "";
    form.replaceChildren(); result.replaceChildren();
    next.textContent = pick.value ? "Next: answer the questions below, then press Price it." : "Next: choose a service above.";
    if (!pick.value) return;
    if (pick.value.startsWith("asm:")) { quickAssembly(form, est, pick.value.slice(4), next); return; }
    try {
      const q = await api("GET", "/modules/" + encodeURIComponent(pick.value) + "/questions");
      buildQuickForm(form, result, q, est, next);
    } catch (e) { if (e.status !== 401) form.replaceChildren(errorBox(e)); }
  });
  const want = new URLSearchParams(location.hash.split("?")[1] || "").get("module");
  if (want && mods.modules.some(m => m.id === want)) { pick.value = want; pick.dispatchEvent(new Event("change")); }
}

// A company assembly picked in the Quick estimate (2026-12-05, A1): on a project, straight to its estimate page with the
// assembly open; with no project yet, name one first (one box, one button).
function quickAssembly(form, est, key, next) {
  const target = id => "#/estimates/" + id + "?assembly=" + encodeURIComponent(key);
  if (est) { go(target(est.id)); return; }
  next.textContent = "Next: name the project, then add the assembly to it.";
  const title = el("input", { id: "quick-asm-title", maxlength: 200, placeholder: "e.g. Garcia hall bathroom", "aria-label": "Project name" });
  const go1 = el("button", { class: "primary", type: "button", id: "quick-asm-start" }, "Start the project and add it");
  const msg = el("div", { role: "status" });
  form.replaceChildren(el("div", { class: "row" }, el("label", {}, "Project name ", title), go1), msg);
  title.focus();
  go1.addEventListener("click", async () => {
    if (!title.value.trim()) { title.focus(); return; }
    go1.disabled = true;
    try {
      const made = await api("POST", "/estimates", { title: title.value.trim(), trades: [] });
      go(target(made.id));
    } catch (e) { go1.disabled = false; if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
  });
}

// A list question (2026-11-29, David - windows and doors): a table, one row per item (location, width x height, qty,
// style, glass, frame), with Add row / ✕. Rows left blank are skipped by the server.
function listCell(c, value) {
  const attrs = { "data-col": c.id, "aria-label": c.label + (c.unit ? " (" + c.unit + ")" : "") };
  if (c.type === "choice") {
    const v = value !== undefined && value !== null ? value : c.default;
    const sel = el("select", attrs, (c.choices || []).map(x => el("option", { value: x.value, selected: String(v) === String(x.value) }, x.label)));
    if (!c.pictures) return sel;
    // 2026-11-30 (David): a small picture of the picked style / shutter type beside it; click it to see it big
    const thumb = el("img", { class: "choice-thumb", "data-thumb": c.id, alt: "", title: "Click to see it bigger" });
    const show = () => {
      const pick = (c.choices || []).find(x => x.value === sel.value);
      if (pick && pick.picture) {
        thumb.hidden = false; thumb.alt = pick.label;
        if (thumb.dataset.url !== pick.picture.url) { thumb.dataset.url = pick.picture.url; apiImage(thumb, pick.picture.url); }
      } else { thumb.hidden = true; thumb.dataset.url = ""; thumb.removeAttribute("src"); }
    };
    sel.addEventListener("change", show);
    thumb.addEventListener("click", () => {
      const pick = (c.choices || []).find(x => x.value === sel.value);
      if (pick && pick.picture) showPicture(pick.picture.url, pick.label + (pick.help ? " - " + pick.help : ""));
    });
    show();
    return el("span", { class: "cell-pic" }, sel, thumb);
  }
  if (c.type === "text") return el("input", { ...attrs, maxlength: 80, value: value || null, placeholder: c.label });
  const v = value !== undefined && value !== null ? value : (c.type === "integer" ? c.default : null);
  return el("input", { ...attrs, "data-num": "1", type: "number", inputmode: "decimal", step: c.type === "integer" ? "1" : "any",
                       min: c.min, max: c.max, value: v === undefined ? null : v, placeholder: c.unit || "" });
}

function listInput(q, rows) {
  const body = el("tbody", {});
  const addRow = (r) => {
    const tr = el("tr", { "data-row": "1" }, (q.columns || []).map(c => el("td", {}, listCell(c, r ? r[c.id] : undefined))),
      el("td", {}, el("button", { type: "button", class: "button small", title: "Remove this row", "aria-label": "Remove this row" }, "✕")));
    tr.querySelector("button").addEventListener("click", () => {
      const form = tr.closest("form");
      tr.remove();
      if (!body.children.length) addRow();
      if (form) form.dispatchEvent(new Event("rows-changed"));    // auto-save (2026-12-01)
    });
    body.append(tr);
  };
  (rows && rows.length ? rows : [null]).forEach(addRow);
  const add = el("button", { type: "button", class: "button", "data-list-add": q.id }, "＋ Add row");
  add.addEventListener("click", () => addRow());
  // 2026-12-01 (David: "a button next to hurricane shutters and interior shutters that populates the list from the
  // window list, so the user doesn't retype each window; adding more windows later copies only the new ones, and
  // typing rows by hand still works"): any other list with a location, width and height copies those (and the qty)
  // from the windows list. A window already in this list (same location and size) isn't copied twice; rows typed by
  // hand stay; the other columns start at their defaults.
  const ids = (q.columns || []).map(c => c.id);
  let copy = null;
  if (q.id !== "openings" && ["location", "width", "height"].every(c => ids.includes(c))) {
    copy = el("button", { type: "button", class: "button", "data-list-copy": q.id,
                          title: "Add a row here for each window in the windows list that isn't here yet" }, "⧉ Copy from the windows list");
    const msg = el("span", { class: "muted small", "data-list-copy-msg": q.id });
    copy.addEventListener("click", () => {
      const form = copy.closest("form") || document;
      const src = form.querySelector('[data-list="openings"]');
      if (!src) { msg.textContent = "There's no windows list on this form."; return; }
      const val = (tr, col) => { const i = tr.querySelector('[data-col="' + col + '"]'); return i ? i.value.trim() : ""; };
      const key = (loc, w, h) => [loc.toLowerCase(), Number(w), Number(h)].join("|");
      const have = new Set([...body.querySelectorAll("tr[data-row]")]
        .filter(tr => val(tr, "width") && val(tr, "height")).map(tr => key(val(tr, "location"), val(tr, "width"), val(tr, "height"))));
      // the empty starting row is replaced, not kept under the copied ones
      for (const tr of [...body.querySelectorAll("tr[data-row]")]) {
        if (!val(tr, "location") && !val(tr, "width") && !val(tr, "height")) tr.remove();
      }
      let n = 0, skipped = 0;
      for (const tr of src.querySelectorAll("tr[data-row]")) {
        const loc = val(tr, "location"), w = val(tr, "width"), h = val(tr, "height");
        if (!w || !h) continue;                                     // a windows row not filled in yet
        if (have.has(key(loc, w, h))) { skipped++; continue; }
        addRow({ location: loc || null, width: Number(w), height: Number(h), qty: Number(val(tr, "qty")) || 1 });
        have.add(key(loc, w, h)); n++;
      }
      if (!body.children.length) addRow();
      msg.textContent = n ? "Copied " + n + " window" + (n === 1 ? "" : "s") + (skipped ? " (" + skipped + " already here)" : "") +
        " - set each one's type, and remove any that don't need one."
        : (skipped ? "Every window is already here." : "The windows list has no sizes yet.");
      if (n && form.dispatchEvent) form.dispatchEvent(new Event("rows-changed"));
    });
    copy = el("span", { class: "row" }, copy, msg);
  }
  // a column with an explanation (Style, Glass, Frame, shutter Type) shows it on hover, like the other questions
  // 2026-11-30: a column with pictures shows each choice's picture beside its line in the pop-up
  const head = el("thead", {}, el("tr", {}, (q.columns || []).map(c => el("th", {},
    hoverLabel(c, c.label + (c.unit ? " (" + c.unit + ")" : ""), c.pictures ? () => choiceTip(c) : null))), el("th", {}, "")));
  // 2026-12-01 (David): wide lists scroll sideways (app.css); the hint shows only while there are columns out of view
  const wrap = el("div", { class: "table-wrap", "data-list-wrap": q.id }, el("table", { class: "list-table" }, head, body));
  const hint = el("p", { class: "scroll-hint", "data-scroll-hint": q.id, hidden: true },
    "↔ More columns to the right - scroll sideways (Shift + mouse wheel, or drag the bar below the list).");
  const fit = () => { hint.hidden = wrap.scrollWidth <= wrap.clientWidth + 2 || wrap.scrollLeft + wrap.clientWidth >= wrap.scrollWidth - 2; };
  wrap.addEventListener("scroll", fit, { passive: true });
  if (window.ResizeObserver) new ResizeObserver(fit).observe(wrap);
  else setTimeout(fit, 0);
  return el("div", { class: "qlist", "data-list": q.id, id: "q-" + q.id },
    el("strong", {}, hoverLabel(q, q.label)), wrap, hint,
    el("div", { class: "row" }, add, copy));
}

// The answers on a question form: plain questions by data-q, list questions as arrays of row objects.
function collectAnswers(form) {
  const answers = {};
  for (const i of form.querySelectorAll("[data-q]")) {
    if (i.type === "checkbox") answers[i.dataset.q] = i.checked;
    else if (i.value !== "") answers[i.dataset.q] = i.tagName === "SELECT" ? i.value : Number(i.value);
  }
  for (const box of form.querySelectorAll("[data-list]")) {
    const rows = [];
    for (const tr of box.querySelectorAll("tr[data-row]")) {
      const row = {};
      let filled = false;
      for (const i of tr.querySelectorAll("[data-col]")) {
        if (i.value === "") continue;
        row[i.dataset.col] = i.dataset.num ? Number(i.value) : i.value;
        if (i.tagName !== "SELECT" && !(i.dataset.col === "qty")) filled = true;     // defaults alone don't make a row
      }
      if (filled) rows.push(row);
    }
    answers[box.dataset.list] = rows;
  }
  return answers;
}

function questionInput(q) {
  const id = "q-" + q.id;
  if (q.type === "list") return listInput(q, Array.isArray(q.default) ? q.default : []);   // saved rows on Edit answers
  if (q.type === "boolean") {
    return el("label", { class: "check" }, el("input", { type: "checkbox", id, "data-q": q.id, checked: q.default === true }),
      " ", hoverLabel(q, q.label));
  }
  let input;
  if (q.type === "choice") {
    input = el("select", { id, "data-q": q.id, required: q.required },
      q.required && (q.default === null || q.default === undefined) ? el("option", { value: "" }, "Choose…") : null,
      (q.choices || []).map(c => el("option", { value: c.value, selected: String(q.default) === String(c.value) }, c.label)));
  } else {
    input = el("input", { id, "data-q": q.id, type: "number", inputmode: "decimal", required: q.required,
      step: q.type === "integer" ? "1" : "any", min: q.min, max: q.max,
      value: q.default === null || q.default === undefined ? null : q.default });
  }
  return el("label", {}, hoverLabel(q, q.label + (q.unit ? " (" + q.unit + ")" : "") + (q.required ? " *" : "")), input);
}

// The question's own text shows its explanation when you hover over it (2026-11-18, Jamie): no note under the box.
// Questions with an explanation get a light dotted underline so you know you can hover them.
function hoverLabel(q, text, build) {
  if (!q.help) return text;
  const s = el("span", { class: "help-hover", tabindex: "0", "aria-label": text + ". " + q.help }, text);
  let tip = null;
  const hide = () => {
    if (!tip) return;
    tip.remove(); tip = null;
    window.removeEventListener("scroll", hide, true);
  };
  const show = () => {
    if (tip) return;
    // look: app.css (inline styles are blocked); build() gives a richer body (choices with pictures, 2026-11-30)
    tip = el("div", { role: "tooltip", class: "help-hover-tip" + (build ? " with-pics" : "") }, build ? build() : q.help);
    document.body.append(tip);
    const r = s.getBoundingClientRect(), w = tip.offsetWidth, h = tip.offsetHeight;
    const left = Math.min(Math.max(8, r.left), window.innerWidth - w - 8);
    const top = r.top - h - 8 >= 8 ? r.top - h - 8 : r.bottom + 8;
    tip.style.left = left + "px"; tip.style.top = top + "px";
    window.addEventListener("scroll", hide, true);
  };
  s.addEventListener("mouseenter", show);
  s.addEventListener("mouseleave", hide);
  s.addEventListener("focus", show);
  s.addEventListener("blur", hide);
  s.addEventListener("click", ev => { ev.preventDefault(); s.focus(); show(); });
  return s;
}

// The hover pop-up of a choice column with pictures (2026-11-30, David): each choice's picture beside its line.
function choiceTip(c) {
  return (c.choices || []).map(x => el("div", { class: "tip-choice" },
    x.picture ? apiImage(el("img", { alt: "" }), x.picture.url) : el("span", { class: "tip-nopic" }),
    el("span", {}, el("b", {}, x.label), x.help ? ": " + x.help : "")));
}

// A picture big on the screen (a price book item's or a choice's), with Close.
function showPicture(url, caption) {
  const old = $("picture-viewer");
  if (old) old.remove();
  const close = () => { box.remove(); document.removeEventListener("keydown", onKey); };
  const onKey = ev => { if (ev.key === "Escape") close(); };
  const box = el("div", { class: "drawing-viewer", id: "picture-viewer", role: "dialog", "aria-modal": "true", "aria-label": caption || "Picture" },
    apiImage(el("img", { alt: caption || "" }), url),
    el("div", { class: "bar" }, el("span", {}, caption || ""),
      el("button", { type: "button", class: "primary", id: "picture-viewer-close", onclick: close }, "Close")));
  box.addEventListener("click", ev => { if (ev.target === box) close(); });
  document.addEventListener("keydown", onKey);
  document.body.append(box);
}

function buildQuickForm(form, result, q, est, next, opts = {}) {
  // 2026-12-15 (David: "when I entered 10 it automatically went to display the new price when it should have waited for
  // me to hit price it"): the project's Edit panel passes priceOnly - nothing goes to the server (no save, no re-price)
  // until Price it; what's typed is still kept in this browser meanwhile. ⚡ Quick estimate keeps saving as you type.
  const autoOn = !!est && !opts.priceOnly;
  // 2026-12-01 (David: "Make sure all trades autosave data the same way"): what's typed is kept in this browser as you
  // type and comes back if the page is left. Adding a trade to a project saves it a moment after you type (the same
  // save as Edit answers, same draft key, so Edit answers picks up anything left over). A brand-new project isn't
  // made until Price it is pressed (no stray projects), so its answers are only kept in the browser until then.
  const draftKey = "estimator-draft-" + (est ? est.id : "new") + "-" + q.module.id;
  let draft = null;
  try { draft = JSON.parse(localStorage.getItem(draftKey) || "null"); } catch (e) { draft = null; }
  const firstDefault = Object.fromEntries(q.questions.map(qq => [qq.id, qq.default]));   // the manifest defaults
  // 2026-12-06 (human-style test, quick deep link): on a project that already has this trade, its saved answers
  // are the starting point (the same source Edit answers uses) - the deep link opened with blank boxes, so a
  // person had to retype everything to change one answer. A draft left in this browser still wins (below).
  if (est && est.sections) {
    const sec = est.sections.find(s => s.module_id === q.module.id);
    if (sec && sec.answers) for (const qq of q.questions) {
      const v = sec.answers[qq.id];
      if (v !== null && v !== undefined) qq.default = v;
    }
  }
  if (draft && draft.answers) {
    for (const qq of q.questions) {
      const v = draft.answers[qq.id];
      if (v !== undefined && v !== null) qq.default = v;
    }
  }
  const fields = q.questions.map(questionInput);
  const extras = [];
  let title = null, addr = null;
  if (!est) {
    title = el("input", { id: "quick-title", maxlength: 200, placeholder: q.module.name + " – customer or address" });
    addr = el("input", { id: "quick-address", maxlength: 500, placeholder: "Job address" });
    if (draft) { title.value = draft.title || ""; addr.value = draft.address || ""; }
    extras.push(el("div", { class: "row" }, el("label", {}, "Project name (optional)", title), el("label", {}, "Address", addr)));
  }
  const btn = el("button", { class: "primary", type: "submit", id: "quick-price" }, "Price it");
  const status = el("span", { class: "muted small", id: "autosave-quick-" + q.module.id, "aria-live": "polite" },
    autoOn ? "Changes save automatically a moment after you type." : "What you type is kept in this browser until you press Price it.");
  // 2026-11-27 (Jamie), 2026-12-28 (the owner): services only - describe the job, highlight it on the satellite map or a photo (job_pictures.js)
  const upload = q.module.category === "service" ? drawingBox(form, q, est, next) : null;
  // list questions (tables) go full width above the rest
  const lists = fields.filter((f, n) => q.questions[n].type === "list");
  const plain = fields.filter((f, n) => q.questions[n].type !== "list" && !q.questions[n].more);
  // 2026-12-04 (UX review T5): questions most jobs leave at their default sit under a collapsed "More options" - open
  // when one of them already has a changed answer (Edit answers, a restored draft), so nothing typed is hidden
  // 2026-12-04 (B3): `more` can also name its own group (Electrical's "Wiring takeoff (from plans)"); each group is its
  // own collapsed box, "More options" first. The first box keeps the id quick-more, the others quick-more-<n>.
  // A saved answer that differs from the manifest default opens its group too (the deep link fills saved
  // answers in, and one of them sitting in a closed "More options" would be hidden - T5, 2026-12-06).
  const changedAnswer = x => (draft && draft.answers && draft.answers[x.id] !== undefined &&
                              String(draft.answers[x.id]) !== String(firstDefault[x.id]))
                             || String(x.default) !== String(firstDefault[x.id]);
  const groups = new Map();
  q.questions.forEach((x, n) => {
    if (x.type === "list" || !x.more) return;
    const name = typeof x.more === "string" ? x.more : "More options";
    if (!groups.has(name)) groups.set(name, { qs: [], fields: [] });
    groups.get(name).qs.push(x); groups.get(name).fields.push(fields[n]);
  });
  const names = [...groups.keys()].sort((a, b) => (a === "More options" ? -1 : b === "More options" ? 1 : 0));
  const mores = names.map((name, i) => {
    const g = groups.get(name);
    // 2026-12-15 (David: "shouldn't it just layout all the quick questions?"): in the project's Edit panel every group
    // opens - reviewing a priced job means seeing every answer; a new quick quote still folds the rarely-changed ones
    return el("details", { class: "card section more-options", id: i ? "quick-more-" + i : "quick-more", "data-group": name,
                           open: opts.priceOnly || g.qs.some(changedAnswer) },
      el("summary", {}, name + " (" + g.fields.length + ")"), el("div", { class: "qgrid" }, g.fields));
  });
  // replaceChildren writes a null as the word "null" (a trade has no drawing box), so leave the empty parts out
  form.replaceChildren(...[el("strong", {}, q.module.name), q.module.description ? el("p", { class: "muted" }, q.module.description) : null,
    upload, ...lists, el("div", { class: "qgrid" }, plain), ...mores, ...extras, el("div", { class: "row" }, btn, status)].filter(Boolean));
  // 2026-12-04 (B3): a question with show_if appears only when that choice has one of its values (Flooring's coating
  // questions only for a coating); hidden, it keeps its default, which changes nothing for the other choices
  const showIfs = q.questions.map((x, n) => [x, fields[n]]).filter(([x]) => x.show_if);
  const applyShowIf = () => {
    for (const [x, f] of showIfs) {
      const ok = Object.entries(x.show_if).every(([other, vals]) => {
        const input = form.querySelector("#q-" + other);
        return input && vals.includes(input.value);
      });
      f.style.display = ok ? "" : "none";
      f.dataset.showIf = ok ? "shown" : "hidden";
    }
  };
  // picking another trade rebuilds this same form: the old trade's listener comes off first
  if (form._showIf) form.removeEventListener("change", form._showIf);
  form._showIf = showIfs.length ? applyShowIf : null;
  if (showIfs.length) { applyShowIf(); form.addEventListener("change", applyShowIf); }
  const keepDraft = () => {
    const d = { at: Date.now(), answers: collectAnswers(form) };
    if (!est) { d.title = title.value; d.address = addr.value; }
    try { localStorage.setItem(draftKey, JSON.stringify(d)); } catch (e) { /* private mode */ }
  };
  const dropDraft = () => { try { localStorage.removeItem(draftKey); } catch (e) { /* private mode */ } };
  const stamp = () => new Date().toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  let timer = null, saving = false, again = false, gone = false;
  // Picking another trade rebuilds this form: the old trade's waiting save is dropped (its answers are already kept in
  // the browser and come back when that trade is picked again), so it can't send the new trade's answers.
  if (form._stopAutosave) form._stopAutosave();
  form._stopAutosave = () => { gone = true; clearTimeout(timer); };
  const autoSave = async () => {                        // only when adding to a project that already exists
    if (gone) return;
    if (saving) { again = true; return; }
    saving = true; again = false;
    keepDraft();
    status.replaceChildren("Saving…");
    try {
      const r = await api("POST", "/quick", { module_id: q.module.id, answers: collectAnswers(form), estimate_id: est.id, rev: est.rev });
      if (r && r.rev) est.rev = r.rev;
      dropDraft();
      form.dataset.unsaved = "";
      status.replaceChildren("✓ Saved " + stamp() + (r && r.totals ? " — estimate total " + money(r.totals.total_cents) : "") +
        ". Press Price it to see the lines.");
    } catch (e) {
      if (e.status === 401) return;
      // a question not answered yet isn't an error while typing: say what's still needed and try again on the next change
      const missing = e.body && e.body.missing && e.body.missing.length;
      status.replaceChildren(missing
        ? el("span", { class: "muted" }, "Not saved yet — still needed: " + e.body.missing.join(", ") + ". Kept in this browser meanwhile.")
        : el("span", { class: "error" }, "Not saved yet: " + (e.message || "the save failed") + ". It's kept in this browser and saves when that's fixed."));
    } finally {
      saving = false;
      if (again) autoSave();
    }
  };
  const changed = () => {
    keepDraft();
    if (!autoOn) {
      if (est) form.dataset.unsaved = "1";
      status.replaceChildren("Kept in this browser " + stamp() + " — press Price it to " + (est ? "save and re-price." : "save the project."));
      return;
    }
    form.dataset.unsaved = "1";
    status.replaceChildren("Unsaved changes…");
    clearTimeout(timer);
    timer = setTimeout(autoSave, 1500);
  };
  form.oninput = changed;
  form.onchange = changed;
  // a row removed, or rows copied from the windows list. Picking another trade rebuilds this same form, so the old
  // listener comes off first (it would save the other trade's answers).
  if (form._rowsChanged) form.removeEventListener("rows-changed", form._rowsChanged);
  form._rowsChanged = changed;
  form.addEventListener("rows-changed", changed);
  form.dataset.unsaved = "";
  // 2026-12-04 (human-style test B1): after the first Price it, this form keeps working on the project it made, so
  // Price it again updates that one (the server makes a new project only if that quote was already approved or sent)
  let made = null;
  form.onsubmit = async ev => {
    ev.preventDefault();
    clearTimeout(timer);
    const answers = collectAnswers(form);
    const body = { module_id: q.module.id, answers };
    if (est) { body.estimate_id = est.id; body.rev = est.rev; }
    else { body.title = title.value; body.address = addr.value; if (made) body.job_id = made; }
    btn.disabled = true;
    // 2026-12-28 (the owner: "when I hit price it, we need a busy indicator, and we need the screen to scroll down when the new details of the price are available")
    btn.replaceChildren(el("span", { class: "spin" }), "Pricing…");
    btn.setAttribute("aria-busy", "true");
    result.replaceChildren(el("div", { class: "card section quick-busy", id: "quick-busy", role: "status" }, el("span", { class: "spin big" }), el("strong", {}, "Working out the price…")));
    $("quick-busy").scrollIntoView({ behavior: "smooth", block: "center" });
    try {
      const r = await api("POST", "/quick", body);
      if (est) est.rev = r.rev;                        // a second "Price it" uses the new rev
      else if (r.job) made = r.job.id;
      dropDraft();
      form.dataset.unsaved = "";
      status.replaceChildren((r.updated ? "✓ Updated project #" + r.id + " " : "✓ Saved ") + stamp());
      showQuickResult(result, r, q.module);
      if ($("quick-total")) $("quick-total").scrollIntoView({ behavior: "smooth", block: "start" });
      if (upload) upload.keep(r.id);                   // its pictures go with the project, while the price is on the page already
      if (next) next.textContent = r.job ? "Priced. Next: approve and send the quote." : "Priced. Next: open the project to carry on.";
    } catch (e) {
      if (e.status === 401) return;
      const extra = e.body && e.body.missing ? " (" + e.body.missing.join(", ") + ")" : "";
      result.replaceChildren(el("p", { class: "error", role: "alert" }, e.message + extra));
      result.scrollIntoView({ behavior: "smooth", block: "center" });
    } finally { btn.disabled = false; btn.removeAttribute("aria-busy"); btn.textContent = "Price it"; $("quick-busy") && $("quick-busy").remove(); }
  };
  if (draft && draft.answers) {
    status.replaceChildren("Restored what you typed " + new Date(draft.at).toLocaleString() + " that wasn't saved" +
      (autoOn ? " — saving it now…" : " — press Price it to " + (est ? "save and re-price." : "save the project.")));
    if (autoOn) { form.dataset.unsaved = "1"; autoSave(); }
  }
}

// "Upload your drawing - let's get an estimate" (2026-11-27, Jamie). Services only. The company's AI reads the drawing,
// sketch or photo and answers this service's questions; each answer it filled is marked "AI filled - check it" (hover
// for what it saw) until a person changes it. Nothing is priced until the person presses Price it.
const DRAWING_MAX = 3;
function shrinkDrawing(file, maxPx = 1600) {      // phone photos are big: send at most 1600 px on the long side
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onerror = () => reject(new Error(file.name + " couldn't be read"));
    r.onload = () => {
      const img = new Image();
      img.onerror = () => reject(new Error(file.name + " isn't a picture (PNG, JPG or WebP)"));
      img.onload = () => {
        const k = Math.min(1, maxPx / Math.max(img.naturalWidth, img.naturalHeight));
        const c = document.createElement("canvas");
        c.width = Math.max(1, Math.round(img.naturalWidth * k)); c.height = Math.max(1, Math.round(img.naturalHeight * k));
        const g = c.getContext("2d");
        g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height);
        g.drawImage(img, 0, 0, c.width, c.height);
        resolve(c.toDataURL("image/jpeg", 0.88));
      };
      img.src = r.result;
    };
    r.readAsDataURL(file);
  });
}

// 2026-12-02 (David: "if I have the Estimator App open in my phone, can I use the phone to take the picture like in the jobs
// app ... a user friendly Camera button but still keep the Take Photo, Photo Library and Choose File"): 📷 Camera opens the
// phone's back camera straight away (capture="environment", like the Jobs app); the picture it takes is added to the
// existing file box `target` (appended when it takes several, else replacing) and its change event fires, so everything
// that box already does works the same. The box's own chooser (Take Photo / Photo Library / Choose File) stays. On a PC,
// which has no back camera, the browser just opens its file chooser.
function cameraButton(target, id, title, cls) {
  const cam = el("input", { type: "file", accept: "image/*", capture: "environment", hidden: true, id: id + "-input",
                            "aria-label": "Take a picture with the camera" });
  const btn = el("button", { type: "button", class: (cls || "button") + " camera-btn", id,
                             title: title || "Take a picture with the phone's camera" }, "📷 Camera");
  btn.addEventListener("click", () => cam.click());
  cam.addEventListener("change", () => {
    const shot = Array.from(cam.files || []);
    if (!shot.length) return;
    try {
      const dt = new DataTransfer();
      if (target.multiple) for (const f of Array.from(target.files || [])) dt.items.add(f);
      for (const f of shot) dt.items.add(f);
      target.files = dt.files;
    } catch (e) {
      target.files = cam.files;                       // an older browser without DataTransfer: the new picture alone
    }
    cam.value = "";
    target.dispatchEvent(new Event("change", { bubbles: true }));
  });
  return el("span", { class: "camera-wrap" }, btn, cam);
}

// showDrawingViewer(root, urls, start): picture_viewer.js (the Jobs app shows a job's maps with it too)

function fillFromDrawing(form, q, r, status) {
  const labelOf = id => { const x = q.questions.find(z => z.id === id); return x ? x.label : id; };
  for (const old of form.querySelectorAll(".ai-filled")) { old.classList.remove("ai-filled"); old.removeAttribute("title"); }
  let filled = 0;
  for (const [id, value] of Object.entries(r.answers || {})) {
    const input = form.querySelector('[data-q="' + id + '"]');
    if (!input) continue;
    if (input.type === "checkbox") input.checked = value === true;
    else input.value = String(value);
    const box = input.closest("label") || input;
    box.classList.add("ai-filled");
    box.title = "✨ AI filled - check it" + (r.why && r.why[id] ? ": " + r.why[id] : "");
    const clear = () => { box.classList.remove("ai-filled"); box.removeAttribute("title"); };
    input.addEventListener("change", clear, { once: true });
    input.addEventListener("input", clear, { once: true });
    filled++;
  }
  const missing = (r.not_shown || []).map(labelOf);
  status.replaceChildren(...[      // replaceChildren shows a null as the word "null", so the empty parts are dropped
    el("p", { class: "note" }, "✨ The AI filled in " + filled + " answer" + (filled === 1 ? "" : "s") + " (marked ✨ — hover to see what it saw)."
      + (r.summary ? " " + r.summary : "")),
    missing.length ? el("p", { class: "note warn" }, "Couldn't tell from the picture — check or fill in: " + missing.join(", ") + ".") : null,
    (r.dropped || []).length ? el("p", { class: "muted" }, "Left out: " + r.dropped.map(d => labelOf(d.id) + " (" + d.reason + ")").join("; ")) : null]
    .filter(Boolean));
}

function showQuickResult(box, r, mod) {
  const section = (r.sections || []).find(s => s.module_id === mod.id);
  const lines = section ? section.lines : [];
  const total = r.totals ? r.totals.total_cents : 0;
  box.replaceChildren(el("div", { class: "card section result", id: "quick-total" },
    el("div", { class: "big-money" }, money(total)),
    el("p", { class: "muted" }, (r.created ? "New project " : "Updated ") + "#" + r.id + " · " + (r.title || "")),
    (r.warnings || []).map(w => el("p", { class: "note warn" }, "⚠ " + w)),
    lines.length ? el("table", { class: "list" },
      el("thead", {}, el("tr", {}, el("th", {}, "Item"), el("th", {}, "Qty"), el("th", {}, "Line total"))),
      el("tbody", {}, lines.map(l => el("tr", {}, el("td", {}, l.description), el("td", {}, shownQty(l) || l.quantity + " " + l.unit),
        el("td", { class: "money" }, money(l.total_cents)))))) : null,
    ...quickNextStep(r, mod),
    el("div", { class: "row" },
      // Sprint 4: a new quick quote is a Director job - its page carries on to approve, send and convert. When the
      // quote can be approved and sent right here (U4), the job page is the second way, not the main one.
      r.job ? el("a", { class: quickCanSend(r) ? "button" : "primary button", href: "#/jobs/" + r.job.id, id: "quick-next" },
                 quickNextLabel(r)) : null,
      el("a", { class: r.job ? "button" : "primary button", href: "#/projects/" + r.id, id: "quick-open" }, "Open the project"),
      el("a", { class: "button", href: "#/quick" }, "Another quick estimate"))));
}

// 2026-12-04 (David, UX review U4): a quick quote the person may approve is approved and sent from the price itself -
// customer email, the ticks it needs, "✓ Approve and send" (asks first, like every send) - instead of a second page.
function quickCanSend(r) {
  const ns = r.next_step || {};
  // T1 (2026-12-04): a quote waiting for review too - the owner, a manager or a staff member signs off, approves and sends in one go
  return !!(r.job && (ns.approval || ns.stage === "approve" || ns.stage === "review") && mayDoStep(ns));
}

// T3 (2026-12-04): the way to the job page names the step it leads to
function quickNextLabel(r) {
  if (quickCanSend(r)) return "Open the job page";
  const st = (r.next_step || {}).stage;
  return st === "review" ? "Next: review and approve →" : "Next: approve and send →";
}

function quickNextStep(r, mod) {
  const ns = r.next_step || {};
  if (!quickCanSend(r)) {
    const text = sayFor(ns);
    return [text ? el("p", { class: "note", id: "quick-say" }, text) : null,
            ...noticesOf(ns).map(n => noticeEl(n, mod.id))].filter(Boolean);
  }
  const j = { job: r.job };
  const ticks = [];
  let checklist = null, samples = null;
  if (ns.checklist && ns.checklist.length) {
    checklist = el("input", { type: "checkbox", id: "quick-checklist" });
    ticks.push(el("label", { class: "check" }, checklist, " Checked: " + ns.checklist.join("; ")));
  }
  if (ns.sample_prices && ns.sample_prices.length) {
    samples = el("input", { type: "checkbox", id: "quick-samples" });
    ticks.push(samplePricesCheck(samples, ns, mod.id));
  }
  const todo = ["Enter the customer's email"].concat(checklist ? ["tick Checked"] : [],
    samples ? ["tick “Use the sample prices anyway”"] : []);
  const label = ns.stage === "review" ? "✓ Sign off, approve and send" : "✓ Approve and send";   // T1: names the review
  const say = el("p", { class: "note", id: "quick-say" },
    (ns.stage === "review" ? "Check the lines and the notes below. " : "") + todo.join(", ") + ", then press " + label + ".");
  const to = el("input", { type: "email", id: "quick-send-to", value: ns.send_to || "", placeholder: "customer@example.com",
                           "aria-label": "Customer email" });
  const msg = el("div", { id: "job-message", role: "status" });
  const go = el("button", { class: "primary", type: "button", id: "quick-approve-send" }, label);
  const controls = el("div", { id: "quick-send-box" }, ...ticks, quotePictures(r.id),
    el("div", { class: "row" }, el("label", {}, "Customer email", to), go));
  j.after = async (notes, r2) => {               // the Director's answer, shown here instead of opening the job page
    if (r2 && r2.job) j.job = r2.job;
    if (j.chose) { location.hash = "#/jobs/" + j.job.id; return; }   // an option was picked: the price changed
    const ns2 = (r2 && r2.next_step) || {};
    const sent = r2 && r2.job && ns2.stage === "follow_up";
    if (sent) controls.hidden = true;
    msg.replaceChildren(...(notes || []).map(n => el("p", { class: "note warn" }, peopleText(n))),
      el("p", { class: sent ? "ok" : "note", id: "quick-sent" }, (sent ? "✅ " : "") + sayFor(ns2)));
    const hint = $("quick-next-hint");
    if (hint && sent) hint.textContent = "Sent. Next: when the customer answers, record it on the job page.";
  };
  go.addEventListener("click", () => {
    if (!to.value.trim()) { msg.replaceChildren(el("p", { class: "error" }, "Enter the customer's email address.")); to.focus(); return; }
    step(j, { approve: true, checklist_done: checklist ? checklist.checked : false, ...(ns.stage === "review" ? { reviewed: true } : {}),
              confirm_sample_prices: samples ? samples.checked : false, send: true, send_to: to.value.trim() }, msg);
  });
  const opts = optionsControls(j, ns, msg);
  if (opts) controls.querySelector(".row").append(opts.button);
  return [say, ...noticesOf(ns).map(n => noticeEl(n, mod.id)), controls,
          ...(opts ? [opts.box] : []), msg];
}

// ------------------------------------------------------------------ Price Book (Sprint 3, basic)
function dollars(cents) { return (Number(cents || 0) / 100).toFixed(2); }

async function renderPriceBook(main, screen) {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const moduleId = q.get("module") || "", samples = q.get("samples") === "1";
  const [book, mods, marks] = await Promise.all([
    api("GET", "/price-book?" + (moduleId ? "module_id=" + encodeURIComponent(moduleId) + "&" : "") + (samples ? "samples_only=1" : "")),
    api("GET", "/modules"), api("GET", "/price-book/markups")]);
  const parts = [el("div", { class: "page-head" }, el("h2", {}, screen.label),
      el("div", { class: "row" }, el("a", { class: "button", href: "#/assemblies", id: "pb-assemblies" }, "🧩 Company assemblies"),
        helpLink("price_book"))),
    el("p", { class: "muted" }, "Your costs per unit. Prices marked sample are placeholders shipped with a trade — set your own before sending bids. " +
      "Changing a price never changes a bid already made."),
    book.samples_left ? el("p", { class: "note warn", id: "samples-left" }, book.samples_left + " price(s) here are still samples.") : null,
    // Sprint 17: what's added on top of these costs.
    el("div", { class: "card section row", id: "pb-markups" }, el("strong", {}, "On top of these costs:"),
      el("span", {}, "overhead " + marks.overhead_pct + "%"), el("span", {}, "profit " + marks.profit_pct + "%"),
      el("span", {}, "labor burden " + marks.labor_burden_pct + "%"),
      el("span", {}, "tax " + marks.tax_pct + "% on " + marks.taxable_kinds.map(words).join(", ") + " (" + marks.tax_base + ")" +
      ({ by_trade: " · construction: you pay it on materials, in the price · services: charged to the customer",
         contractor: " · you pay it on materials, in the price - never charged to the customer" }[marks.tax_mode] || "")),
      marks.minimum_charge_cents ? el("span", {}, "minimum " + money(marks.minimum_charge_cents)) : null,
      marks.can_change ? el("a", { href: "#/settings?section=money", id: "pb-markups-edit" }, "Change in Settings") : null)];

  const pickMod = el("select", { id: "pb-module", "aria-label": "Trade or service" }, el("option", { value: "" }, "All trades and services"),
    mods.modules.map(m => el("option", { value: m.id, selected: m.id === moduleId }, m.name)));
  const onlySamples = el("input", { type: "checkbox", id: "pb-samples", checked: samples });
  const refilter = () => { location.hash = "#/price_book?" + new URLSearchParams({ module: pickMod.value, samples: onlySamples.checked ? "1" : "" }); };
  pickMod.addEventListener("change", refilter);
  onlySamples.addEventListener("change", refilter);
  const find = el("input", { type: "search", id: "pb-find", placeholder: "Find a price", "aria-label": "Find" });
  const kinds = [...new Set(book.prices.map(p => p.kind))].sort();
  const pickKind = el("select", { id: "pb-kind", "aria-label": "Kind" }, el("option", { value: "" }, "all kinds"),
    kinds.map(k => el("option", { value: k }, words(k))));
  parts.push(el("div", { class: "row filters" }, el("label", {}, "Show", pickMod), el("label", {}, "Kind", pickKind),
    el("label", {}, "Find", find), el("label", { class: "check" }, onlySamples, " Samples only")));

  if (!book.prices.length) {
    parts.push(el("div", { class: "card empty" }, "No prices here. ",
      el("a", { href: "#/help/set_up_your_price_book" }, "See how to add prices"),
      " or paste a supplier's list below."));
  } else {
    const tradeName = Object.fromEntries((mods.modules || []).map(m => [m.id, m.name]));
    const tbody = el("tbody", {}, book.prices.map(p => {
      // 2026-11-12, David: the cost here is read-only; a price changes only through ✏️ Edit (which asks first).
      const input = el("input", { type: "text", class: "cost", readonly: true, tabindex: "-1", "data-key": p.price_key,
                                  value: dollars(p.cost_cents), "aria-label": "Cost for " + p.description,
                                  title: "Click ✏️ Edit to change the cost" });
      const edit = el("button", { class: "link-btn", type: "button", "data-edit": p.price_key, title: "Change the cost, description, kind, unit, trade or sample mark" }, "✏️ Edit");
      const remove = el("button", { class: "link-btn", type: "button", "data-remove": p.price_key, title: "Remove this price" }, "🗑️ Remove");
      const hist = el("button", { class: "link-btn", type: "button", "data-history": p.price_key, title: "Price history and job costs" }, "📈 History");
      const row = el("tr", { "data-key": p.price_key, "data-kind": p.kind },
        el("td", {}, p.description, el("div", { class: "muted small" }, p.price_key)),
        el("td", {}, p.kind), el("td", {}, p.unit),
        el("td", { "data-trade": p.module_id || "" }, p.module_id ? (tradeName[p.module_id] || p.module_id) : "—"),
        el("td", { class: "money" }, "$", input),
        el("td", {}, el("span", { class: "status" + (p.sample ? " sample" : "") }, p.sample ? "sample" : "yours"),
          p.effective_date ? el("div", { class: "muted small" }, "from " + p.effective_date) : null),
        // 2026-11-30 (David): material items can show an example picture (windows list, its pop-ups, the quote)
        el("td", { class: "pb-pic-cell" }, p.picture_ref ? pictureControls(p.picture_ref, p.picture, p.description, "pb-pic") : ""),
        el("td", {}, edit, " ", remove, " ", hist));
      edit.addEventListener("click", () => priceEdit(row, p, mods.modules));
      remove.addEventListener("click", () => priceRemove(row, p, remove));
      hist.addEventListener("click", () => priceHistory(row, p));
      return row;
    }));
    const table = el("table", { class: "list", id: "prices" },
      el("thead", {}, el("tr", {}, el("th", {}, "Item"), el("th", {}, "Kind"), el("th", {}, "Unit"),
        el("th", {}, "Trade"), el("th", {}, "Cost per unit"), el("th", {}, "Source"),
        el("th", {}, hoverLabel({ help: "Material items can show an example picture: in the windows and doors list, its pop-ups and on the customer's quote. Add a photo of your own product; a trade's built-in drawing shows until you do." }, "Picture")),
        el("th", {}, ""))), tbody);
    const narrow = () => {
      const t = find.value.trim().toLowerCase(), k = pickKind.value;
      for (const tr of tbody.querySelectorAll("tr[data-key]")) {
        tr.hidden = (!!t && !tr.textContent.toLowerCase().includes(t)) || (!!k && tr.dataset.kind !== k);
        const next = tr.nextElementSibling;
        if (next && (next.classList.contains("pb-history") || next.classList.contains("pb-edit"))) next.hidden = tr.hidden;
      }
    };
    find.addEventListener("input", narrow);
    pickKind.addEventListener("change", narrow);
    parts.push(table, el("p", { class: "muted small", id: "pb-edit-hint" },
      "To change a price, click ✏️ Edit on its row. Every change asks before it's saved."));
  }
  if (moduleId) {                               // 2026-11-30: the trade's choices that show a picture (window style...)
    try {
      const pics = await api("GET", "/pictures/choices?module_id=" + encodeURIComponent(moduleId));
      if (pics.groups && pics.groups.length) parts.push(choicePicturesPanel(pics));
    } catch (e) { if (e.status === 401) return; }
  }
  parts.push(addPriceForm(mods.modules, moduleId), importBox(mods.modules, moduleId));
  main.replaceChildren(...parts.filter(Boolean));
}

// 2026-11-30 (David): "show an example picture of each price book material" - the picture (click it to see it big),
// ＋ Add picture / Change, and Remove for one of yours. Photos are shrunk to 800 px in the browser before sending.
// 2026-12-04 (David): "support Ctrl V for paste when the user is just snipping a picture from the web" - click the item's
// picture area (it outlines) and press Ctrl+V, or press 📋 Paste. A snip, a "Copy image" from a web page, or a copied
// picture file all work; it is shrunk to 800 px like any photo.
function clipboardImage(dt) {
  for (const it of (dt && dt.items) || []) {
    if (it.kind === "file" && /^image\//.test(it.type)) return it.getAsFile();
  }
  for (const f of (dt && dt.files) || []) if (/^image\//.test(f.type)) return f;
  return null;
}

function pictureControls(ref, pic, label, imgClass) {
  const box = el("span", { class: "pic-controls", "data-picture": ref, tabindex: "0",
                           title: "Click here, then press Ctrl+V to paste a picture you copied or snipped" });
  const file = el("input", { type: "file", accept: "image/jpeg,image/png,image/webp", hidden: true, "data-picture-file": ref,
                             "aria-label": "Picture for " + label });
  const add = el("button", { type: "button", class: "link-btn", "data-picture-add": ref,
                             title: pic ? "Replace it with a photo of your own" : "Add a photo of this item" },
    pic && pic.source === "yours" ? "🖼 Change" : "🖼 Add picture");
  const img = pic ? apiImage(el("img", { class: imgClass, alt: label, title: (pic.source === "yours" ? "Your picture" : "Built-in drawing") + " - click to see it bigger" }), pic.url) : null;
  if (img) img.addEventListener("click", () => showPicture(pic.url, label));
  const rm = pic && pic.source === "yours"
    ? el("button", { type: "button", class: "link-btn", "data-picture-remove": ref, title: "Take your picture off" }, "Remove") : null;
  add.addEventListener("click", () => file.click());
  const send = async f => {
    add.disabled = true;
    try {
      const image = await shrinkDrawing(f, 800);
      const r = await api("POST", "/pictures", { ref, image });
      toast(r.message || "Picture saved");
      route();
    } catch (e) { if (e.status !== 401) toast(e.message || String(e)); } finally { add.disabled = false; }
  };
  file.addEventListener("change", () => { const f = file.files && file.files[0]; if (f) send(f); });
  box.addEventListener("paste", ev => {
    const f = clipboardImage(ev.clipboardData);
    if (!f) { toast("There's no picture to paste. Copy or snip a picture first, then press Ctrl+V here."); return; }
    ev.preventDefault();
    send(f);
  });
  const paste = el("button", { type: "button", class: "link-btn", "data-picture-paste": ref,
                               title: "Paste a picture you copied or snipped (or click the picture area and press Ctrl+V)" }, "📋 Paste");
  paste.addEventListener("click", async () => {
    try {
      if (!navigator.clipboard || !navigator.clipboard.read) throw new Error("no clipboard read");
      for (const item of await navigator.clipboard.read()) {
        const type = item.types.find(t => /^image\//.test(t));
        if (type) { send(new File([await item.getType(type)], "the pasted picture", { type })); return; }
      }
      toast("There's no picture on the clipboard. Copy or snip one first.");
    } catch (e) {                                   // the browser won't let the page read it: Ctrl+V still works
      box.focus();
      toast("Press Ctrl+V now to paste the picture here.");
    }
  });
  if (rm) rm.addEventListener("click", async () => {
    rm.disabled = true;
    try { const r = await api("POST", "/pictures/remove", { ref }); toast(r.message || "Picture removed"); route(); }
    catch (e) { if (e.status !== 401) toast(e.message || String(e)); rm.disabled = false; }
  });
  // 2026-12-02 (David): 📷 Camera beside 🖼 Add picture - a photo straight from the phone's camera
  const cam = cameraButton(file, "pic-camera-" + String(ref).replace(/[^A-Za-z0-9_-]/g, "_"),
                           "Take a photo of this item with the phone's camera", "link-btn");
  box.append(...[img, img ? " " : null, add, " ", paste, " ", cam, rm ? " " : null, rm, file].filter(Boolean));
  return box;
}

function choicePicturesPanel(pics) {
  return el("div", { class: "card section", id: "pb-choice-pictures" },
    el("strong", {}, "🖼 Pictures for " + pics.name + " choices"),
    el("p", { class: "muted" }, "These show beside each row in the list, in the hover pop-ups and on the customer's quote. " +
      "A built-in drawing shows until you add a photo of your own."),
    pics.groups.map(g => el("div", { "data-choice-group": g.column },
      el("h3", {}, g.label),
      el("div", { class: "pb-pics-grid" }, g.choices.map(c => el("div", { class: "pb-pic-card", "data-choice": c.ref },
        el("b", {}, c.label),
        el("span", { class: "muted" }, c.picture ? (c.picture.source === "yours" ? "your picture" : "built-in drawing") : "no picture yet"),
        pictureControls(c.ref, c.picture, c.label, "pb-card-pic")))))));
}

async function askThenSave(msg, btn, path, body, doneText) {
  // Every money change asks first (spec: money writes need a person): show old -> new, then confirm.
  btn.disabled = true;
  state.busy = true;
  try {
    const r = await api("POST", path, body);
    if (!r.needs_confirmation) {
      // Fix 5: when nothing saved, say why — e.g. the Add form's code already
      // exists with a different unit, so the import skipped the row.
      const skipped = (r.skipped_rows || []).map(s => el("li", {}, "Row " + s.row + (s.item ? " (" + s.item + ")" : "") + ": " + s.reason));
      // (replaceChildren would print a null as the word "null" - 2026-11-12)
      msg.replaceChildren(...[el("p", {}, r.message || "Nothing to change."),
        skipped.length ? el("ul", {}, skipped) : null].filter(Boolean));
      return;
    }
    const yes = el("button", { class: "primary", type: "button", id: "pb-confirm" }, "Yes, save");
    const no = el("button", { class: "button", type: "button", id: "pb-cancel" }, "Cancel");
    const lines = (r.changes || []).map(c => typeof c === "string" ? el("li", {}, c) : el("li", {}, (c.description || c.price_key) + ": " +
      (c.old_cents === null || c.old_cents === undefined ? "new" : money(c.old_cents)) + " → " + money(c.new_cents) + " per " + c.unit +
      (c.was_sample ? " (was a sample)" : "")));
    const skipped = (r.skipped_rows || []).map(s => el("li", {}, "Row " + s.row + (s.item ? " (" + s.item + ")" : "") + ": " + s.reason));
    msg.replaceChildren(el("div", { class: "confirm", id: "pb-confirm-box" },
      el("p", {}, el("strong", {}, r.question)),
      lines.length ? el("ul", {}, lines) : null,
      r.more_not_shown ? el("p", { class: "muted" }, "…and " + r.more_not_shown + " more.") : null,
      skipped.length ? el("details", {}, el("summary", {}, skipped.length + " row(s) skipped"), el("ul", {}, skipped)) : null,
      el("div", { class: "row" }, yes, no)));
    yes.focus();
    await new Promise(resolve => {
      no.addEventListener("click", () => { msg.replaceChildren(el("p", { class: "muted" }, "Cancelled — nothing changed.")); resolve(); });
      yes.addEventListener("click", async () => {
        yes.disabled = no.disabled = true;
        try {
          const done = await api("POST", path, { ...body, confirm: true });
          state.busy = false;
          toast(doneText(done));
          route();
        } catch (e) { if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
        resolve();
      });
    });
  } catch (e) {
    if (e.status !== 401) msg.replaceChildren(errorBox(e));
  } finally { btn.disabled = false; state.busy = false; }
}

// Sprint 17: one price's dated history and what jobs really paid, opened under its row.
async function priceHistory(row, p) {
  const next = row.nextElementSibling;
  if (next && next.classList.contains("pb-history")) { next.remove(); return; }
  if (next && next.classList.contains("pb-edit")) next.remove();
  const cell = el("td", { colspan: 8 }, el("p", { class: "muted" }, "Loading…"));
  row.after(el("tr", { class: "pb-history", "data-history-for": p.price_key }, cell));
  try {
    const h = await api("GET", "/price-book/history/" + encodeURIComponent(p.price_key));
    const j = h.jobs || {};
    cell.replaceChildren(
      h.history.length ? el("table", { class: "list small" }, el("thead", {}, el("tr", {}, ["From", "Cost", "Source", "Set by"].map(x => el("th", {}, x)))),
        el("tbody", {}, h.history.map(x => el("tr", {}, el("td", {}, x.effective_date), el("td", { class: "num" }, money(x.cost_cents) + " / " + x.unit),
          el("td", {}, x.sample ? "sample" : (x.supplier || "yours")), el("td", {}, x.created_by || "")))))
        : el("p", { class: "muted" }, h.note || "No history yet."),
      el("p", { class: "small" }, (j.estimates_using_it || 0) + " estimate(s) used it" +
        (j.usual_estimated_unit_cost ? ", usually at " + j.usual_estimated_unit_cost : "") +
        (j.jobs_with_actuals ? "; " + j.jobs_with_actuals + " job(s) recorded, paying " + (j.actual_unit_cost || "—") + " per unit" +
          (j.jobs_run ? " (" + j.jobs_run + ")" : "") : "; no job costs recorded yet") + "."),
      ...(h.suggestions || []).map(s => el("p", { class: "note warn" }, s.message)));
  } catch (e) { if (e.status !== 401) cell.replaceChildren(errorBox(e)); }
}

// One price's details — description, kind, unit, trade — edited under its row.
// The code (price_key) is the identifier and never changes; the cost stays
// inline-editable in the table. Saving asks first, like every money change.
function priceEdit(row, p, modules) {
  const next = row.nextElementSibling;
  if (next && next.classList.contains("pb-edit")) { next.remove(); return; }
  if (next && next.classList.contains("pb-history")) next.remove();
  const desc = el("input", { type: "text", id: "pb-edit-desc", value: p.description, "aria-label": "Description" });
  const kind = el("select", { id: "pb-edit-kind", "aria-label": "Kind" },
    ["material", "labor", "equipment", "sub", "other"].map(k => el("option", { value: k, selected: k === p.kind }, words(k))));
  const unit = el("input", { type: "text", id: "pb-edit-unit", value: p.unit, "aria-label": "Unit" });
  const trade = tradeSelect("pb-edit-trade", modules, p.module_id || "");
  // 2026-11-12: every field is editable here, the cost and the sample mark too. The cost starts from what's typed in
  // the table (so a cost typed there isn't lost), and unticking Sample keeps the price as your own.
  const tableCost = row.querySelector("input.cost");
  const cost = el("input", { type: "text", inputmode: "decimal", id: "pb-edit-cost",   // not .cost: the table's Save reads those
                             value: tableCost ? tableCost.value : dollars(p.cost_cents), "aria-label": "Cost per unit" });
  const sample = el("input", { type: "checkbox", id: "pb-edit-sample", checked: !!p.sample });
  // Typing your own cost makes it your price (2026-11-13): the Sample box used to stay ticked, so a sample price you
  // had just changed was still saved as a sample. Tick it again by hand to keep a placeholder.
  const startCost = cost.value;
  cost.addEventListener("input", () => { if (cost.value.trim() !== startCost.trim()) sample.checked = false; });
  const eff = el("input", { type: "date", id: "pb-edit-effective", "aria-label": "Takes effect" });
  const save = el("button", { class: "primary", type: "button", id: "pb-edit-save" }, "Save…");
  // 2026-11-17 (David): editing "Place and finish labor" into "Place and finish smooth labor" renamed and repriced the
  // item every estimate uses, when a second item was wanted. Save as a new item keeps this one and adds a copy.
  const saveNew = el("button", { class: "button", type: "button", id: "pb-edit-save-new" }, "Save as a new item…");
  const cancel = el("button", { class: "button", type: "button", id: "pb-edit-cancel" }, "Cancel");
  const msg = el("div", { id: "pb-edit-message", role: "status" });
  const renameNote = el("p", { class: "note warn", id: "pb-edit-rename-note", hidden: true },
    "Changing the description changes this item itself: every estimate priced with " + p.price_key +
    " will use the new name and cost. For a different item, use Save as a new item… instead.");
  desc.addEventListener("input", () => { renameNote.hidden = desc.value.trim() === p.description; });
  const newBox = el("div", {});
  const cell = el("td", { colspan: 8 },
    el("div", { class: "row filters" },
      el("label", {}, "Item ", el("span", { class: "muted" }, p.price_key)),
      el("label", {}, "Description", desc),
      el("label", {}, "Kind", kind),
      el("label", {}, "Unit", unit),
      el("label", {}, "Trade", trade),
      el("label", {}, "Cost per unit ($)", cost),
      el("label", {}, "Takes effect (optional)", eff),
      el("label", { class: "check", title: "A sample is a placeholder shipped with the trade. Untick to keep this price as your own." },
        sample, " Sample (placeholder)"),
      el("span", {}, save, " ", saveNew, " ", cancel)),
    p.sample ? el("p", { class: "muted small" }, "Happy with this price? Untick Sample and click Save… to keep it as your own.") : null,
    renameNote, newBox, msg);
  row.after(el("tr", { class: "pb-edit", "data-edit-for": p.price_key }, cell));
  cancel.addEventListener("click", () => cell.closest("tr").remove());
  const checked = () => {
    const d = desc.value.trim(), u = unit.value.trim(), c = cost.value.trim().replace(/^\$/, "").replace(/,/g, "");
    if (!d) { msg.replaceChildren(errorBox({ message: "Give the item a description." })); return null; }
    if (!u) { msg.replaceChildren(errorBox({ message: "Give the item a unit, e.g. sqft." })); return null; }
    if (c === "" || isNaN(Number(c)) || Number(c) < 0) { msg.replaceChildren(errorBox({ message: "Give the cost as dollars, e.g. 250.00." })); return null; }
    return { d, u, c };
  };
  save.addEventListener("click", async () => {
    msg.replaceChildren();
    const v = checked();
    if (!v) return;
    cancel.disabled = true;
    await askThenSave(msg, save, "/price-book/" + encodeURIComponent(p.price_key) + "/edit",
      { description: v.d, kind: kind.value, unit: v.u, module_id: trade.value || null, cost: v.c, sample: sample.checked,
        effective_date: eff.value || null },
      () => "Price updated.");
    cancel.disabled = false;
  });
  saveNew.addEventListener("click", () => {
    msg.replaceChildren();
    // A code for the copy, made from its description: "Place and finish smooth labor" -> cc_place_and_finish_smooth_labor.
    const prefix = (p.price_key.match(/^[a-z]+_/) || [""])[0];
    const slug = desc.value.trim().toLowerCase().replace(/ per [a-z ]+$/, "").replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 48);
    const code = el("input", { type: "text", id: "pb-edit-new-key", "aria-label": "New item code",
      value: (slug && prefix + slug !== p.price_key ? prefix + slug : p.price_key + "_2") });
    const go = el("button", { class: "primary", type: "button", id: "pb-edit-new-go" }, "Add the new item…");
    newBox.replaceChildren(el("div", { class: "row filters" },
      el("label", {}, "New item code", code), go,
      el("span", { class: "muted small" }, p.price_key + " stays as it is; a new item is added with this code and the details above.")));
    code.focus();
    go.addEventListener("click", async () => {
      const v = checked(), k = code.value.trim();
      if (!v) return;
      if (!/^[A-Za-z0-9_.-]{1,64}$/.test(k)) { msg.replaceChildren(errorBox({ message: "Give the new item a code using letters, numbers, _ . or -." })); return; }
      if (k === p.price_key) { msg.replaceChildren(errorBox({ message: "Use a different code from " + p.price_key + " for the new item." })); return; }
      const q = s => { s = String(s); return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
      const csv = "Item code,Description,Unit,Cost,Kind\n" + [k, v.d, v.u, v.c, kind.value].map(q).join(",") + "\n";
      await askThenSave(msg, go, "/price-book/import",
        { csv_text: csv, mapping: { price_key: "Item code", description: "Description", unit: "Unit", cost: "Cost", kind: "Kind" },
          add_new: true, module_id: trade.value || null },
        r => (r.saved ? "New item " + k + " added." : "Not added: " + ((r.skipped_rows || [])[0] || {}).reason));
    });
  });
}

// Remove one price, asking first. A module key goes back to its sample price;
// a price added by hand is gone from the Price Book entirely.
function priceRemove(row, p, btn) {
  const next = row.nextElementSibling;
  if (next && next.classList.contains("pb-edit")) { next.remove(); return; }
  if (next && next.classList.contains("pb-history")) next.remove();
  const msg = el("div", { id: "pb-remove-message", role: "status" });
  row.after(el("tr", { class: "pb-edit", "data-remove-for": p.price_key }, el("td", { colspan: 8 }, msg)));
  askThenSave(msg, btn, "/price-book/" + encodeURIComponent(p.price_key) + "/remove", {},
    () => "Price removed.");
}

// Fix 5: add one price by hand. The table only edits prices that already exist,
// and the import box was the only way a new price got in. This sends one CSV row
// to /price-book/import with add_new, through the same ask-then-save confirm as
// the table and the import box — POST /price-book itself refuses unknown keys
// (price_book.py update_prices: no price called '<key>'), so it cannot add items.
// The trade a new price belongs to: it shows under that trade's filter in the Price Book.
// Blank (No trade) means the price only shows under All trades.
function tradeSelect(id, modules, currentModule) {
  return el("select", { id, "aria-label": "Trade" }, el("option", { value: "" }, "No trade"),
    (modules || []).map(m => el("option", { value: m.id, selected: m.id === currentModule }, m.name)));
}

function addPriceForm(modules, currentModule) {
  const key = el("input", { type: "text", id: "pb-add-key", placeholder: "e.g. cc_fibermesh_sqft", "aria-label": "Item code" });
  const desc = el("input", { type: "text", id: "pb-add-desc", placeholder: "Description", "aria-label": "Description" });
  const kind = el("select", { id: "pb-add-kind", "aria-label": "Kind" },
    ["material", "labor", "equipment", "sub", "other"].map(k => el("option", { value: k }, words(k))));
  const unit = el("input", { type: "text", id: "pb-add-unit", placeholder: "Unit, e.g. sqft", "aria-label": "Unit" });
  const cost = el("input", { type: "text", inputmode: "decimal", id: "pb-add-cost", placeholder: "Cost per unit", "aria-label": "Cost per unit" });
  const trade = tradeSelect("pb-add-trade", modules, currentModule);
  const add = el("button", { class: "primary", type: "button", id: "pb-add" }, "Add item");
  const msg = el("div", { id: "pb-add-message", role: "status" });
  const cell = v => { v = String(v); return /[",\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
  add.addEventListener("click", async () => {
    msg.replaceChildren();
    const k = key.value.trim(), d = desc.value.trim(), u = unit.value.trim(), c = cost.value.trim().replace(/^\$/, "");
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(k)) {
      msg.replaceChildren(errorBox({ message: "Give the item a code using letters, numbers, _ . or - (up to 64 characters)." }));
      return;
    }
    if (!d) { msg.replaceChildren(errorBox({ message: "Give the item a description." })); return; }
    if (!u) { msg.replaceChildren(errorBox({ message: "Give the item a unit, e.g. sqft." })); return; }
    if (c === "" || isNaN(Number(c)) || Number(c) < 0) {
      msg.replaceChildren(errorBox({ message: "Give the cost as dollars, e.g. 0.18." }));
      return;
    }
    const csv = "Item code,Description,Unit,Cost,Kind\n" + [k, d, u, c, kind.value].map(cell).join(",") + "\n";
    await askThenSave(msg, add, "/price-book/import",
      { csv_text: csv, mapping: { price_key: "Item code", description: "Description", unit: "Unit", cost: "Cost", kind: "Kind" },
        add_new: true, module_id: trade.value || null },
      r => (r.saved || 0) + " price(s) saved.");
  });
  return el("details", { class: "card section", id: "pb-add-box", open: true }, el("summary", {}, "Add an item"),
    el("p", { class: "muted" }, "One price, by hand. If the item code already exists, saving updates that price instead — " +
      "you'll be asked to confirm the old cost → new cost first, and a different unit is skipped, never converted. Pick a trade and the price shows under that trade's filter; leave it on No trade and it only shows under All trades."),
    el("div", { class: "row filters" },
      el("label", {}, "Item code", key), el("label", {}, "Description", desc), el("label", {}, "Kind", kind),
      el("label", {}, "Trade", trade), el("label", {}, "Unit", unit), el("label", {}, "Cost per unit", cost), add),
    msg);
}

function importBox(modules, currentModule) {
  const text = el("textarea", { id: "pb-csv", rows: 6, placeholder: "Item,Unit,Unit Price\nDriveway cleaning,sqft,0.18" });
  const addNew = el("input", { type: "checkbox", id: "pb-addnew" });
  const trade = tradeSelect("pb-import-trade", modules, currentModule);
  const eff = el("input", { type: "date", id: "pb-import-effective", "aria-label": "Effective date" });
  const check = el("button", { class: "button", type: "button", id: "pb-columns" }, "1. Check the columns…");
  const go = el("button", { class: "primary", type: "button", id: "pb-import" }, "2. Check the list…");
  const cols = el("div", { id: "pb-mapping" });
  const msg = el("div", { id: "pb-import-message", role: "status" });
  const pickers = {};
  const file = el("input", { type: "file", id: "pb-file", accept: ".csv,.txt,.xlsx,.xlsm" });
  const sheet = el("select", { id: "pb-sheet", hidden: true, "aria-label": "Sheet" });
  let staged = null; // The staged file from the stage endpoint, or null when pasting CSV.
  file.addEventListener("change", async () => {
    const f = file.files[0];
    if (!f) return;
    msg.replaceChildren();
    staged = null;
    sheet.hidden = true;
    sheet.replaceChildren();
      const ext = (f.name.split(".").pop() || "").toLowerCase();
      // Check size and type before uploading: the server answers 413/400 before
      // reading the body, so the browser sees a dropped connection instead of
      // the message - and any 4xx response fails the E2E console guard.
      // Worded to match the server stage errors (router.py _stage_price_list).
      if (f.size > 5 * 1024 * 1024) {
        msg.replaceChildren(errorBox({ message: f.name + " is " + Math.floor(f.size / 1048576) +
          " MB; the limit is 5 MB. Split the list or save just the columns you need" }));
        return;
      }
      if (!["csv", "txt", "xlsx", "xlsm"].includes(ext)) {
        msg.replaceChildren(errorBox({ message: "." + ext +
          " cannot be used; price lists can be CSV or Excel (.csv, .txt, .xlsx, .xlsm)" }));
        return;
      }
      if (ext === "csv" || ext === "txt") { text.value = await f.text(); return; }
    try {
      const r = await uploadPriceList(f);
      staged = r;
      if ((r.sheets || []).length > 1) {
        // NB: replaceChildren takes nodes, not an array — without the spread
        // the array stringifies to a text node and the select gets 0 options.
        sheet.replaceChildren(...r.sheets.map(s => el("option", { value: s }, s)));
        sheet.hidden = false;
      }
      msg.replaceChildren(el("p", { class: "muted" }, f.name + ": " + r.row_count + " row(s), " + r.columns.length + " column(s)."));
    } catch (e) { if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
  });
  sheet.addEventListener("change", () => check.click());
  text.addEventListener("input", () => { staged = null; sheet.hidden = true; });
  // Sprint 17: column mapping - the server guesses each column from its name; the user can change any of them.
  check.addEventListener("click", async () => {
    msg.replaceChildren();
    if (!staged && !text.value.trim()) { msg.append(el("p", { class: "error" }, "Paste the price list or choose a file first.")); return; }
    try {
      const body = staged ? { file_path: staged.stage_id } : { csv_text: text.value };
      if (staged && !sheet.hidden) body.sheet = sheet.value;
      const r = await api("POST", "/price-book/import/preview", body);
      for (const k of Object.keys(pickers)) delete pickers[k];
      const LABELS = { price_key: "Item code", cost: "Cost", description: "Description", unit: "Unit", kind: "Kind", supplier: "Supplier" };
      cols.replaceChildren(el("p", { class: "muted small" }, r.row_count + " row(s). Which column holds what:"),
        el("div", { class: "row filters" }, r.fields.map(f => {
          pickers[f] = el("select", { "data-field": f, "aria-label": LABELS[f] || f }, el("option", { value: "" }, "(none)"),
            r.columns.map(c => el("option", { value: c, selected: r.mapping[f] === c }, c)));
          return el("label", {}, LABELS[f] || words(f), pickers[f]);
        })),
        r.rows.length ? el("table", { class: "list small" }, el("thead", {}, el("tr", {}, r.columns.map(c => el("th", {}, c)))),
          el("tbody", {}, r.rows.map(row => el("tr", {}, r.columns.map(c => el("td", {}, row[c] || "")))))) : null);
    } catch (e) { if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
  });
  go.addEventListener("click", async () => {
    msg.replaceChildren();
    if (!staged && !text.value.trim()) { msg.append(el("p", { class: "error" }, "Paste the price list or choose a file first.")); return; }
    const mapping = {};
    for (const [f, s] of Object.entries(pickers)) if (s.value) mapping[f] = s.value;
    const body = { add_new: addNew.checked, effective_date: eff.value || null,
      mapping: Object.keys(mapping).length ? mapping : null, module_id: trade.value || null };
    if (staged) { body.file_path = staged.stage_id; if (!sheet.hidden) body.sheet = sheet.value; }
    else body.csv_text = text.value;
    await askThenSave(msg, go, "/price-book/import", body,
      r => "Imported " + (r.saved !== undefined ? r.saved : "") + " price(s).");
  });
  return el("details", { class: "card section", id: "pb-import-box" }, el("summary", {}, "Import a supplier price list (CSV or Excel file)"),
    el("p", { class: "muted" }, "Paste the rows from your supplier spreadsheet, header row first, or choose a CSV or Excel file. " +
      "Columns are found by name (item code, description, unit, unit price / cost); check them and change any that are wrong. " +
      "Rows with a different unit are skipped, never converted."),
    el("div", { class: "row" }, el("label", {}, "Or choose a file: ", file), sheet),
    text, el("div", { class: "row" }, check), cols,
    el("label", { class: "check" }, addNew, " Add rows that don't match a price as new prices"),
    el("label", {}, "Trade for new prices", trade),
    el("label", {}, "Takes effect (optional)", eff), go, msg);
}

// ------------------------------------------------------------------ Plans (Sprint 5: plan engine, sheets, scales)
const DISCIPLINE_ICON = { architectural: "🏠", structural: "🧱", plumbing: "🚰", electrical: "⚡", mechanical: "🌀",
  landscape: "🌳", roof: "🏚", site: "🗺", civil: "🛣", fire: "🔥", general: "📄", other: "📄" };

async function renderPlans(main, screen) {
  const r = await api("GET", "/plans");
  const msg = el("div", { id: "plan-remove-message", role: "status" });
  const parts = [el("div", { class: "page-head" }, el("h2", {}, screen.label), helpLink("plans")),
    el("p", { class: "muted" }, "Plan sets on your projects. Upload plans from a project's page; open a set to read it and check its sheets and scales."),
    msg];
  if (!r.engine.installed) parts.push(el("p", { class: "note warn" }, "The plan engine isn't installed on this PC, so plans can be uploaded but not read yet."));
  if (!r.plan_sets.length) {
    parts.push(el("div", { class: "card empty", id: "plans-empty" }, "No plans yet — open a project and upload a PDF, DXF or photo."));
  } else {
    // 2026-12-11 (David): grouped by project - a project of 11 phone photos is 11 plan sets, so a flat list was messy.
    // Each project gets a heading row (its name, how many plan sets and sheets, a link to it); its sets follow.
    const groups = [];
    for (const p of r.plan_sets) {
      let g = groups.find(x => x.id === p.estimate_id);
      if (!g) groups.push(g = { id: p.estimate_id, title: p.estimate_title, sets: [] });
      g.sets.push(p);
    }
    const rows = [];
    for (const g of groups) {
      const sheets = g.sets.reduce((n, p) => n + (p.sheets || 0), 0);
      rows.push(el("tr", { class: "group-row", "data-project": g.id },
        el("td", { colspan: 6 }, el("strong", {}, "🏗 ", el("a", { href: "#/projects/" + g.id }, g.title)),
          el("span", { class: "muted small" }, " · " + g.sets.length + " plan set" + (g.sets.length === 1 ? "" : "s") +
            " · " + sheets + " sheet" + (sheets === 1 ? "" : "s")))));
      for (const p of g.sets) rows.push(el("tr", { "data-id": p.id, onclick: () => go("#/plan-sets/" + p.id) },
        el("td", {}, el("a", { href: "#/plan-sets/" + p.id }, p.file), sheetNamesLine(p)),
        el("td", {}, p.revision),
        el("td", {}, planStatusCell(p)),
        el("td", {}, p.sheets || "—"),
        el("td", {}, when(p.created_at)), planSetDelCell(p, msg, r.can_edit, true)));
    }
    parts.push(el("table", { class: "list clickable", id: "plan-sets" },
      el("thead", {}, el("tr", {}, el("th", {}, "File"), el("th", {}, "Rev"), el("th", {}, "Status"),
        el("th", {}, "Sheets"), el("th", {}, "Uploaded"), el("th", {}, ""))),
      el("tbody", {}, rows)));
    r.plan_sets.filter(planBusy).forEach(p => watchPlanRead(p.id, p.file, p.estimate_id));
  }
  main.replaceChildren(...parts);
}

// Per-trade sheet activation: the trade the plan-set sheet list shows takeoff switches for.
// Nothing picked yet: the first load defaults to the estimate's first trade (then the first
// sheet's discipline, then the first takeoff trade), and the pick stays put while the page is
// open. "all" is the All-trades view: one switch per sheet for every takeoff trade at once.
let planTradeId = null;
let planPoll = null;
async function renderPlanSet(main, id) {
  clearTimeout(planPoll);
  let [r, mods] = await Promise.all([api("GET", "/plan-sets/" + id +
    (planTradeId ? "?module_id=" + encodeURIComponent(planTradeId) : "")), api("GET", "/modules")]);
  const tradeMods = (mods.modules || []).filter(m => m.path === "plan_takeoff" || m.path === "both");
  if (planTradeId && planTradeId !== "all" && !tradeMods.some(m => m.id === planTradeId)) planTradeId = null;
  if (!planTradeId) {
    // First load, nothing picked yet: the first fetch had no trade, so default to the
    // estimate's first trade (then the first sheet's discipline, then the first takeoff
    // trade) and fetch again with that trade for the toggle states. One extra call, only
    // on the first load — the no-trade GET deliberately carries no trade state (ST-A02).
    const estTrades = (r.estimate.modules || []).filter(t => tradeMods.some(m => m.id === t));
    const disc = (r.sheets[0] || {}).discipline;
    planTradeId = estTrades[0] || (tradeMods.some(m => m.id === disc) ? disc : null)
      || (tradeMods.some(m => m.id === "concrete") ? "concrete" : (tradeMods[0] ? tradeMods[0].id : "concrete"));
    r = await api("GET", "/plan-sets/" + id + "?module_id=" + encodeURIComponent(planTradeId));
  }
  const allTrades = planTradeId === "all";
  const trade = allTrades ? null : (tradeMods.find(m => m.id === planTradeId) || tradeMods[0]);
  const tradeId = allTrades ? "all" : (trade ? trade.id : planTradeId),
    tradeName = allTrades ? "all trades" : (trade ? trade.name : words(planTradeId));
  const ps = r.plan_set;
  const msg = el("div", { id: "plan-message", role: "status" });
  const parts = [el("p", {}, el("a", { href: "#/projects/" + r.estimate.id }, "← " + r.estimate.title)),
    el("div", { class: "page-head" }, el("h2", {}, "📐 " + ps.file + (ps.revision > 1 ? " (revision " + ps.revision + ")" : "")), helpLink("plans")),
    el("p", { class: "muted", id: "plan-say" }, ps.say)];
  if (!r.estimate.practice) parts.splice(2, 0, directorGuide(r.estimate.id));     // the Director comes along (2026-11-21)
  if (ps.status === "failed") parts.push(el("p", { class: "error" }, ps.error || "Reading failed."));
  if (r.can_edit && !planBusy(ps)) {
    if (!r.engine.installed) {
      parts.push(el("p", { class: "note warn" }, "The plan engine isn't installed on this PC."));
    } else {
      const read = el("button", { class: "primary", type: "button", id: "plan-read" },
        ps.status === "processed" ? "Read the plans again…" : "📖 Read the plans…");
      read.addEventListener("click", () => askThen(msg, read, "/plan-sets/" + id + "/process", {},
        () => "Reading the plans in the background…", "plan"));
      const row = el("div", { class: "row" }, read);
      // Sprint 17: a revised set (Rev B) is compared with the one it replaces, then drawn over the sheets.
      if (ps.supersedes_plan_set_id && ps.status === "processed" && canOpen("reports")) {
        const cmp = el("button", { class: "button", type: "button", id: "plan-compare" }, "🔀 Compare with the plans it replaces…");
        cmp.addEventListener("click", () => askConfirm(msg, cmp, "/reports/revisions", { new_plan_set_id: id },
          done => { toast("Revision report saved."); go("#/revisions/" + done.report_id); }, "plan-compare"));
        row.append(cmp, el("a", { class: "button", href: "#/reports?tab=revisions&estimate=" + r.estimate.id, id: "plan-revisions" },
          "Revision reports"));
      }
      parts.push(row);
    }
  }
  if (r.can_edit && !planBusy(ps)) {
    // Removing a plan set asks first and lists everything that goes with it; once it is gone the page
    // goes back to the Plans list (this set no longer exists to show).
    const del = el("button", { class: "button danger", type: "button", id: "plan-remove" }, "🗑️ Remove this plan set…");
    del.addEventListener("click", () => askConfirm(msg, del, "/plan-sets/" + id + "/remove", {},
      done => { toast(done.summary || "Plan set removed."); go("#/projects/" + r.estimate.id + "/plans"); }, "plan-remove"));
    parts.push(el("div", { class: "row" }, del));
  }
  if (r.can_edit && ps.status === "processed") {
    // 2026-12-03 takeoff parity: bring in a takeoff done in Bluebeam, PlanSwift or zzTakeoff as proposed measurements.
    const imp = el("button", { class: "button", type: "button", id: "plan-import-takeoff" }, "📥 Import a takeoff…");
    imp.addEventListener("click", () => importTakeoffDialog(msg, id, ps, tradeMods));
    parts.push(el("div", { class: "row" }, imp, el("span", { class: "muted small" },
      "Bluebeam measurements saved in this PDF, or a PlanSwift / zzTakeoff / Bluebeam CSV or Excel export.")));
  }
  parts.push(msg);
  if (planBusy(ps)) {
    // 2026-12-10 (David): a spinner while it reads, and a notice with "Open the plans" when it's done. The redraw used to
    // be a single 3-second timer that gave up for good if the Director panel was busy at that moment, so the page kept
    // saying "processing"; the watcher keeps checking until the reading ends (watchPlanRead).
    parts.push(el("div", { class: "bp-running", id: "plan-processing", role: "status" }, el("div", { class: "bp-spinner" }),
      el("div", {}, el("strong", {}, "Reading the plans…"),
        el("div", { class: "muted small" }, "The plan engine is reading " + ps.file + ". It can take a minute or two for a big set " +
          "or a photo. You can keep working — you'll get a notice with “Open the plans” when it's done."))));
    watchPlanRead(id, ps.file, r.estimate.id);
  }
  if (r.sheets.length) {
    const need = r.sheets.filter(s => s.needs_scale).length;
    if (need) parts.push(el("p", { class: "note warn", id: "plan-need-scale" }, need + " sheet(s) need a scale before anything on them can be measured — open the sheet to set or calibrate it."));
    // Per-trade sheet activation: pick the trade, then switch sheets on or off for its takeoff.
    // A sheet switched off is skipped by that trade's agent — it stays openable and measurable by hand.
    const pickTrade = el("select", { id: "plan-trade", "aria-label": "Trade" },
      [el("option", { value: "all", selected: tradeId === "all" }, "All trades"),
        ...tradeMods.map(m => el("option", { value: m.id, selected: m.id === tradeId }, m.name))]);
    pickTrade.addEventListener("change", () => { planTradeId = pickTrade.value; route(); });
    parts.push(el("div", { class: "row filters", id: "plan-trade-row" },
      el("label", {}, "Measure for ", pickTrade),
      el("span", { class: "muted small" }, allTrades
        ? "Sheets switched off are skipped when measuring — you can still open and measure them by hand."
        : "Sheets switched off are skipped when measuring for " + tradeName + " — you can still open and measure them by hand.")));
    const toggleCell = s => {
      // All trades: on = active for every takeoff trade, off = inactive for all, mixed = in
      // between (a trade with no row counts as active — no row means active, sheet_trades.py).
      // cur is the state before the click; the toggle updates it, so a second click reads fresh.
      const byTrade = allTrades ? (s.active_by_trade || {}) : null;
      const actives = allTrades ? tradeMods.map(m => byTrade[m.id] !== false) : null;
      const cur = allTrades
        ? { on: actives.length > 0 && actives.every(Boolean),
            off: actives.length > 0 && actives.every(a => !a),
            mixed: actives.length > 0 && actives.some(Boolean) && actives.some(a => !a) }
        : { on: s.active_for_trade !== false, off: s.active_for_trade === false, mixed: false };
      if (!r.can_edit) {
        if (allTrades) return el("td", {}, cur.off ? el("span", { class: "status sample" }, "off for all trades")
          : cur.mixed ? el("span", { class: "status sample" }, "off for some trades") : "");
        return el("td", {}, cur.on ? "" : el("span", { class: "status sample" }, "off for " + tradeName));
      }
      const offCount = allTrades ? actives.filter(a => !a).length : 0;
      const off = el("span", { class: "status sample", hidden: !cur.off }, " off");
      const box = el("input", { type: "checkbox", class: "sheet-trade-toggle", "data-sheet": s.id, checked: cur.on,
        "aria-label": allTrades ? "Use this sheet for all trades when measuring" : "Use this sheet for " + tradeName,
        title: allTrades
          ? (cur.on ? "This sheet counts for every trade"
            : cur.off ? "Switched off for every trade — the agents skip it when measuring"
            : "Switched off for " + offCount + " of " + actives.length + " trades — click to switch it off for every trade")
          : (cur.on ? "This sheet counts for " + tradeName
            : "Switched off for " + tradeName + " — the agent skips it") });
      box.indeterminate = cur.mixed;
      box.addEventListener("click", ev => ev.stopPropagation());
      box.addEventListener("change", async () => {
        // All trades: a click on an on or mixed sheet switches it off for every trade (the
        // reference-sheet use case); a click on an off sheet switches it back on for every
        // trade. (A mixed checkbox reports checked after the click, so the target comes
        // from the state before the click, not box.checked.)
        const want = allTrades ? cur.off : box.checked;
        box.disabled = true;
        try {
          if (allTrades) {
            await Promise.all(tradeMods.map(m =>
              api("POST", "/sheets/" + s.id + "/trade-active", { module_id: m.id, active: want })));
          } else {
            await api("POST", "/sheets/" + s.id + "/trade-active", { module_id: tradeId, active: want });
          }
          cur.on = want; cur.off = !want; cur.mixed = false;
          box.checked = want; box.indeterminate = false;
          off.hidden = want;
          box.title = allTrades
            ? (want ? "This sheet counts for every trade" : "Switched off for every trade — the agents skip it when measuring")
            : (want ? "This sheet counts for " + tradeName : "Switched off for " + tradeName + " — the agent skips it");
          toast(allTrades
            ? (want ? "Sheet switched on for all trades." : "Sheet switched off for all trades — the agents will skip it when measuring.")
            : (want ? "Sheet switched on for " + tradeName + "." : "Sheet switched off for " + tradeName + " — the agent will skip it when measuring."));
        } catch (e) { box.checked = cur.on; box.indeterminate = cur.mixed; toast(e.message); }
        box.disabled = false;
      });
      return el("td", {}, box, off);
    };
    // Removing a sheet asks first and lists everything measured on it; the plan set stays.
    const delCell = s => {
      if (!r.can_edit) return el("td", {});
      const del = el("button", { class: "button small", type: "button", "data-remove-sheet": s.id,
        "aria-label": "Remove sheet " + (s.sheet_no || ("page " + s.page_no)),
        title: "Remove this sheet and everything measured on it" }, "🗑️");
      del.addEventListener("click", ev => {
        ev.stopPropagation();                       // the row itself opens the sheet
        askConfirm(msg, del, "/sheets/" + s.id + "/remove", {},
          done => { toast(done.summary || "Sheet removed."); route(); }, "sheet-remove");
      });
      // 2026-12-03: fix a title block that was read wrong; the fix is kept when the plans are read again.
      const ren = el("button", { class: "button small", type: "button", "data-rename-sheet": s.id,
        "aria-label": "Rename sheet " + (s.sheet_no || ("page " + s.page_no)),
        title: "Fix this sheet's number, title or discipline" }, "✏️");
      ren.addEventListener("click", ev => { ev.stopPropagation(); renameSheetForm(msg, id, s); });
      return el("td", {}, ren, del);
    };
    parts.push(el("table", { class: "list clickable", id: "sheets" },
      el("thead", {}, el("tr", {}, el("th", {}, "Page"), el("th", {}, "Sheet"), el("th", {}, "Title"), el("th", {}, "Discipline"),
        el("th", {}, "Scales"), el("th", {}, "Rev"), el("th", {}, "Measure"), el("th", {}, ""))),
      el("tbody", {}, r.sheets.map(s => el("tr", { "data-id": s.id, onclick: () => go("#/sheets/" + s.id) },
        el("td", {}, s.page_no),
        el("td", {}, el("a", { href: "#/sheets/" + s.id }, s.sheet_no || "page " + s.page_no)),
        el("td", {}, s.title || "—"),
        el("td", {}, (DISCIPLINE_ICON[s.discipline] || "") + " " + words(s.discipline)),
        el("td", {}, s.viewports.map(v => { const t = scaleLabel(v); return t === "no scale" ? "—" : t; }).join(" · "),
          s.needs_scale ? el("span", { class: "status sample" }, " needs a scale") : null),
        el("td", {}, s.revision || ""), toggleCell(s), delCell(s))))));
  } else if (ps.status === "processed") {
    parts.push(el("div", { class: "card empty" }, "No sheets were found in this file. "
      + "Upload a different file (a PDF, a photo, or a DXF/DWG) from the project page."));
  }
  if (ps.status === "processed" && r.sheets.length) {
    const tables = el("div", { id: "plan-tables" });
    parts.push(tables);
    planTables(tables, id, r.can_edit);
  }
  main.replaceChildren(...parts);
}

// Sprint 9: schedules read from the plans (rows linked to plan tags) and legends with the symbol dictionary.
async function planTables(box, id, canEdit) {
  let s, l, y;
  try {
    [s, l, y] = await Promise.all([api("GET", "/plan-sets/" + id + "/schedules"), api("GET", "/plan-sets/" + id + "/legends"),
      api("GET", "/plan-sets/" + id + "/symbols?limit=1")]);
  } catch (e) { if (e.status !== 401) box.replaceChildren(errorBox(e)); return; }
  const parts = [];
  if (y.count) parts.push(symbolCounts(y));
  if (s.schedules.length) {
    parts.push(el("h3", {}, "Schedules"));
    s.schedules.forEach(sc => parts.push(scheduleCard(sc, canEdit)));
  }
  if (l.legends.length) {
    parts.push(el("h3", {}, "Legends"));
    const dict = l.symbol_dictionary || [];
    l.legends.forEach(lg => {
      const entries = dict.filter(e => e.legend === lg.title && e.sheet_no === lg.sheet_no);
      parts.push(el("div", { class: "card section", "data-legend": lg.id },
        el("h4", {}, lg.title + " — " + (lg.sheet_no || "sheet") + (lg.discipline ? " · " + words(lg.discipline) : "")),
        entries.length ? el("table", { class: "list legend-entries" },
          el("thead", {}, el("tr", {}, el("th", {}, "Code"), el("th", {}, "Description"), el("th", {}, "Item"), el("th", {}, "Trade"),
            el("th", {}, "Found"))),
          el("tbody", {}, entries.map(e => el("tr", { class: e.needs_confirming ? "needs-confirming" : "" },
            el("td", {}, e.code || (e.has_symbol ? "(symbol)" : "—")),
            el("td", {}, e.description),
            el("td", {}, e.item_type ? words(e.item_type) : el("span", { class: "status sample" }, "needs a person")),
            el("td", {}, e.trade ? words(e.trade) : "—"),
            el("td", {}, e.found === undefined || e.found === null ? "" : String(e.found)))))) : el("p", { class: "muted" }, "No entries were read.")));
    });
    parts.push(el("p", { class: "muted small" }, l.note));
  }
  box.replaceChildren(...parts);
}

// Sprint 10: what the Symbol Recognition Engine counted from the legend, by type and sheet. Proposals until approved.
function symbolCounts(y) {
  const sheets = y.counts.by_sheet;
  const head = el("tr", {}, el("th", {}, "Symbol"), el("th", {}, "Trade"), el("th", {}, "Found"), el("th", {}, "To check"),
    ...sheets.map(sh => el("th", {}, sh.sheet_no || "page " + sh.page_no)));
  const rows = y.counts.by_type.map(t => el("tr", { "data-item": t.item_type || "unknown" },
    el("td", {}, t.item_type ? words(t.item_type) : el("span", { class: "status sample" }, (t.label || "unknown") + " — needs a person")),
    el("td", {}, t.trade ? words(t.trade) : "—"),
    el("td", {}, String(t.count)),
    el("td", {}, t.needs_review ? el("span", { class: "status sample" }, String(t.needs_review)) : "0"),
    ...sheets.map(sh => el("td", {}, String(sh.by_type[t.item_type || "unknown"] || "")))));
  return el("div", { class: "card section", id: "plan-symbols" },
    el("h3", {}, "Symbols found from the legend"),
    el("p", { class: "muted small" }, y.count + " symbol(s). These are proposals: approve them in Measure from plans (takeoff) before they're priced."),
    el("table", { class: "list symbol-counts" }, el("thead", {}, head), el("tbody", {}, rows)));
}

function scheduleCard(sc, canEdit) {
  const msg = el("div", { role: "status" });
  const cols = [];
  sc.rows.forEach(r => Object.keys(r.fields).forEach(k => { if (!cols.includes(k)) cols.push(k); }));
  const body = el("tbody", {}, sc.rows.map(r => {
    const tr = el("tr", { "data-row": r.id },
      el("td", {}, r.mark || "—"),
      ...cols.slice(1).map(c => el("td", {}, r.fields[c] || "")),
      el("td", {}, r.linked_object_ids.length ? r.linked_object_ids.length + " on plans" : el("span", { class: "status sample" }, "not found")),
      el("td", {}, r.reviewed_by ? "✓ " + r.reviewed_by : ""));
    if (canEdit) {
      const fix = el("button", { class: "button small", type: "button", "data-fix": r.id }, "Correct…");
      fix.addEventListener("click", () => { fix.disabled = true; scheduleRowForm(tr, r, cols, msg); });
      tr.append(el("td", {}, fix));
    }
    return tr;
  }));
  const head = el("tr", {}, el("th", {}, cols[0] || "Mark"), ...cols.slice(1).map(c => el("th", {}, c)),
    el("th", {}, "On the plans"), el("th", {}, "Checked"), canEdit ? el("th", {}, "") : null);
  return el("div", { class: "card section", "data-schedule": sc.id },
    el("h4", {}, sc.title + " — " + (sc.sheet_no || "page " + sc.page_no) + " · " + words(sc.schedule_type)),
    sc.unlinked_marks.length ? el("p", { class: "note warn" }, "Not found on the plans: " + sc.unlinked_marks.join(", ")) : null,
    el("table", { class: "list schedule-rows" }, el("thead", {}, head), body), msg);
}

function scheduleRowForm(tr, row, cols, msg) {
  const mark = el("input", { type: "text", value: row.mark || "", "aria-label": "Mark", id: "sr-mark" });
  const inputs = cols.slice(1).map(c => [c, el("input", { type: "text", value: row.fields[c] || "", "aria-label": c })]);
  const save = el("button", { class: "primary", type: "button", id: "sr-save" }, "Save…");
  save.addEventListener("click", () => {
    const fields = {};
    inputs.forEach(([c, inp]) => { if ((inp.value || "") !== (row.fields[c] || "")) fields[c] = inp.value; });
    const body = {};
    if (Object.keys(fields).length) body.fields = fields;
    if (mark.value.trim() !== (row.mark || "")) body.mark = mark.value.trim();
    if (!Object.keys(body).length) { msg.replaceChildren(el("p", { class: "muted" }, "Nothing changed.")); return; }
    askThen(msg, save, "/schedule-rows/" + row.id, body, () => "Schedule row corrected.", "schedule");
  });
  const form = el("tr", { class: "schedule-row-form" }, el("td", { colspan: String(cols.length + 3) },
    el("div", { class: "row" }, el("label", {}, "Mark", mark), ...inputs.map(([c, inp]) => el("label", {}, c, inp)), save)));
  tr.after(form);
}

// The sheet image comes through the API with the same sign-in as everything else (cookie or the Jobs app's token).
async function sheetImageUrl(sheetId) {
  const headers = APP_TOKEN ? { Authorization: "Bearer " + APP_TOKEN } : {};
  const r = await fetch(API + "/sheets/" + sheetId + "/image", { credentials: "same-origin", headers });
  if (!r.ok) throw new Error("the sheet image couldn't be loaded (" + r.status + ")");
  return URL.createObjectURL(await r.blob());
}

function placeBox(node, box, sheet) {
  // Inline style attributes are blocked by the page's CSP; setting styles from script is allowed.
  const w = parseFloat(sheet.width), h = parseFloat(sheet.height);
  node.style.left = (box[0] / w * 100) + "%";
  node.style.top = (box[1] / h * 100) + "%";
  node.style.width = ((box[2] - box[0]) / w * 100) + "%";
  node.style.height = ((box[3] - box[1]) / h * 100) + "%";
  return node;
}

// A profile's two scales (2026-12-23, David): how much an inch is across the sheet, and how much up and down it.
function inchIs(ratio) { const r = parseFloat(ratio); return r >= 12 ? Math.round(r / 12 * 1000) / 1000 + "′" : Math.round(r * 100) / 100 + "″"; }
function twoScales(v) { return "↔ 1″ = " + inchIs(v.scale_ratio) + " · ↕ 1″ = " + inchIs(v.scale_ratio_v || v.scale_ratio); }

// The scale a view measures with, in words (2026-11-13): after a calibration or a typed ratio the view used to keep
// showing its original note ("NTS") although it was measured at the new scale.
function scaleLabel(v) {
  // 2026-11-13: the auto calibrator couldn't do this view - a person must, and the table says so.
  if (!v.measurable && v.auto_calibration && v.auto_calibration.status === "manual_required")
    return "⚠️ calibrate by hand" + (v.scale_note ? " (the plan says " + v.scale_note + ")" : "");
  if (v.is_nts) return "NTS";
  if (v.measurable && v.scale_ratio_v) return twoScales(v);
  const r = v.scale_ratio ? Math.round(parseFloat(v.scale_ratio) * 100) / 100 : null;
  if (v.measurable && (v.scale_method === "calibration" || v.scale_method === "manual"))
    return "1″ = " + r + "″ (" + (v.scale_method === "calibration" ? "calibrated" : "set by hand") + ")";
  if (v.scale_note) return v.scale_note;
  return v.measurable ? "1:" + r : "no scale";
}

async function renderSheet(main, id) {
  const r = await api("GET", "/sheets/" + id);
  const s = r.sheet;
  const msg = el("div", { id: "sheet-message", role: "status" });
  const head = [el("p", {}, el("a", { href: "#/projects/" + r.plan_set.estimate_id + "/plans" }, "← All drawings"), " · ",
      el("a", { href: "#/plan-sets/" + r.plan_set.id }, r.plan_set.file)),
    sheetStrip(r.plan_set.estimate_id, id),
    el("div", { class: "page-head" }, el("h2", {}, (s.sheet_no || "Page " + s.page_no) + (s.title ? " — " + s.title : "")), helpLink("plans")),
    el("p", { class: "muted" }, (DISCIPLINE_ICON[s.discipline] || "") + " " + words(s.discipline) +
      (s.revision ? " · rev " + s.revision : "") + (s.revision_date ? " · " + s.revision_date : "") +
      (s.units === "paper_in" && s.width ? " · " + parseFloat(s.width) + "″ × " + parseFloat(s.height) + "″ sheet" : " · drawn in " + s.units))];
  const stage = el("div", { class: "sheet-stage", id: "sheet-stage" });
  const img = el("img", { id: "sheet-image", alt: "Sheet " + (s.sheet_no || s.page_no) });
  stage.append(img);
  for (const v of r.viewports) {
    if (!v.bbox) continue;
    stage.append(placeBox(el("div", { class: "vp-box" + (v.measurable ? "" : v.is_nts ? " nts" : " unscaled"), "data-vp": v.id },
      el("span", {}, viewName(v, r.viewports) + " · " + scaleLabel(v))), v.bbox, s));
  }
  const parts = [...head, el("p", { class: "muted", id: "presence-line", role: "status" })];
  startPresence(r.plan_set.estimate_id, id);                         // 2026-12-04 F9: who else is on which sheet
  if (canOpen("takeoffs")) {
    parts.push(el("p", {}, el("a", { class: "button", id: "sheet-review", href: "#/takeoffs/" + r.plan_set.estimate_id + "?sheet=" + s.id },
      "📏 Measure from plans (takeoff)")));
  }
  if (r.found && r.found.length) parts.push(foundSummary(r.found));
  if (s.has_image) {
    // 2026-11-13: zoom and pan to read details (wheel / pinch / buttons / drag). Looking never changes anything,
    // so everyone who can open the plans gets it; changes below stay owner and estimator only (r.can_edit).
    const viewer = el("div", { class: "sheet-viewer", id: "sheet-viewer" }, stage);
    if (s.width && s.height) stage.style.setProperty("--aspect", parseFloat(s.width) / parseFloat(s.height));
    const zoom = makeZoomable(viewer, stage, img, { tiles: r.tiles, sheetId: id });
    const bar = zoomBar(zoom);
    bar.insertBefore(viewOnlyButton(stage, !r.can_edit), bar.lastChild);
    bar.insertBefore(fitScreenButton(stage, zoom), bar.lastChild);       // 2026-12-11: the whole sheet on the screen
    let ruler = null;                                                    // 📐 ruler.js (2026-12-23)
    const showRuler = on => { if (ruler) ruler.remove(); ruler = on && s.width ? makeRuler(pictureHost(stage, viewer, zoom, r, () => route())) : null; };
    let tape = null;                                                     // 📏 the distance between two points (2026-12-24)
    const showTape = on => { if (tape) tape.remove(); tape = on && s.width ? makeTape(pictureHost(stage, viewer, zoom, r, () => route())) : null; };
    zoom.onView = () => { if (ruler) ruler.draw(); if (tape) tape.draw(); };
    bar.insertBefore(tapeButton("sheet-tape", showTape), bar.lastChild);
    bar.insertBefore(rulerButton("sheet-ruler", showRuler, true), bar.lastChild);
    img.addEventListener("load", () => showRuler(rulerOn()), { once: true });
    parts.push(el("div", { class: "sheet-zoom", id: "sheet-zoom" }, bar, viewer));
    if (!r.can_edit) parts.push(el("p", { class: "muted small", id: "sheet-view-only" }, "View only — your role can look at the plans but not change them."));
    sheetImageUrl(id).then(u => { img.src = u; }).catch(e => stage.replaceChildren(errorBox(e)));
  } else {
    parts.push(el("p", { class: "muted" }, "This sheet has no image yet."));
  }
  parts.push(sheetComments(id, s.has_image ? stage : null));          // 2026-12-04 F9: comments pinned on the sheet
  parts.push(el("h3", {}, "Views and scales"));
  if (r.can_edit && s.units === "paper_in" && s.has_image) {
    // 2026-12-10 (David, NSB Home): a sheet holding several drawings at different scales - draw a box around
    // each drawing to make it its own view, then set that view's scale.
    const add = el("button", { class: "button", type: "button", id: "view-add",
      title: "Draw a box around one drawing on this sheet so it gets its own scale" }, "＋ Add a view…");
    add.addEventListener("click", () => startViewDraw(s, stage, img, msg, add));
    const find = el("button", { class: "button", type: "button", id: "view-find",
      title: "The AI looks at the sheet and finds each drawing, its title and printed scale; you check them before they're added" },
      "🤖 Find the views…");
    find.addEventListener("click", () => findViews(s, stage, msg, find));
    parts.push(el("p", { class: "muted small", id: "view-add-help" }, find, " ", add,
      " This sheet holds several drawings at different scales? Let the AI find them, or draw a box around each one, then set its scale."));
  }
  parts.push(viewportTable(r, s, stage, img, msg), msg);
  main.replaceChildren(...parts);
}

// 🤖 Find the views (2026-12-11): the vision AI lists the drawings on the sheet; they're drawn on it as proposals with
// a tick each; the ticked ones are added (asked first) - each with its printed scale.
async function findViews(s, stage, msg, btn) {
  for (const m of stage.querySelectorAll(".vp-box.proposed")) m.remove();
  btn.disabled = true;
  state.busy = true;
  msg.replaceChildren(el("div", { class: "bp-running", id: "view-find-running" }, el("span", { class: "plan-spin" }),
    " The AI is looking at the sheet for its drawings… (one AI call, about 10-30 seconds)"));
  let r;
  try { r = await api("POST", "/sheets/" + s.id + "/find-views", {}); }
  catch (e) { state.busy = false; btn.disabled = false; msg.replaceChildren(errorBox(e)); return; }
  btn.disabled = false;
  state.busy = false;
  const views = r.views || [];
  const ticks = [];
  views.forEach((v, i) => {
    stage.append(placeBox(el("div", { class: "vp-box proposed" + (v.is_drawing ? "" : " other"), "data-proposed": i },
      el("span", {}, (i + 1) + ". " + v.title + (v.scale ? " · " + v.scale : ""))), v.bbox, s));
  });
  const rows = views.map((v, i) => {
    const tick = el("input", { type: "checkbox", "data-view-pick": i, checked: v.is_drawing, disabled: !v.is_drawing });
    ticks.push(tick);
    return el("tr", {}, el("td", {}, tick), el("td", {}, (i + 1) + ". " + v.title), el("td", {}, words(v.kind)),
      el("td", {}, v.scale || (v.is_drawing ? "none printed" : "—")));
  });
  const apply = el("button", { class: "primary", type: "button", id: "view-find-apply" },
    r.drawings ? "Add the ticked views…" : "Mark the sheet not to scale (NTS)…");
  const cancel = el("button", { class: "button", type: "button", id: "view-find-cancel" }, "Cancel");
  const ask = el("div", { id: "view-find-confirm" });
  msg.replaceChildren(el("div", { class: "card section", id: "view-find-box" },
    el("p", {}, r.say), r.notes ? el("p", { class: "muted small" }, "The AI's note: " + r.notes) : null,
    views.length ? el("table", { class: "list", id: "view-find-list" },
      el("thead", {}, el("tr", {}, el("th", {}, "Add"), el("th", {}, "Drawing"), el("th", {}, "Kind"), el("th", {}, "Printed scale"))),
      el("tbody", {}, rows)) : null,
    el("p", { class: "muted small" }, "Boxes wrong? Untick that drawing and draw it yourself with ＋ Add a view after."),
    el("div", { class: "row" }, apply, cancel)), ask);
  cancel.addEventListener("click", () => { for (const m of stage.querySelectorAll(".vp-box.proposed")) m.remove();
    msg.replaceChildren(el("p", { class: "muted" }, "Cancelled — nothing changed.")); });
  apply.addEventListener("click", () => {
    const chosen = views.filter((v, i) => v.is_drawing && ticks[i].checked);
    askThen(ask, apply, "/sheets/" + s.id + "/apply-views", { views: chosen }, x => x.say, "view-find",
      "Adding " + chosen.length + " view(s)…");
  });
}

// Draw a view (2026-12-10): click one corner of the drawing, then the opposite corner, name it, and add it.
function startViewDraw(s, stage, img, msg, btn) {
  if (!img.src) { msg.replaceChildren(el("p", { class: "error" }, "Wait for the sheet image to load.")); return; }
  for (const m of stage.querySelectorAll(".cal-dot, .vp-box.drawing")) m.remove();
  const points = [];
  stage.classList.add("calibrating");
  const stop = el("button", { class: "button", type: "button", id: "view-cancel" }, "Cancel");
  msg.replaceChildren(el("p", { class: "note", id: "view-help" },
    "Click one corner of the drawing (outside its title and dimensions), then the opposite corner. ", stop));
  stage.scrollIntoView({ block: "nearest" });
  const done = () => { stage.removeEventListener("click", onClick); stage.classList.remove("calibrating"); };
  stop.addEventListener("click", () => { done(); for (const m of stage.querySelectorAll(".cal-dot, .vp-box.drawing")) m.remove();
    msg.replaceChildren(el("p", { class: "muted" }, "Cancelled — nothing changed.")); });
  const onClick = ev => {
    const box = img.getBoundingClientRect();
    if (ev.clientX < box.left || ev.clientX > box.right || ev.clientY < box.top || ev.clientY > box.bottom) return;
    const x = (ev.clientX - box.left) / box.width * parseFloat(s.width);
    const y = (ev.clientY - box.top) / box.height * parseFloat(s.height);
    points.push([Math.round(x * 1000) / 1000, Math.round(y * 1000) / 1000]);
    stage.append(placeBox(el("div", { class: "cal-dot" }), [x, y, x, y], s));
    if (points.length < 2) return;
    done();
    const bbox = [Math.min(points[0][0], points[1][0]), Math.min(points[0][1], points[1][1]),
                  Math.max(points[0][0], points[1][0]), Math.max(points[0][1], points[1][1])];
    stage.append(placeBox(el("div", { class: "vp-box unscaled drawing", id: "view-draft" }, el("span", {}, "New view")), bbox, s));
    const name = el("input", { id: "view-name", maxlength: 80, placeholder: "e.g. Floor plan, Wall section, Garage addition",
                               "aria-label": "Name of the view" });
    const ok = el("button", { class: "primary", type: "button", id: "view-save" }, "Add the view…");
    const again = el("button", { class: "button", type: "button", id: "view-again" }, "Start over");
    const ask = el("div", { id: "view-confirm" });
    msg.replaceChildren(el("div", { class: "card section", id: "view-box" },
      el("p", {}, "Name this drawing so you can tell the views apart (the title under it on the sheet is a good name)."),
      el("div", { class: "row" }, el("label", {}, "View name", name), ok, again)), ask);
    name.focus();
    again.addEventListener("click", () => startViewDraw(s, stage, img, msg, btn));
    ok.addEventListener("click", () => askThen(ask, ok, "/sheets/" + s.id + "/viewports",
      { bbox, label: name.value.trim() || null },
      x => "View \"" + x.viewport.label + "\" added with " + x.objects + " object(s). Set its scale next.", "view"));
  };
  stage.addEventListener("click", onClick);
}

// ------------------------------------------------------------------ Sheet viewer: zoom and pan (2026-11-13)
// The stage (image + view boxes + calibration dots, all placed in %) is scaled and moved with a CSS transform inside
// the viewer, so clicks on it still land on the right spot of the drawing (calibration reads getBoundingClientRect).
// Mouse: scroll to zoom at the pointer (scrolling down at full view scrolls the page), drag to move, double-click
// zooms in. Touch: pinch to zoom, drag with one finger once zoomed in. Keys: + − 0 and the arrows.
function makeZoomable(viewer, stage, img, sharp) {
  const MAX = (sharp && sharp.max) || 8;                       // more for a drawing made of lines (never soft)
  const z = { k: 1, x: 0, y: 0, onChange: null };
  // Sharp when zoomed (2026-11-13): the saved sheet picture is at most 150 dpi, so past ~2x it goes soft (worst on a
  // phone, whose screen packs 2-3 pixels per point). Zoomed in, the part on screen is laid over with the same 512 px
  // tiles Blueprint Review uses - re-drawn from the PDF at up to 300 dpi - once the zoom settles.
  const tiles = sharp && sharp.tiles, tileLayer = tiles ? el("div", { class: "sheet-tiles", id: "sheet-tiles" }) : null;
  if (tileLayer) img.after(tileLayer);
  const tileEls = new Map();
  let tileLevel = -1, tileTimer = null;
  const dropTile = (k, n) => { if (n.src && n.src.startsWith("blob:")) URL.revokeObjectURL(n.src); n.remove(); tileEls.delete(k); };
  const updateTiles = () => {
    if (!tiles || !stage.offsetWidth) return;
    const long = Math.max(tiles.width, tiles.height);
    const dpr = window.devicePixelRatio || 1;
    const shownPx = Math.max(stage.offsetWidth, stage.offsetHeight) * z.k * dpr;      // device pixels on the long side
    const basePx = Math.max(img.naturalWidth || 0, img.naturalHeight || 0);
    const want = Math.max(0, Math.min(tiles.max_level, Math.ceil(Math.log2(Math.max(1, shownPx / tiles.tile)))));
    if (shownPx <= basePx * 1.15 || want === 0) { tileEls.forEach((n, k) => dropTile(k, n)); tileLevel = -1; return; }
    if (want !== tileLevel) { tileEls.forEach((n, k) => { if (!k.startsWith(want + "/")) dropTile(k, n); }); tileLevel = want; }
    const size = long / Math.pow(2, want), perPx = tiles.width / stage.offsetWidth;    // sheet units per stage px
    const sx0 = (-z.x / z.k) * perPx, sx1 = ((viewer.clientWidth - z.x) / z.k) * perPx;
    const sy0 = (-z.y / z.k) * perPx, sy1 = ((viewer.clientHeight - z.y) / z.k) * perPx;
    const cols = Math.ceil(tiles.width / size - 1e-9), rows = Math.ceil(tiles.height / size - 1e-9);
    const cx0 = Math.max(0, Math.floor(sx0 / size)), cx1 = Math.min(cols - 1, Math.floor(sx1 / size));
    const cy0 = Math.max(0, Math.floor(sy0 / size)), cy1 = Math.min(rows - 1, Math.floor(sy1 / size));
    if ((cx1 - cx0 + 1) * (cy1 - cy0 + 1) > 120) return;                               // never a flood of requests
    for (let x = cx0; x <= cx1; x++) for (let y = cy0; y <= cy1; y++) {
      const k = want + "/" + x + "/" + y;
      if (tileEls.has(k)) continue;
      const w = Math.min(size, tiles.width - x * size), h = Math.min(size, tiles.height - y * size);
      const n = el("img", { class: "sheet-tile", alt: "", draggable: "false", "data-tile": k });
      n.style.left = (x * size / tiles.width * 100) + "%"; n.style.top = (y * size / tiles.height * 100) + "%";
      n.style.width = (w / tiles.width * 100) + "%"; n.style.height = (h / tiles.height * 100) + "%";
      n.addEventListener("load", () => n.classList.add("ready"), { once: true });
      tileEls.set(k, n);
      tileLayer.append(n);
      const path = "/estimator-api/sheets/" + sharp.sheetId + "/tiles/" + want + "/" + x + "/" + y + ".png";
      (typeof tileUrl === "function" ? tileUrl(sharp.sheetId, want, x, y, tiles.version) : Promise.resolve(path))
        .then(u => { if (tileEls.get(k) === n) n.src = u; }).catch(() => dropTile(k, n));
    }
  };
  const scheduleTiles = () => { if (!tiles) return; clearTimeout(tileTimer); tileTimer = setTimeout(updateTiles, 150); };
  const size = () => ({ vw: viewer.clientWidth, vh: viewer.clientHeight, w: stage.offsetWidth, h: stage.offsetHeight });
  const fit1 = (pos, content, box) => content <= box ? (box - content) / 2 : Math.min(0, Math.max(box - content, pos));
  const apply = () => {
    const { vw, vh, w, h } = size();
    if (z.k <= 1.0001) z.k = 1;
    z.x = fit1(z.x, w * z.k, vw); z.y = fit1(z.y, h * z.k, vh);      // smaller than the viewer: centred
    stage.style.transform = "translate(" + z.x + "px, " + z.y + "px) scale(" + z.k + ")";
    viewer.classList.toggle("zoomed", z.k > 1);
    viewer.style.touchAction = z.k > 1 ? "none" : "pan-y";        // at full view one finger still scrolls the page
    if (z.onChange) z.onChange(z.k);
    if (z.onView) z.onView();
    scheduleTiles();
  };
  const zoomAt = (factor, cx, cy) => {
    const k = Math.min(MAX, Math.max(1, z.k * factor));
    z.x = cx - (cx - z.x) * k / z.k;
    z.y = cy - (cy - z.y) * k / z.k;
    z.k = k;
    apply();
  };
  const local = ev => { const b = viewer.getBoundingClientRect(); return [ev.clientX - b.left, ev.clientY - b.top]; };
  const centre = () => [viewer.clientWidth / 2, viewer.clientHeight / 2];

  viewer.addEventListener("wheel", ev => {
    if (z.k === 1 && ev.deltaY > 0) return;                       // let the page scroll past the sheet
    ev.preventDefault();
    zoomAt(Math.exp(-ev.deltaY * 0.0015), ...local(ev));
  }, { passive: false });

  const pts = new Map();
  let last = null, pinch = null, moved = 0;
  const onMove = ev => {
    if (!pts.has(ev.pointerId)) return;
    pts.set(ev.pointerId, [ev.clientX, ev.clientY]);
    if (pts.size >= 2) {
      const [a, b] = [...pts.values()];
      const d = Math.hypot(a[0] - b[0], a[1] - b[1]);
      const box = viewer.getBoundingClientRect();
      const mid = [(a[0] + b[0]) / 2 - box.left, (a[1] + b[1]) / 2 - box.top];
      if (pinch) { zoomAt(d / pinch.d, ...mid); z.x += mid[0] - pinch.mid[0]; z.y += mid[1] - pinch.mid[1]; apply(); }
      pinch = { d, mid }; moved += 10;
      return;
    }
    if (!last || z.k === 1) return;
    const dx = ev.clientX - last[0], dy = ev.clientY - last[1];
    moved += Math.abs(dx) + Math.abs(dy);
    last = [ev.clientX, ev.clientY];
    if (moved > 4) { viewer.classList.add("panning"); z.x += dx; z.y += dy; apply(); }
  };
  const onUp = ev => {
    pts.delete(ev.pointerId);
    pinch = null;
    last = pts.size === 1 ? [...pts.values()][0] : null;
    if (!pts.size) {
      viewer.classList.remove("panning");
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
    }
  };
  viewer.addEventListener("pointerdown", ev => {
    if (ev.button > 0) return;
    if (!pts.size) {
      moved = 0;
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    }
    pts.set(ev.pointerId, [ev.clientX, ev.clientY]);
    last = [ev.clientX, ev.clientY];
    if (z.k > 1) ev.preventDefault();                             // no image drag / text selection while moving
  });
  // A drag isn't a click: don't let the end of a pan place a calibration point.
  viewer.addEventListener("click", ev => { if (moved > 4) { ev.stopPropagation(); ev.preventDefault(); moved = 0; } }, true);
  viewer.addEventListener("dblclick", ev => {
    if (stage.classList.contains("calibrating")) return;
    ev.preventDefault();
    zoomAt(2, ...local(ev));
  });
  img.addEventListener("dragstart", ev => ev.preventDefault());
  viewer.tabIndex = 0;
  viewer.setAttribute("aria-label", "Plan sheet — use + and − to zoom, the arrow keys to move, 0 to see the whole sheet");
  viewer.addEventListener("keydown", ev => {
    const step = 60;
    const keys = { "+": () => zoomAt(1.4, ...centre()), "=": () => zoomAt(1.4, ...centre()), "-": () => zoomAt(1 / 1.4, ...centre()),
                   "0": () => { z.k = 1; apply(); }, ArrowLeft: () => { z.x += step; apply(); }, ArrowRight: () => { z.x -= step; apply(); },
                   ArrowUp: () => { z.y += step; apply(); }, ArrowDown: () => { z.y -= step; apply(); } };
    if (keys[ev.key] && (z.k > 1 || !ev.key.startsWith("Arrow"))) { ev.preventDefault(); keys[ev.key](); }
  });
  window.addEventListener("resize", () => { if (viewer.isConnected) apply(); });
  return {
    zoomIn: () => zoomAt(1.4, ...centre()), zoomOut: () => zoomAt(1 / 1.4, ...centre()),
    fit: () => { z.k = 1; apply(); }, get k() { return z.k; },
    set onChange(f) { z.onChange = f; }, set onView(f) { z.onView = f; }, refresh: apply, viewer,
    toBox: (x0, y0, x1, y1) => {                             // a part of the sheet, in shares of it (0..1)
      const { vw, vh, w, h } = size();
      z.k = Math.min(MAX, Math.max(1, 0.92 * Math.min(vw / ((x1 - x0) * w), vh / ((y1 - y0) * h))));
      z.x = vw / 2 - (x0 + x1) / 2 * w * z.k; z.y = vh / 2 - (y0 + y1) / 2 * h * z.k;
      apply();
    },
  };
}

// "Fit to screen" (2026-12-11, David): at full width a sheet on a wide screen is taller than the window, and zooming
// can't go below full width, so all of it can't be seen at once. Fit to screen makes
// the sheet just small enough that all of it shows; zooming in still works. Kept by this browser.
// stage._fit(on) sets it, stage._fit() says if it is on.
function fitScreenButton(stage, zoom) {
  const KEY = "est_sheet_fit_screen";
  let on = false;
  try { on = localStorage.getItem(KEY) === "1"; } catch (e) { /* private mode */ }
  const b = el("button", { class: "button small", type: "button", id: "fit-screen",
    title: "Make the sheet small enough that all of it shows on the screen (zoom in still works)" });
  const set = (v, keep) => {
    on = v;
    stage.classList.toggle("fit-screen", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
    b.textContent = on ? "🖥 Fit to screen: on" : "🖥 Fit to screen: off";
    if (keep) { try { localStorage.setItem(KEY, on ? "1" : "0"); } catch (e) { /* private mode */ } }
    requestAnimationFrame(() => { zoom.fit(); });
  };
  b.addEventListener("click", () => set(!on, true));
  stage._fit = v => { if (v === undefined) return on; set(!!v, false); return on; };
  set(on, false);
  return b;
}

// "View only" (2026-11-13): hides the boxes AI-Prowler draws over the sheet (each view it found, with its scale or
// NTS) so the plan reads like the original drawing. On by default for people who can't change the plans (field
// crew); each person's choice is kept by this browser.
function viewOnlyButton(stage, defaultOn) {
  const KEY = "est_sheet_view_only";
  let on = defaultOn;
  try { const saved = localStorage.getItem(KEY); if (saved !== null) on = saved === "1"; } catch (e) { /* private mode */ }
  const b = el("button", { class: "button small", type: "button", id: "view-only",
    title: "Hide the view boxes AI-Prowler draws over the sheet (they show each view's scale, or NTS = not to scale)" });
  const set = v => {
    on = v;
    stage.classList.toggle("views-hidden", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
    b.textContent = on ? "👁 View only: on" : "👁 View only: off";
  };
  b.addEventListener("click", () => { set(!on); try { localStorage.setItem(KEY, on ? "1" : "0"); } catch (e) { /* ignore */ } });
  set(on);
  return b;
}

function zoomBar(zoom) {
  const pct = el("span", { class: "zoom-pct", id: "zoom-pct" }, "100%");
  zoom.onChange = k => { pct.textContent = Math.round(k * 100) + "%"; };
  const btn = (id, label, title, fn) => el("button", { class: "button small", type: "button", id, title, "aria-label": title, onclick: fn }, label);
  const bar = el("div", { class: "row zoom-bar", id: "zoom-bar" },
    btn("zoom-out", "−", "Zoom out", () => zoom.zoomOut()), pct, btn("zoom-in", "+", "Zoom in", () => zoom.zoomIn()),
    btn("zoom-fit", "Fit", "See the whole sheet", () => zoom.fit()));
  const box = zoom.viewer;
  // Full screen everywhere (2026-11-13, David: "the full screen view isn't shown on my iPhone"). iPhone Safari has no
  // Fullscreen API for page elements (document.fullscreenEnabled is false, only videos can go full screen), so the
  // button was never added there. Now: the real Fullscreen API where it exists (with Safari's webkit names for iPad),
  // otherwise a "fill the window" view - the viewer covers the whole page (.pseudo-full) until ✕ or Esc.
  const fsEl = () => document.fullscreenElement || document.webkitFullscreenElement || null;
  const nativeOk = !!(document.fullscreenEnabled || document.webkitFullscreenEnabled);
  let pseudo = false;
  const full = btn("zoom-full", "⛶ Full screen", "Full screen (Esc to leave)", () => {
    const wrap = box.parentElement;
    if (!wrap) return;
    if (fsEl()) { (document.exitFullscreen || document.webkitExitFullscreen).call(document); return; }
    if (pseudo) { setPseudo(false); return; }
    if (nativeOk && wrap.requestFullscreen) wrap.requestFullscreen().catch(() => setPseudo(true));
    else if (nativeOk && wrap.webkitRequestFullscreen) wrap.webkitRequestFullscreen();
    else setPseudo(true);
  });
  const label = () => { full.textContent = (fsEl() || pseudo) ? "✕ Exit full screen" : "⛶ Full screen"; };
  const refit = () => requestAnimationFrame(() => { if (box.isConnected) zoom.fit(); });
  function setPseudo(on) {
    pseudo = on;
    const wrap = box.parentElement;
    if (wrap) wrap.classList.toggle("pseudo-full", on);
    document.documentElement.classList.toggle("pseudo-full-on", on);
    label();
    refit();
  }
  const changed = () => { if (!box.isConnected) return; label(); refit(); };
  document.addEventListener("fullscreenchange", changed);
  document.addEventListener("webkitfullscreenchange", changed);
  document.addEventListener("keydown", e => { if (e.key === "Escape" && pseudo && box.isConnected) setPseudo(false); });
  window.addEventListener("hashchange", () => { if (pseudo) setPseudo(false); });   // leaving the page closes it
  bar.append(full);
  bar.append(el("span", { class: "muted small" }, "Scroll or pinch to zoom · drag to move · double-click to zoom in"));
  return bar;
}

// Sprint 6: what the plan engine found on the sheet (walls, rooms, symbols...), with measured totals.
const KIND_WORDS = { room: "rooms", wall: "walls", symbol: "symbols", dimension: "dimensions", text: "notes",
                     polygon: "shapes", polyline: "paths", line: "lines", opening: "openings" };
function foundSummary(found) {
  const items = found.map(f => {
    const parts = [f.count + " " + (KIND_WORDS[f.kind] || words(f.kind))];
    if (f.measured && parseFloat(f.area_sqft) > 0) parts.push(Math.round(parseFloat(f.area_sqft)).toLocaleString() + " sq ft");
    else if (f.measured && parseFloat(f.length_ft) > 0) parts.push(Math.round(parseFloat(f.length_ft)).toLocaleString() + " ft");
    if (f.measured < f.count && ["room", "wall"].includes(f.kind)) parts.push((f.count - f.measured) + " not measured yet — set the scale");
    return el("li", { "data-kind": f.kind }, parts.join(" · "));
  });
  return el("div", { class: "card section", id: "sheet-found" }, el("strong", {}, "Found on this sheet"),
    el("ul", { class: "checklist" }, items));
}

// 2026-12-11 (David: "what is View 102?"): the plan engine's unnamed view is the whole sheet - with views drawn on it,
// the rest of the sheet around them.
function viewName(v, all) {
  if (v.label) return v.label;
  if (v.drawn_by) return "View " + v.id;
  return (all || []).some(x => x.drawn_by) ? "Rest of the sheet" : "Whole sheet";
}

function viewportTable(r, s, stage, img, msg) {
  if (!r.viewports.length) return el("div", { class: "card empty" }, "No views were found on this sheet. "
    + "The plan engine couldn't find a scaled view - try re-reading the plan set, or upload a clearer copy.");
  const paper = s.units === "paper_in";
  return el("table", { class: "list", id: "viewports" },
    el("thead", {}, el("tr", {}, el("th", {}, "View"), el("th", {}, "Scale"), el("th", {}, "How it was found"),
      r.can_edit && paper ? el("th", {}, "Change it") : null)),
    el("tbody", {}, r.viewports.map(v => el("tr", { "data-vp": v.id },
      el("td", {}, viewName(v, r.viewports), v.drawn_by ? el("span", { class: "muted small" }, " · drawn by " + v.drawn_by) : null,
        !v.label && !v.drawn_by ? el("div", { class: "muted small" }, r.viewports.some(x => x.drawn_by)
          ? "The plan engine's whole-sheet view: whatever is outside your views (notes, title block). Usually not to scale - type NTS and Set."
          : "The plan engine's view of the whole sheet (it found no separate drawings).") : null),
      el("td", {}, v.is_nts ? "Not to scale (NTS)" : v.measurable && v.scale_ratio_v ? twoScales(v) : v.measurable ? (v.scale_method === "calibration" || v.scale_method === "manual"
          ? scaleLabel(v) + (v.scale_note ? " — the plan says " + v.scale_note : "")
          : (v.scale_note || "1 : " + v.scale_ratio) + " — 1″ = " + v.scale_ratio + "″") :
        el("span", { class: "status sample" }, "no scale yet")),
      el("td", {}, words(v.scale_method) + (v.scale_confidence && v.scale_method !== "none" ? " (" + Math.round(parseFloat(v.scale_confidence) * 100) + "%)" : "") +
        (v.scale_set_by ? " · set by " + v.scale_set_by : "")),
      r.can_edit && paper ? el("td", {}, scaleControls(v, s, stage, img, msg)) : null))));
}

function scaleControls(v, s, stage, img, msg) {
  const note = el("input", { class: "scale-note", "data-vp": v.id, maxlength: 60, placeholder: "1/4\" = 1'-0\"  ·  1:100  ·  NTS",
                             "aria-label": "Scale note for " + (v.label || "this view") });
  const up = el("input", { class: "scale-note-v", "data-vp": v.id, maxlength: 60, placeholder: "↕ up/down, if different",
    title: "Only for profiles and sections with another vertical scale, e.g. 1\" = 2'. Leave empty when it's the same both ways.",
    "aria-label": "Vertical scale, if different, for " + (v.label || "this view") });
  const set = el("button", { class: "button", type: "button", "data-set": v.id }, "Set…");
  set.addEventListener("click", () => {
    if (!note.value.trim()) { msg.replaceChildren(el("p", { class: "error" }, "Type the scale as written on the drawing, e.g. 1/4\" = 1'-0\".")); note.focus(); return; }
    askThen(msg, set, "/viewports/" + v.id + "/scale", { scale_note: note.value.trim(), ...(up.value.trim() ? { scale_note_v: up.value.trim() } : {}) }, x => "Scale set; " + x.measured + " object(s) re-measured.", "scale");
  });
  const cal = el("button", { class: "button", type: "button", "data-calibrate": v.id }, "📏 Calibrate…");
  cal.addEventListener("click", () => startCalibration(v, s, stage, img, msg));
  const dim = el("button", { class: "button", type: "button", "data-scale-dim": v.id,
    title: "Click a written dimension; the scale comes from it and the other dimensions check it" }, "🎯 From a dimension…");
  dim.addEventListener("click", () => startDimensionPick(v, s, stage, img, msg, dim));
  let off = null;
  if (v.drawn_by) {                                     // 2026-12-10: a view a person drew can be taken off again
    off = el("button", { class: "button", type: "button", "data-view-remove": v.id, title: "Take off this view; its objects go back to the view around them" }, "✕ Take off…");
    off.addEventListener("click", () => askThen(msg, off, "/viewports/" + v.id + "/remove", {}, x => "View taken off; " + x.objects + " object(s) moved back.", "view-remove"));
  }
  return el("div", { class: "row" }, note, up, set, cal, dim, off);
}

// Which way a calibration counts: both the same (plans), or only across / only up and down (profiles).
function calWay(points, id) {
  const dx = Math.abs(points[1][0] - points[0][0]), dy = Math.abs(points[1][1] - points[0][1]);
  return el("select", { id, "aria-label": "Which way it sets the scale" }, el("option", { value: "" }, "both ways the same"),
    dx > 0.01 ? el("option", { value: "h" }, "↔ across only (horizontal)") : null, dy > 0.01 ? el("option", { value: "v" }, "↕ up and down only (vertical)") : null);
}
function calApart(points, way) {
  const dx = points[1][0] - points[0][0], dy = points[1][1] - points[0][1];
  return way === "h" ? Math.abs(dx) : way === "v" ? Math.abs(dy) : Math.hypot(dx, dy);
}

// The card after the two clicks, on the sheet's page and on Measure (2026-12-23, David: "it should show both before I hit Yes"): a drawing
// with a scale of its own up and down is calibrated both ways first, then set in one go. o: points, view, whole (the view is the
// whole sheet), title (the sheet's), hold ({h, v}: kept so far), prefix (of the ids), ask(box, button, body, doneText), next(way), again().
function calCard(o) {
  const id = o.prefix, p = o.points, hold = o.hold, v = o.view;
  const dist = el("input", { id: id + "-distance", maxlength: 30, placeholder: "12'-6\"", "aria-label": "Real distance" });
  const ok = el("button", { class: "primary", type: "button", id: id + "-set" }, "Set the scale…");
  const again = el("button", { class: "button", type: "button", id: id + "-again" }, "Start over");
  const way = calWay(p, id + "-axis"), say = el("span", {}), out = el("div", { id: id + "-confirm" }), tip = el("p", { class: "muted small", id: id + "-tip" });
  const dx = Math.abs(p[1][0] - p[0][0]), dy = Math.abs(p[1][1] - p[0][1]);
  const guess = hold.h && !hold.v ? "v" : hold.v && !hold.h ? "h" : v.scale_ratio_v || /\bPROFILES?\b/i.test((v.label || "") + (v.label ? "" : " " + (o.title || ""))) ? (dy > dx ? "v" : "h") : "";
  if ([...way.options].some(x => x.value === guess)) way.value = guess;
  const other = () => way.value === "h" ? "v" : way.value === "v" ? "h" : "";
  const more = () => !!other() && !hold[other()] && !v.scale_ratio;                  // the other way isn't known at all yet
  const show = () => {
    say.textContent = calApart(p, way.value).toFixed(2) + "″ apart on the paper";
    ok.textContent = more() ? "Keep it, then do " + CAL_WAYS[other()] : hold[other()] ? "Set both scales…" : "Set the scale…";
    tip.textContent = way.value === "v" ? "On a profile, click two elevation lines and type the difference of their numbers (938 and 936 are 2'). A line between two numbers is only part of that." :
      way.value === "h" ? "On a profile, click two stations and type the difference (1+00 and 2+00 are 100')." : "";
    out.replaceChildren();
  };
  way.addEventListener("change", show);
  show();
  again.addEventListener("click", () => { delete hold.h; delete hold.v; o.again(); });
  ok.addEventListener("click", () => {
    const d = dist.value.trim();
    if (!d) { dist.focus(); return; }
    const one = { p1: p[0], p2: p[1], distance: d }, w = way.value;
    if (more()) { hold[w] = one; o.next(other()); return; }
    const cal = !w ? one : hold[other()] ? { [w]: one, [other()]: hold[other()] } : { ...one, axis: w };
    o.ask(out, ok, { calibration: cal }, x => { delete hold.h; delete hold.v;
      return "Calibrated: " + (x.viewport.scale_ratio_v ? twoScales(x.viewport) : "1″ = " + x.viewport.scale_ratio + "″") + "; " + x.measured + " object(s) re-measured."; });
  });
  return { dist, node: el("div", { class: "card section", id: id + "-box" },
    o.whole ? el("p", { class: "note", id: id + "-whole" }, "This sets the scale of the whole sheet. For one drawing only, put a box around it first: ", o.boxButton || null) : null,
    calKept(hold),
    el("p", {}, "The two points are ", say, ", in " + (v.label || (o.whole ? "the whole sheet" : "the view")) + ". How long is that in real life?"),
    el("div", { class: "row" }, el("label", {}, "Real distance", dist), el("label", {}, "Sets the scale", way), ok, again), tip, out) };
}
const CAL_WAYS = { h: "↔ across", v: "↕ up and down" };
// What has been calibrated so far, shown until both ways are set.
function calKept(hold) {
  if (!hold.h && !hold.v) return null;
  const one = w => el("span", { class: "status" + (hold[w] ? "" : " sample") }, CAL_WAYS[w] + ": " + (hold[w] ? calApart([hold[w].p1, hold[w].p2], w).toFixed(2) + "″ is " + hold[w].distance + " ✓" : "next"));
  return el("p", { class: "cal-kept" }, one("h"), " ", one("v"), el("span", { class: "muted small" }, " Nothing is set until you say yes to both."));
}
const calNext = way => way === "v" ? "Now ↕ up and down: click two points one above the other whose real height you know (two elevation lines on a profile)."
  : "Now ↔ across: click two points side by side whose real distance you know (two stations on a profile).";

// Two-point calibration: click both ends of something whose real length you know, then type that length.
function startCalibration(v, s, stage, img, msg, hold, way) {
  hold = hold || {};
  if (!img.src) { msg.replaceChildren(el("p", { class: "error" }, "Wait for the sheet image to load.")); return; }
  for (const m of stage.querySelectorAll(".cal-dot")) m.remove();
  const points = [];
  stage.classList.add("calibrating");
  msg.replaceChildren(calKept(hold) || "", el("p", { class: "note", id: "cal-help" }, way ? calNext(way) : "Click one end of a known distance on the drawing (a dimension line or a door), then the other end."));
  stage.scrollIntoView({ block: "nearest" });
  const onClick = ev => {
    const box = img.getBoundingClientRect();
    if (ev.clientX < box.left || ev.clientX > box.right || ev.clientY < box.top || ev.clientY > box.bottom) return;
    const x = (ev.clientX - box.left) / box.width * parseFloat(s.width);
    const y = (ev.clientY - box.top) / box.height * parseFloat(s.height);
    points.push([Math.round(x * 1000) / 1000, Math.round(y * 1000) / 1000]);
    stage.append(placeBox(el("div", { class: "cal-dot" }), [x, y, x, y], s));
    if (points.length < 2) return;
    stage.removeEventListener("click", onClick);
    stage.classList.remove("calibrating");
    const card = calCard({ points, view: v, title: s.title, hold, prefix: "cal", again: () => startCalibration(v, s, stage, img, msg),
      next: w => startCalibration(v, s, stage, img, msg, hold, w),
      ask: (box2, ok, body, done) => askThen(box2, ok, "/viewports/" + v.id + "/scale", body, done, "cal") });
    msg.replaceChildren(card.node);
    card.dist.focus();
  };
  stage.addEventListener("click", onClick);
}

// ------------------------------------------------------------------ Takeoff parity, Phase 1 (2026-12-03)
// Scale from one click: pick a written dimension in the view; the server measures its line, sets the scale, and checks
// it against the other dimensions on the sheet. It asks first and says when they don't agree.
function startDimensionPick(v, s, stage, img, msg, btn) {
  if (!img.src) { msg.replaceChildren(el("p", { class: "error" }, "Wait for the sheet image to load.")); return; }
  for (const m of stage.querySelectorAll(".cal-dot")) m.remove();
  stage.classList.add("calibrating");
  const stop = el("button", { class: "button", type: "button", id: "dim-cancel" }, "Cancel");
  msg.replaceChildren(el("p", { class: "note", id: "dim-help" }, "Click on a written dimension in " + (v.label || "this view") +
    " (a dimension line with its number, e.g. 24'-0\"). Longer dimensions give a better scale. ", stop));
  stage.scrollIntoView({ block: "nearest" });
  const onClick = ev => {
    const box = img.getBoundingClientRect();
    if (ev.clientX < box.left || ev.clientX > box.right || ev.clientY < box.top || ev.clientY > box.bottom) return;
    stage.removeEventListener("click", onClick);
    stage.classList.remove("calibrating");
    const x = (ev.clientX - box.left) / box.width * parseFloat(s.width);
    const y = (ev.clientY - box.top) / box.height * parseFloat(s.height);
    stage.append(placeBox(el("div", { class: "cal-dot" }), [x, y, x, y], s));
    const ask = el("div", { id: "dim-confirm" });
    msg.replaceChildren(ask);
    askThen(ask, btn, "/viewports/" + v.id + "/scale-from-dimension",
      { x: Math.round(x * 1000) / 1000, y: Math.round(y * 1000) / 1000 },
      r => "Scale set: 1″ = " + r.scale_ratio + "″" + (r.status === "calibrated_unchecked"
        ? " (no other dimension on the sheet to check it against)." : ", checked against the other dimensions."), "dim");
  };
  stop.addEventListener("click", () => { stage.removeEventListener("click", onClick); stage.classList.remove("calibrating");
    msg.replaceChildren(el("p", { class: "muted" }, "Cancelled — nothing changed.")); });
  stage.addEventListener("click", onClick);
}

// Fix a sheet whose title block was read wrong. Kept by plan set and page, so reading the plans again keeps it.
function renameSheetForm(msg, planSetId, s) {
  const no = el("input", { id: "rename-sheet-no", maxlength: 40, value: s.sheet_no || "", "aria-label": "Sheet number" });
  const title = el("input", { id: "rename-sheet-title", maxlength: 200, value: s.title || "", "aria-label": "Sheet title" });
  const kinds = [...new Set([...Object.keys(DISCIPLINE_ICON), s.discipline].filter(Boolean))];
  const disc = el("select", { id: "rename-sheet-discipline", "aria-label": "Discipline" },
    kinds.map(d => el("option", { value: d, selected: d === s.discipline }, ((DISCIPLINE_ICON[d] || "") + " " + words(d)).trim())));
  const save = el("button", { class: "primary", type: "button", id: "rename-sheet-save" }, "Save…");
  const cancel = el("button", { class: "button", type: "button", id: "rename-sheet-cancel" }, "Cancel");
  const ask = el("div", { id: "rename-sheet-confirm" });
  msg.replaceChildren(el("div", { class: "card section", id: "rename-sheet-box" },
    el("p", {}, "Fix page " + s.page_no + "'s name. Your fix stays when the plans are read again."),
    el("div", { class: "row" }, el("label", {}, "Sheet ", no), el("label", {}, "Title ", title),
      el("label", {}, "Discipline ", disc), save, cancel), ask));
  no.focus();
  cancel.addEventListener("click", () => msg.replaceChildren());
  save.addEventListener("click", () => {
    const ch = { sheet_id: s.id };
    if (no.value.trim() !== (s.sheet_no || "")) ch.sheet_no = no.value.trim();
    if (title.value.trim() !== (s.title || "")) ch.title = title.value.trim();
    if (disc.value !== (s.discipline || "")) ch.discipline = disc.value;
    if (Object.keys(ch).length === 1) { ask.replaceChildren(el("p", { class: "muted" }, "Nothing changed.")); return; }
    askThen(ask, save, "/plan-sets/" + planSetId + "/rename-sheets", { changes: [ch] }, () => "Sheet renamed.", "rename");
  });
}

// Import a takeoff done elsewhere (spec F6): Bluebeam measurement markups saved in this plan set's PDF, or a PlanSwift /
// zzTakeoff / Bluebeam summary CSV or Excel export. Everything comes in PROPOSED; nothing is priced until approved.
function importTakeoffDialog(msg, planSetId, ps, tradeMods) {
  const isPdf = /\.pdf$/i.test(ps.file || ps.original_name || "");
  const file = el("input", { type: "file", id: "import-takeoff-file", accept: ".csv,.txt,.xlsx,.xlsm" });
  const fromFile = el("button", { class: "button", type: "button", id: "import-takeoff-read-file" }, "Read the export…");
  const fromPdf = isPdf ? el("button", { class: "button", type: "button", id: "import-takeoff-read-pdf" },
    "Read Bluebeam markups in this PDF…") : null;
  const out = el("div", { id: "import-takeoff-preview", "data-estimate": ps.estimate_id || "" });
  msg.replaceChildren(el("div", { class: "card section", id: "import-takeoff-box" },
    el("h3", {}, "📥 Import a takeoff"),
    el("p", { class: "muted" }, "Measurements come in as proposed — a person approves them before anything is priced. " +
      "Names you match to a trade question are remembered for next time."),
    isPdf ? el("div", { class: "row" }, fromPdf, el("span", { class: "muted small" }, "areas, lengths and counts saved by Bluebeam")) : null,
    el("div", { class: "row" }, el("label", {}, "Export file ", file), fromFile,
      el("span", { class: "muted small" }, "CSV or Excel from PlanSwift, zzTakeoff or Bluebeam's Markups list")),
    out));
  if (fromPdf) fromPdf.addEventListener("click", () => previewImport(out, planSetId, {}, tradeMods, {}, null));
  fromFile.addEventListener("click", async () => {
    const f = file.files && file.files[0];
    if (!f) { out.replaceChildren(el("p", { class: "error" }, "Choose the CSV or Excel file first.")); file.focus(); return; }
    fromFile.disabled = true;
    out.replaceChildren(el("p", { class: "muted" }, "Uploading " + f.name + "…"));
    try {
      const st = await uploadTakeoffExport(planSetId, f);
      const need = !st.found_columns || !st.found_columns.name || !st.found_columns.qty;
      if (need) importColumnPicker(out, planSetId, { file_path: st.stage_id }, tradeMods, st.columns, st.found_columns || {});
      else previewImport(out, planSetId, { file_path: st.stage_id }, tradeMods, {}, null);
    } catch (e) { if (e.status !== 401) out.replaceChildren(errorBox(e)); }
    fromFile.disabled = false;
  });
}

// The export's column names weren't recognised: let the person say which column is which.
function importColumnPicker(out, planSetId, source, tradeMods, headers, found) {
  const fields = [["name", "Item name", true], ["qty", "Quantity", true], ["unit", "Unit", false], ["page", "Page or sheet", false]];
  const pick = {};
  const row = fields.map(([f, label, must]) => {
    pick[f] = el("select", { id: "import-col-" + f, "aria-label": label },
      [el("option", { value: "" }, must ? "— choose —" : "— none —"),
        ...headers.map(h => el("option", { value: h, selected: found[f] === h }, h))]);
    return el("label", {}, label + " ", pick[f]);
  });
  const go1 = el("button", { class: "primary", type: "button", id: "import-col-go" }, "Check the import…");
  out.replaceChildren(el("p", {}, "Which columns hold the item name and the quantity?"), el("div", { class: "row" }, ...row, go1));
  go1.addEventListener("click", () => {
    const cols = {};
    for (const [f] of fields) if (pick[f].value) cols[f] = pick[f].value;
    if (!cols.name || !cols.qty) { pick[cols.name ? "qty" : "name"].focus(); return; }
    previewImport(out, planSetId, source, tradeMods, {}, cols);
  });
}

// Preview (asks first), let the person match unmatched names, then import with confirm.
async function previewImport(out, planSetId, source, tradeMods, mapping, columns) {
  const path = "/plan-sets/" + planSetId + "/import-takeoff";
  const body = () => ({ ...source, mapping, ...(columns ? { columns } : {}) });
  out.replaceChildren(el("p", { class: "muted" }, "Reading the takeoff…"));
  let r;
  try { r = await api("POST", path, body()); }
  catch (e) {
    if (e.status === 401) return;
    const cols = e.body && e.body.columns;
    if (Array.isArray(cols) && cols.length) { importColumnPicker(out, planSetId, source, tradeMods, cols, columns || {}); return; }
    out.replaceChildren(errorBox(e)); return;
  }
  const parts = [];
  if (r.question || r.message) parts.push(el("p", {}, el("strong", {}, r.question || r.message)));
  const to = r.to_import || [];
  if (to.length) {
    parts.push(el("table", { class: "list", id: "import-to-import" },
      el("thead", {}, el("tr", {}, el("th", {}, "Item"), el("th", {}, "Quantity"), el("th", {}, "Page"),
        el("th", {}, "Goes to"), el("th", {}, "Matched"))),
      el("tbody", {}, to.map(t => el("tr", { "data-name": t.name },
        el("td", {}, t.name + (t.markups > 1 ? " (" + t.markups + " markups)" : "")),
        el("td", {}, t.qty + " " + (t.unit || "")),
        el("td", {}, t.page || "—"),
        el("td", {}, words(t.trade) + " · " + words(t.feeds)),
        el("td", {}, t.matched_by === "guess" ? el("span", { class: "status sample", title: "Check this match" }, "guess")
          : words(t.matched_by)))))));
    if (r.more) parts.push(el("p", { class: "muted small" }, "…and " + r.more + " more."));
  }
  // Names not matched to a trade question: pick the trade and question, or leave them out.
  const choices = {};
  const um = r.unmapped || [];
  if (um.length) {
    parts.push(el("h4", {}, "Not matched yet"));
    parts.push(el("table", { class: "list", id: "import-unmapped" },
      el("thead", {}, el("tr", {}, el("th", {}, "Item"), el("th", {}, "Quantity"), el("th", {}, "Trade"), el("th", {}, "Question"))),
      el("tbody", {}, um.map(u => {
        const trade = el("select", { class: "import-map-trade", "data-name": u.name, "aria-label": "Trade for " + u.name },
          [el("option", { value: "" }, "— leave it out —"), ...tradeMods.map(m => el("option", { value: m.id }, m.name))]);
        const qcell = el("td", {});
        choices[u.name] = { trade, q: null };
        trade.addEventListener("change", async () => {
          choices[u.name].q = null;
          qcell.replaceChildren();
          if (!trade.value) return;
          let qs = [];
          try { qs = ((await api("GET", "/modules/" + encodeURIComponent(trade.value) + "/questions")).questions || [])
            .filter(q => q.unit || q.type === "number" || q.type === "integer"); } catch (e) { qs = []; }
          const q = qs.length
            ? el("select", { class: "import-map-question", "aria-label": "Question for " + u.name },
              qs.map(x => el("option", { value: x.id }, (x.label || x.id) + (x.unit ? " (" + x.unit + ")" : ""))))
            : el("input", { class: "import-map-question", maxlength: 64, placeholder: "question id, e.g. ridge_lf",
              "aria-label": "Question for " + u.name });
          choices[u.name].q = q;
          qcell.replaceChildren(q);
        });
        return el("tr", { "data-name": u.name }, el("td", {}, u.name), el("td", {}, u.qty + " " + (u.unit || "")),
          el("td", {}, trade), qcell);
      }))));
  }
  const probs = r.problems || [];
  if (probs.length) parts.push(el("div", { class: "note warn", id: "import-problems" }, el("p", {}, "Left out:"),
    el("ul", {}, probs.map(p => el("li", {}, p.name + " — " + p.reason)))));
  // Rows left out, with why: total and group rows (counted through their items), and rows with no quantity or unit.
  const skippedRows = r.skipped_rows || [];
  if (skippedRows.length) parts.push(el("details", { class: "muted small", id: "import-skipped" },
    el("summary", {}, skippedRows.length + " row(s) left out — why"),
    el("ul", {}, skippedRows.map(s => el("li", {}, (s.row ? "Row " + s.row + ": " : "") + (s.name || "(no name)") +
      (s.qty ? " (" + s.qty + ")" : "") + " — " + s.reason)))));
  const gather = () => {
    const m = { ...mapping };
    for (const [name, c] of Object.entries(choices)) {
      const q = c.q && c.q.value.trim();
      if (c.trade.value && q) m[name] = c.trade.value + "." + q;
    }
    return m;
  };
  const again = el("button", { class: "button", type: "button", id: "import-check-again" }, "Check again with my matches");
  again.addEventListener("click", () => previewImport(out, planSetId, source, tradeMods, gather(), columns));
  const btns = [];
  if (um.length) btns.push(again);
  if (r.needs_confirmation) {
    const yes = el("button", { class: "primary", type: "button", id: "import-confirm" },
      "Import " + to.length + (r.more ? "+" : "") + " as proposed");
    yes.addEventListener("click", async () => {
      const m = gather();
      if (JSON.stringify(m) !== JSON.stringify(mapping)) { previewImport(out, planSetId, source, tradeMods, m, columns); return; }
      yes.disabled = again.disabled = true;
      try {
        const done = await api("POST", path, { ...body(), confirm: true });
        toast("Imported " + done.imported + " measurement(s) as proposed.");
        const est = done.estimate_id || out.dataset.estimate;
        out.replaceChildren(el("p", {}, "✅ Imported " + done.imported + " measurement(s). They wait for approval on the takeoff screen. "),
          est && canOpen("takeoffs") ? el("a", { class: "button", id: "import-open-takeoff", href: "#/takeoffs/" + est }, "📏 Review the takeoff") : null);
      } catch (e) { yes.disabled = again.disabled = false; if (e.status !== 401) out.append(errorBox(e)); }
    });
    btns.unshift(yes);
  }
  const cancel = el("button", { class: "button", type: "button", id: "import-cancel" }, "Cancel");
  cancel.addEventListener("click", () => out.replaceChildren(el("p", { class: "muted" }, "Cancelled — nothing imported.")));
  btns.push(cancel);
  parts.push(el("div", { class: "row" }, ...btns));
  out.replaceChildren(...parts);
}

// ------------------------------------------------------------------ Help link ("?" on each screen, Sprint 4)
function helpLink(screenId) {
  // Sprint 18: "?" opens the help panel (guides for this screen + Replay tour) without leaving
  // the screen. If tour.js failed to load, fall back to the full Help screen.
  const help = el("button", { class: "button help-link", type: "button", id: "help-link", title: "How-to guides for this screen",
    "aria-label": "Help for this screen",
    onclick: () => { if (typeof openHelpPanel === "function") openHelpPanel(screenId); else go("#/help?screen=" + screenId); } }, "❓ Help");   // 2026-11-12: a word, not just "?"
  // 2026-11-21: tours only start when asked. "Show me this screen" walks through this screen's controls
  // (tour.js); left out if tour.js didn't load.
  if (typeof showMeThisScreen !== "function") return help;
  const show = el("button", { class: "link-btn show-me-link", type: "button", id: "show-me-link",
    title: "A short walkthrough of this screen's controls", onclick: () => showMeThisScreen(screenId) }, "🎓 Show me this screen");
  return el("span", { class: "help-links" }, show, help);
}

// ------------------------------------------------------------------ Jobs board (Sprint 4, quick lane)
const LANES = [["needs_triage", "Needs a decision"], ["project", "Projects"], ["quick_quote", "Quick quotes"],
               ["standard_estimate", "Standard estimates"], ["full_takeoff", "Measure from plans"]];
const WAITING = { user: "you", approver: "an approver", staff: "a staff member", review: "a second check", customer: "the customer", feature: "a later feature" };

async function renderJobs(main) {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const mine = q.get("mine") === "1", done = q.get("done") === "1";
  const b = await api("GET", "/jobs?" + new URLSearchParams({ mine: mine ? "1" : "", done: done ? "1" : "" }));
  const parts = [el("p", {}, el("a", { href: "#/dashboard" }, "← Dashboard")),
    el("div", { class: "page-head" }, el("h2", {}, "📋 Jobs board"),
      el("div", { class: "row" }, b.can_start ? el("a", { class: "primary button", href: "#/quick", id: "jobs-quick" }, "⚡ New quick quote") : null,
        helpLink("jobs"))),
    el("p", { class: "muted" }, "Every job the Director is running, by lane: what it's on and who it's waiting for. " +
      "Chat jobs (est_director_start) show here too.")];
  const mineBox = el("input", { type: "checkbox", id: "jobs-mine", checked: mine });
  const doneBox = el("input", { type: "checkbox", id: "jobs-done", checked: done });
  const refilter = () => { location.hash = "#/jobs?" + new URLSearchParams({ mine: mineBox.checked ? "1" : "", done: doneBox.checked ? "1" : "" }); };
  mineBox.addEventListener("change", refilter);
  doneBox.addEventListener("change", refilter);
  parts.push(el("div", { class: "row filters" }, el("label", { class: "check" }, mineBox, " Mine only"),
    el("label", { class: "check" }, doneBox, " Show finished")));
  if (!b.count) {
    parts.push(el("div", { class: "card empty", id: "jobs-empty" }, "No jobs yet — start one with ⚡ New quick quote, or ask your AI to quote a job."));
  } else if (b.summary) {
    const w = b.summary.waiting;
    parts.push(el("p", { class: "row", id: "jobs-summary" },
      ...LANES.filter(([lane]) => b.summary.by_lane[lane]).map(([lane, label]) => el("span", { class: "chip" }, label + ": " + b.summary.by_lane[lane])),
      w.you ? el("span", { class: "chip warn" }, w.you + " waiting on you") : null,
      w.customer ? el("span", { class: "chip" }, w.customer + " waiting on the customer") : null));
  }
  for (const [lane, label] of LANES) {
    const rows = (b.by_lane || {})[lane];
    if (!rows || !rows.length) continue;
    const plansLane = lane === "full_takeoff" || lane === "standard_estimate" || lane === "project";
    parts.push(el("h3", {}, label + " (" + rows.length + ")"), el("table", { class: "list clickable", "data-lane": lane },
      el("thead", {}, el("tr", {}, el("th", {}, "#"), el("th", {}, "Job"), el("th", {}, "Step"), el("th", {}, "Waiting on"),
        plansLane ? el("th", {}, "Progress") : null, el("th", {}, "Updated"))),
      el("tbody", {}, rows.map(r => el("tr", { "data-id": r.id, onclick: () => go("#/jobs/" + r.id) },
        el("td", {}, r.id),
        el("td", {}, el("a", { href: "#/jobs/" + r.id }, r.request_text || words(r.module_id) || "Job " + r.id)),
        el("td", {}, el("span", { class: "status" }, idWords(r.stage)), r.state === "done" ? " ✓" : "",
          r.progress && r.progress.step ? el("div", { class: "muted small" }, "step " + r.progress.step.number + " of " + r.progress.step.of +
            (r.progress.step.next && r.state !== "done" ? " · then " + r.progress.step.next : "")) : null),
        el("td", {}, r.state === "done" ? "—" : (WAITING[r.waiting_on] || words(r.waiting_on) || "—")),
        plansLane ? el("td", { class: "job-progress" }, ...jobProgress(r, b.links || {})) : null,
        el("td", {}, when(r.updated_at)))))));
  }
  main.replaceChildren(...parts);
}

// Sprint 10: where a plans job stands - plans read, symbols found, measurements approved, the runner's trades, reviews.
function jobProgress(r, links) {
  const p = r.progress || {}, out = [], eid = r.estimate_id;
  const stop = ev => ev.stopPropagation();
  if (p.plans) {
    const pl = p.plans;
    const text = "📐 " + pl.sheets + " sheet(s)" + (pl.processing ? " · reading…" : "") + (pl.failed ? " · " + pl.failed + " failed" : "") +
      (pl.need_scale ? " · " + pl.need_scale + " need a scale" : "");
    out.push(el("div", {}, links.plans && eid ? el("a", { href: "#/projects/" + eid, onclick: stop }, text) : text));
  } else if (eid) {
    out.push(el("div", { class: "muted" }, "📐 no plans yet"));
  }
  if (p.symbols) out.push(el("div", {}, "🔣 " + p.symbols.found + " symbol(s)" + (p.symbols.to_check ? " · " + p.symbols.to_check + " to check" : "")));
  if (p.takeoff) {
    const t = p.takeoff;
    const text = "📏 " + t.approved + " approved" + (t.proposed ? " · " + t.proposed + " waiting" : "") + (t.suggested ? " · " + t.suggested + " suggested change(s)" : "");
    out.push(el("div", {}, links.takeoffs && eid ? el("a", { href: "#/takeoffs/" + eid, onclick: stop }, text) : text));
  }
  if (p.runner) {
    const rn = p.runner;
    out.push(el("div", {}, "⚙ " + rn.completed + "/" + rn.trades + " trade(s) done" + (rn.needs_review ? " · " + rn.needs_review + " to review" : "") +
      (rn.failed ? " · " + rn.failed + " failed" : "")));
  }
  if (p.reviews) out.push(el("div", {}, "🔍 " + p.reviews.in_review + " review(s) open"));
  if (links.estimates && eid) out.push(el("div", {}, el("a", { href: "#/estimates/" + eid, onclick: stop }, "🧮 estimate")));
  return out.length ? out : ["—"];
}

// One job: what the Director needs next, with the controls to give it.
async function renderJob(main, id) {
  const j = await api("GET", "/jobs/" + id);
  state.jobEstimate = j.job.estimate_id;
  const ns = j.next_step || {};
  const est = j.estimate_detail;
  const parts = [el("p", {}, el("a", { href: "#/jobs" }, "← Jobs board")),
    el("div", { class: "page-head" }, el("h2", {}, j.job.request_text || ("Job " + j.job.id)), helpLink("jobs")),
    el("p", { class: "muted" }, idWords(j.job.lane || "needs triage") + " · step: " + idWords(j.job.stage) +
      (est ? " · estimate #" + est.id + " (" + words(est.status) + ")" : ""))];
  if (est && est.totals) parts.push(el("div", { class: "big-money", id: "job-total" }, money(est.totals.total_cents)));
  const box = el("div", { class: "card section", id: "job-next" });
  if (j.job.lane === "project" && est) parts.push(directorPanel(est.id));   // a project job: the same panel as the project page
  else {
    parts.push(box);
    nextStepBox(box, j, ns);
  }
  // A3 (2026-12-05): the company's own assemblies that fit this job, one click to add (shown until added)
  const offers = (j.assembly_offers || []).filter(a => !a.added);
  if (offers.length) parts.push(el("div", { class: "card section", id: "job-assembly-offers" },
    el("p", {}, "🧩 Your own assembl" + (offers.length > 1 ? "ies fit" : "y fits") + " this job: "),
    el("div", { class: "row" }, offers.map(a => el("a", { class: "button", href: a.route, "data-offer": a.key }, "Add " + a.name)))));
  if (j.bid) {
    parts.push(el("div", { class: "card section", id: "job-bid" }, el("strong", {}, "Quote " + j.bid.number),
      " · " + words(j.bid.status) + " · " + money(j.bid.total_cents) + (j.bid.sent_to ? " · sent to " + j.bid.sent_to : ""),
      j.can_open_bids ? el("p", {}, el("a", { href: "#/bids/" + j.bid.id, id: "job-open-bid" }, "Open the quote")) : null));
  }
  const links = el("p", {}, est ? el("a", { href: "#/projects/" + est.id }, "Open the project") : null);
  parts.push(links);
  if (j.steps && j.steps.length) {
    parts.push(el("details", { class: "card section", id: "job-steps" }, el("summary", {}, "What's been done (" + j.steps.length + ")"),
      el("ul", { class: "checklist" }, j.steps.map(s => el("li", {}, idWords(s.stage) + " — " + words(s.state) +
        (s.input_summary ? ": " + s.input_summary : "") + " (" + (s.actor || "") + ", " + when(s.started_at) + ")")))));
  }
  main.replaceChildren(...parts);
}

function nextStepBox(box, j, ns, notes) {
  const done = j.job.state === "done" || j.job.state === "cancelled";
  const kids = [el("strong", {}, done ? "Finished" : "Next step")];
  for (const n of notes || []) kids.push(el("p", { class: "note warn" }, peopleText(n)));
  if (ns.say || ns.show) kids.push(el("p", { id: "job-say" }, sayFor(ns)));
  // U6 (2026-12-04): the next step is one line; the total, limits and warnings are notices under it
  if (!done && noticesOf(ns).length) {
    kids.push(el("div", { id: "job-notices" }, noticesOf(ns).map(n => noticeEl(n, j.job.module_id))));
  }
    if (ns.error) kids.push(el("p", { class: "error" }, "The last step didn't work (" + idWords(ns.error) + ")."));
  const msg = el("div", { id: "job-message", role: "status" });
  if (j.can_act === false) {             // 2026-12-18 (David): field crew look at jobs, they don't change them
    kids.push(el("p", { class: "muted", id: "job-view-only" },
      "👀 View only — the owner, a manager or a staff member moves this job on."));
    box.replaceChildren(...kids);
    return;
  }
  const px = !done && j.pictures_changed;
  if (px) kids.push(sizesChangedBox(px, j.job.estimate_id));
  else if (!done) kids.push(...nextControls(j, ns, msg));
  else {                                    // finished (lost, expired, or won and made a job): still changeable (2026-12-01)
    const ch = changeButton(j, msg);
    if (ch) kids.push(el("div", { class: "row", id: "job-after" }, ch));
  }
  kids.push(msg);
  box.replaceChildren(...kids);
}

// "Use the sample prices anyway" (2026-12-04, UX review U3): the prices by their line, not the price-book key, and a
// link to set your own in the Price Book (that trade's samples).
function samplePricesCheck(box, ns, moduleId) {
  const named = (ns.sample_items && ns.sample_items.length) ? ns.sample_items : ns.sample_prices;
  return el("label", { class: "check", id: box.id + "-label" }, box, " Use the sample prices anyway (" + named.join(", ") + ")",
    " · ", el("a", { href: "#/price_book?" + new URLSearchParams({ module: moduleId || "", samples: "1" }), id: box.id + "-set" },
      "Set your prices"));
}

// Good / better / best (2026-12-04, UX review U1): the Director offers options on the quote; this is the button that
// does it (scenarios=true), then the priced options with "Use this one" (choose_scenario). Returns {button, box} or null.
function optionsControls(j, ns, msg) {
  const mids = ns.offer_options || [];
  if (!mids.length) return null;
  const box = el("div", { id: "job-options" });
  const button = el("button", { class: "button", type: "button", id: "job-options-price",
                                title: "Price a good, better and best version so the customer can choose" },
    "➕ Add good / better / best options");
  button.addEventListener("click", async () => {
    button.disabled = true;
    box.replaceChildren(el("p", { class: "muted" }, "Pricing the options…"));
    try {
      const r = await api("POST", "/jobs/" + j.job.id + "/next", { scenarios: true, scenario_module: mids[0], rev: j.job.rev });
      if (r.job) j.job = r.job;
      const opts = r.scenarios || [];
      box.replaceChildren(el("table", { class: "list", id: "job-options-table" },
        el("thead", {}, el("tr", {}, el("th", {}, "Option"), el("th", {}, "Total"), el("th", {}, ""))),
        el("tbody", {}, opts.map(o => el("tr", { "data-option": o.id }, el("td", {}, o.label),
          el("td", { class: "money" }, money(o.total_cents)),
          el("td", {}, o.current || o.chosen ? el("span", { class: "status" }, "this quote")
            : el("button", { class: "button", type: "button", "data-use-option": o.id,
                             onclick: () => { j.chose = true; step(j, { choose_scenario: o.id, scenario_module: o.module_id || mids[0] }, msg); } },
                "Use this one")))))),
        el("p", { class: "muted small" }, "All the options are shown on the quote, so the customer can pick. " +
          "“Use this one” makes that option the quote's price."));
      button.hidden = true;
    } catch (e) {
      if (e.status !== 401) box.replaceChildren(errorBox(e));
      button.disabled = false;
    }
  });
  return { button, box };
}

// The Director's next step decides which controls show: questions, a module choice, approve, send, won/lost, convert.
function nextControls(j, ns, msg) {
  const out = [];
  const asks = Array.isArray(ns.ask) ? ns.ask : [];
  const questions = asks.filter(a => a && typeof a === "object" && a.type);
  const choices = asks.filter(a => typeof a === "string" || (a && typeof a === "object" && !a.type && a.id));
  if (questions.length) {
    const all = questions.concat(ns.optional || []);
    const form = el("form", { id: "job-answers" }, ...all.filter(q => q.type === "list").map(questionInput),
      el("div", { class: "qgrid" }, all.filter(q => q.type !== "list").map(questionInput)),
      el("button", { class: "primary", type: "submit", id: "job-answer" }, "Send answers"));
    form.addEventListener("submit", ev => {
      ev.preventDefault();
      const answers = collectAnswers(form);
      for (const [k, v] of Object.entries(answers)) if (Array.isArray(v) && !v.length) delete answers[k];   // empty table: not answered
      step(j, { answers }, msg);
    });
    out.push(form);
  }
  if (choices.length) {
    out.push(el("div", { class: "row", id: "job-choices" }, choices.map(c => {
      const mid = typeof c === "string" ? c : c.id;
      return el("button", { class: "button", type: "button", "data-module": mid,
                            onclick: () => step(j, { module_id: mid }, msg) }, typeof c === "string" ? words(c) : (c.name || words(mid)));
    })));
  }
  if (ns.stage === "approve" || ns.approval) {
    const checks = [];
    let checklist = null, samples = null;
    if (ns.checklist && ns.checklist.length) {
      checklist = el("input", { type: "checkbox", id: "job-checklist" });
      checks.push(el("label", { class: "check" }, checklist, " Checked: " + ns.checklist.join("; ")));
    }
    if (ns.sample_prices && ns.sample_prices.length) {
      samples = el("input", { type: "checkbox", id: "job-samples" });
      checks.push(samplePricesCheck(samples, ns, j.job.module_id));
    }
    const roles = ns.approver_roles || [];
    const mayApprove = !roles.length || roles.includes(state.me.role);
    const approve = el("button", { class: "primary", type: "button", id: "job-approve", disabled: !mayApprove,
                                   title: mayApprove ? null : "Only " + roles.join(" or ") + " can approve this" }, "✓ Approve");
    approve.addEventListener("click", () => step(j, { approve: true, checklist_done: checklist ? checklist.checked : false,
                                                      confirm_sample_prices: samples ? samples.checked : false }, msg));
    const opts = optionsControls(j, ns, msg);
    out.push(...checks, quotePictures(j.job.estimate_id), el("div", { class: "row" }, approve, opts ? opts.button : null,
      mayApprove ? null : el("span", { class: "muted" }, "Waiting for " + roles.join(" or ") + " to approve.")));
    if (opts) out.push(opts.box);
  }
  if (ns.stage === "review" || ns.reviewer_roles) {
    const ok = (ns.reviewer_roles || []).includes(state.me.role);
    // 2026-12-04 (David approved UX review T1): the owner, a manager or a staff member signs off and approves in one step (the Director
    // allows reviewed + approve together); signing off alone stays as the second choice
    let samples = null;
    if (ok && ns.sample_prices && ns.sample_prices.length) {
      samples = el("input", { type: "checkbox", id: "job-samples" });
      out.push(samplePricesCheck(samples, ns, j.job.module_id));
    }
    const both = el("button", { class: "primary", type: "button", id: "job-review-approve", disabled: !ok },
      "✓ Sign off and approve");
    both.addEventListener("click", () => step(j, { reviewed: true, approve: true,
                                                    confirm_sample_prices: samples ? samples.checked : false }, msg));
    const sign = el("button", { class: "button", type: "button", id: "job-review", disabled: !ok }, "Sign off the review only");
    sign.addEventListener("click", () => step(j, { reviewed: true }, msg));
    const opts = ok ? optionsControls(j, ns, msg) : null;
    if (ok) out.push(quotePictures(j.job.estimate_id));
    out.push(el("div", { class: "row" }, both, sign, opts ? opts.button : null,
      ok ? null : el("span", { class: "muted" }, "The owner, a manager or a staff member signs this off.")));
    if (opts) out.push(opts.box);
  }
  if (ns.voided) {                                       // 2026-12-29: the quote was voided: change it, or the same again
    const change = changeButton({ ...j, bid: { status: "draft", estimate_id: j.job.estimate_id } }, msg);
    if (change) change.textContent = "✏️ Change it and price it again…";
    out.push(el("div", { class: "row", id: "job-voided" }, change,
      el("button", { class: "button", type: "button", id: "job-new-quote", onclick: () => step(j, { new_quote: true }, msg) }, "📄 Make a new quote at the same price")));
  }
  if (ns.bid_id && ns.stage !== "follow_up" && !ns.follow_up_on && j.bid && j.bid.status === "draft") {
    const to = el("input", { type: "email", id: "job-send-to", value: ns.send_to || "", placeholder: "customer@example.com",
                             "aria-label": "Customer email" });
    const send = el("button", { class: "primary", type: "button", id: "job-send" }, "📨 Send the quote…");
    send.addEventListener("click", () => {
      if (!to.value.trim()) { msg.replaceChildren(el("p", { class: "error" }, "Enter the customer's email address.")); to.focus(); return; }
      step(j, { send: true, send_to: to.value.trim() }, msg);
    });
    out.push(quotePictures(j.job.estimate_id));
    // approved, not sent yet: something to change first (2026-12-01)
    out.push(el("div", { class: "row" }, el("label", {}, "Send to", to), send, changeButton(j, msg)));
  }
  const followUp = ns.follow_up_on !== undefined || ns.stage === "follow_up";
  if (followUp && j.bid && j.bid.status !== "won") {
    out.push(el("div", { class: "row", id: "job-outcome" },
      el("button", { class: "primary", type: "button", id: "job-won", onclick: async () => {
        const r = await step(j, { outcome: "won" }, msg);
        if (r && r.job) directorMakeJob({ ...j, job: r.job, bid: { ...j.bid, status: "won" } }, true);
      } }, "👍 Customer said yes"),
      changeButton(j, msg),
      el("button", { class: "button", type: "button", id: "job-lost", onclick: () => step(j, { outcome: "lost" }, msg) }, "Customer said no")));
  }
  if (j.bid && j.bid.status === "won" && !j.bid.job_id) {
    const date = el("input", { type: "date", id: "job-service-date", "aria-label": "Service date" });
    // 2026-11-14: the button asks who the customer is first - an existing AI-Prowler customer or a new one.
    const conv = el("button", { class: "primary", type: "button", id: "job-convert" }, "Make it a job in AI-Prowler…");
    conv.addEventListener("click", () => directorMakeJob(j, false, date.value));
    out.push(notAJobYet(j.bid));
    out.push(el("div", { class: "row" }, el("label", {}, "Service date (optional)", date), conv, changeButton(j, msg)));
  }
  return out;
}

// 2026-12-01 (David: "I sent the quote but then the customer asked for windows and blinds added ... the director has not
// shown me how I can add more items" - then "check other trades for the same issue"): wherever the quote is, the Director
// card has the way to change it - every trade, every lane:
//   approved, not sent    -> reopen it (back to draft, change, approve again)
//   sent / viewed         -> "Customer wants changes": reopen it; the sent quote is kept as replaced
//   lost / expired        -> "Requote with changes": reopen it (the job finished, so this shows on the finished card)
//   won (job made or not) -> "Customer wants more work": a change order, priced and quoted on its own
// After a reopen the Director shows a Change link for each trade, which opens that trade's answers.
function changeButton(j, msg) {
  const b = j && j.bid;
  if (!b) return null;
  const eid = (j.job && j.job.estimate_id) || b.estimate_id;
  if (!eid) return null;
  const kind = b.status === "won" ? "order" : ["draft", "sent", "viewed", "lost", "expired"].includes(b.status) ? "reopen" : null;
  if (!kind) return null;
  const label = kind === "order" ? "➕ Customer wants more work…"
    : b.status === "draft" ? "✏️ Change it before sending…"
    : b.status === "lost" || b.status === "expired" ? "✏️ Requote with changes…" : "✏️ Customer wants changes…";
  const btn = el("button", { class: "button", type: "button", id: "job-changes", "data-change": kind }, label);
  btn.addEventListener("click", () => {
    const why = el("input", { id: "job-changes-why", maxlength: 500, "aria-label": "What's changing",
                              placeholder: kind === "order" ? "What does the customer want added? e.g. blinds on the new windows"
                                                            : "What does the customer want? e.g. add blinds on the windows" });
    const go = el("button", { class: "primary", type: "button", id: "job-changes-go" },
      kind === "order" ? "Make the change order…" : "Reopen the quote for changes…");
    const ask = el("div", {});
    const explain = kind === "order"
      ? "The customer accepted this quote, so more or different work is a change order: a new estimate for just the " +
        "change, priced and quoted on its own and tied to this job."
      : "The quote goes back to draft so you can add, remove or change items: each trade gets a Change link here that " +
        "opens its answers (e.g. Windows and Doors has the windows, shutters and blinds lists)." +
        (b.status === "draft" ? "" : " The quote the customer was sent is kept on record as replaced, and the updated " +
          "quote tells them what changed.");
    msg.replaceChildren(el("div", { class: "card section", id: "job-changes-box" },
      el("p", { class: "muted small" }, explain),
      el("div", { class: "row" }, el("label", {}, kind === "order" ? "What's added or changed" : "What's changing (optional)", why), go),
      ask));
    why.focus();
    go.addEventListener("click", async () => {
      try {
        if (kind === "order") {
          if (!why.value.trim()) { why.focus(); return; }
          askThen(ask, go, "/estimates/" + eid + "/change-order", { change_summary: why.value.trim() },
            r => { setTimeout(() => go_("#/estimates/" + r.id), 0); return "Change order made - add the new work to it"; }, "job-changes");
        } else {
          const est = (await api("GET", "/estimates/" + eid + "/detail")).estimate;
          askThen(ask, go, "/estimates/" + eid + "/reopen", { rev: est.rev, reason: why.value.trim() },
            () => "Reopened for changes - use the Change links to add or change items", "job-changes");
        }
      } catch (e) { if (e.status !== 401) ask.replaceChildren(errorBox(e)); }
    });
  });
  return btn;
}
function go_(hash) { location.hash = hash; }

// 2026-12-29 (David: a won quote never reached the Jobs app - "make sure you ask if they want that estimate to create a job"):
// after "Customer said yes" or "Won" this asks first; Yes goes on to the customer, then one last question with the service
// date. Each question is a popup, so it can't be off the screen on a phone. The "Make it a job" button starts at the customer.
// o: {p (id prefix: bid / job), bid, ask, date, prefill, call(body) -> the server's answer, done(answer)}
function makeJob(o) {
  const b = o.bid, adds = b.adds_to_job, quote = b.number + " (" + money(b.total_cents) + ")";
  let back = null;
  const shut = () => { if (back) back.remove(); back = null; document.removeEventListener("keydown", onKey); window.removeEventListener("hashchange", shut); state.busy = false; };
  const later = () => {
    shut();
    toast("No job made. " + b.number + (o.ask || b.status === "won" ? " stays won; use “Make it a job in AI-Prowler…” when you're ready." : " is as it was."));
  };
  const onKey = e => { if (e.key === "Escape") later(); };
  const popup = (title, id, ...kids) => {
    shut();
    state.busy = true;
    back = el("div", { class: "cust-pop-back" }, el("div", { class: "cust-pop card", id, role: "dialog", "aria-modal": "true", "aria-label": title },
      el("div", { class: "cust-pop-head" }, el("strong", {}, title)), ...kids));
    document.body.append(back);
    document.addEventListener("keydown", onKey);
    window.addEventListener("hashchange", shut);           // gone to another page: the question goes too
  };
  const confirmIt = async customer => {
    const body = customer ? { customer } : {};
    const msg = el("div", { role: "status" }, el("p", { class: "muted" }, "Checking…"));
    const date = el("input", { type: "date", id: o.p + "-make-date", value: o.date || "", "aria-label": "Service date" });
    const yes = el("button", { class: "primary", type: "button", id: o.p + "-confirm", disabled: true }, adds ? "Yes, add it" : "Yes, create the job");
    const no = el("button", { class: "button", type: "button", id: o.p + "-cancel", onclick: later }, "Not now");
    const question = el("strong", {});
    popup(adds ? "Add it to the job?" : "Create the job?", o.p + "-confirm-box", el("p", {}, question),
      customer && !customer.customer_id ? el("p", { id: "make-customer-first" }, "👤 " + ([customer.first_name, customer.last_name].filter(Boolean).join(" ") || customer.company) +
        " is added to your customer list first, then the job.") : null,
      adds ? null : el("label", {}, "Service date (optional)", date),
      adds ? null : el("p", { class: "muted small" }, "With a date the job is scheduled. Without one, schedule it later in the Jobs app."),
      msg, el("div", { class: "row" }, yes, no));
    const full = () => ({ ...body, ...(adds ? {} : { service_date: date.value || null }) });
    const finish = r => { shut(); o.done(r); };
    try {
      const r = await o.call(full());                     // the server's question; nothing is made yet
      if (!r.needs_confirmation) { finish(r); return; }   // it was already a job
      question.textContent = r.question;
      msg.replaceChildren();
      yes.disabled = false;
      yes.focus();
    } catch (e) { msg.replaceChildren(errorBox(e)); }
    yes.addEventListener("click", async () => {
      yes.disabled = no.disabled = true;
      msg.replaceChildren(el("p", { class: "muted" }, "Working on it…"));
      try { finish(await o.call({ ...full(), confirm: true })); }
      catch (e) { msg.replaceChildren(errorBox(e)); yes.disabled = no.disabled = false; }
    });
  };
  // 2026-12-29 (David: "ask if they want to create a customer because ... a customer should be created first before a job is entered"): is the
  // quote's customer on the list already? By name, else by the street address. Then the list opens with them on it; else it asks to make one.
  const pre = { ...(o.prefill || {}) };
  if (!pre.email && b.sent_to) pre.email = b.sent_to;
  pre.find = pre.name || (/^\d/.test(pre.address || "") ? pre.address.trim().split(/[\s,]+/).slice(0, 2).join(" ") : "");
  const next = async () => {
    shut();
    if (adds) { confirmIt(null); return; }
    let known = !!pre.customer_id;
    if (!known && pre.find) try { known = (await api("GET", "/prowler-customers?q=" + encodeURIComponent(pre.find))).customers.length > 0; } catch (e) { known = true; }      // the list says what's wrong
    if (known) { customerPicker(pre, confirmIt, later); return; }
    const make = el("button", { class: "primary", type: "button", id: "make-customer-yes", onclick: () => { shut(); customerPicker(pre, confirmIt, later, "new"); } }, "Yes, create the customer");
    popup("A job needs a customer first", "make-customer-ask",
      el("p", {}, el("strong", {}, pre.name ? pre.name + " isn't on your customer list yet. Do you want to create the customer?" : "Do you want to create a new customer for this job?")),
      el("p", { class: "muted small" }, "The customer is added first, then the job goes on their record in the Jobs app."),
      el("div", { class: "row" }, make,
        el("button", { class: "button", type: "button", id: "make-customer-list", onclick: () => { shut(); customerPicker({ ...pre, find: "" }, confirmIt, later); } }, "Pick from my customers"),
        el("button", { class: "button", type: "button", id: "make-customer-later", onclick: later }, "Not now")));
    make.focus();
  };
  if (!o.ask) { next(); return; }
  const yes = el("button", { class: "primary", type: "button", id: "make-job-yes", onclick: next }, adds ? "Yes, add it to the job" : "Yes, create a job");
  popup("👍 The customer said yes", "make-job-ask",
    el("p", {}, el("strong", {}, adds ? "Do you want to add change order " + quote + " to job " + adds + " in the Jobs app?"
                                      : "Do you want to create a job in the Jobs app for quote " + quote + "?")),
    el("p", { class: "muted small" }, "The quote is marked won either way. The Jobs app doesn't get it until you say yes."),
    el("div", { class: "row" }, yes, el("button", { class: "button", type: "button", id: "make-job-later", onclick: later }, "Not now")));
  yes.focus();
}

function notAJobYet(b) {
  return el("p", { class: "note warn", id: "won-no-job" }, b.adds_to_job ? "Won, but not added to job " + b.adds_to_job + " yet."
    : "Won, but not a job yet. It isn't in the Jobs app until you press “Make it a job in AI-Prowler…”.");
}

// The Director's way to make the job: its own step, so it ticks the job off.
function directorMakeJob(j, ask, date) {
  makeJob({ p: "job", bid: j.bid, ask, date, prefill: Object.assign({}, j.job.customer || {}, j.bid.customer || {}),
    call: async body => {
      const r = await api("POST", "/jobs/" + j.job.id + "/next", { convert: true, ...body, rev: j.job.rev });
      return r;
    },
    done: r => { toast((r.notes || []).find(n => /^Created in/.test(n)) || "Done"); if (j.after) j.after(r.notes || [], r); else renderJobKeepNotes(j.job.id, r.notes || []); } });
}

// "Make it a job in AI-Prowler…" (2026-11-14): who is the customer? Pick one already in AI-Prowler, or fill in a new
// one like the Jobs app's Add customer form. onPicked gets {customer_id, ...} for an existing customer, or the new
// customer's fields (no customer_id) - AI-Prowler only creates it after the yes/no question.
function customerPicker(prefill, onPicked, onLeave, first_) {
  const pre = { ...(prefill || {}) };
  const tail = /^(.*?)[,\s]+([A-Za-z]{2})[,\s]+(\d{5}(?:-\d{4})?)$/.exec((pre.address || "").trim());        // "42 Main St, Edgewater, FL 32132" in one line
  if (tail && !pre.zip) {
    const cut = tail[1].lastIndexOf(",");
    Object.assign(pre, { state: pre.state || tail[2].toUpperCase(), zip: tail[3], address: cut > 0 && !pre.city ? tail[1].slice(0, cut).trim() : tail[1].trim(), city: pre.city || (cut > 0 ? tail[1].slice(cut + 1).trim() : "") });
  }
  const close = () => { back.remove(); document.removeEventListener("keydown", onKey); };
  const leave = () => { close(); if (onLeave) onLeave(); };
  const onKey = e => { if (e.key === "Escape") leave(); };
  // -- Existing customer
  const find = el("input", { id: "cust-find", type: "search", maxlength: 100, value: pre.find === undefined ? pre.name || "" : pre.find,
                             placeholder: "Search name, company, phone, email or address", "aria-label": "Search customers" });
  const list = el("div", { id: "cust-results", class: "cust-results", role: "list" });
  let timer = null, seq = 0;
  const search = async () => {
    const mine = ++seq;
    list.replaceChildren(el("p", { class: "muted" }, "Searching…"));
    try {
      const r = await api("GET", "/prowler-customers?q=" + encodeURIComponent(find.value.trim()));
      if (mine !== seq) return;
      list.replaceChildren(...(r.customers.length ? r.customers.map(c => el("button", {
          type: "button", class: "cust-row", role: "listitem", "data-id": c.customer_id,
          onclick: () => { close(); onPicked({ customer_id: c.customer_id }, c); } },
        el("strong", {}, c.name || c.customer_id),
        (c.company && (c.first_name || c.last_name)) ? " · " + [c.first_name, c.last_name].filter(Boolean).join(" ") : "",
        el("span", { class: "muted small" }, " " + [c.customer_id, [c.address, c.city].filter(Boolean).join(", "), c.phone, c.email]
          .filter(Boolean).join(" · ") + (c.status && c.status !== "Active" ? " · " + c.status : ""))))
        : [el("p", { class: "muted", id: "cust-none" }, "No customer matches. Try fewer words, or make a new customer."),
           el("button", { type: "button", class: "button", onclick: () => show("new") }, "＋ New customer")]));
    } catch (e) {
      if (mine === seq) list.replaceChildren(errorBox(e));
    }
  };
  find.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(search, 250); });
  // -- New customer (the Jobs app's Add customer fields)
  const words = (pre.name || "").trim().split(/\s+/).filter(Boolean);
  const looksCompany = /\b(llc|inc|corp|co|company|ltd|group|services|church|hoa|association)\b\.?/i.test(pre.name || "");
  const f = (id, label, value, attrs) => {
    const input = el("input", Object.assign({ id: "cust-new-" + id, maxlength: 200, value: value || "" }, attrs || {}));
    return [input, el("label", {}, label, input)];
  };
  const type = el("select", { id: "cust-new-type", "aria-label": "Customer type" },
    ["Residential", "Commercial"].map(t => el("option", { value: t, selected: (pre.customer_type || (looksCompany ? "Commercial" : "Residential")) === t }, t)));
  const [company, companyL] = f("company", "Company", pre.company || (looksCompany ? pre.name : ""));
  const [first, firstL] = f("first", "First name", pre.first_name || (looksCompany ? "" : words[0]));
  const [last, lastL] = f("last", "Last name", pre.last_name || (looksCompany ? "" : words.slice(1).join(" ")));
  const [phone, phoneL] = f("phone", "Phone", pre.phone, { type: "tel" });
  const [email, emailL] = f("email", "Email", pre.email, { type: "email" });
  const [street, streetL] = f("address", "Street address", pre.address);
  const [city, cityL] = f("city", "City", pre.city);
  const [st, stL] = f("state", "State", pre.state);
  const [zip, zipL] = f("zip", "ZIP", pre.zip, { inputmode: "numeric", maxlength: 10 });
  const newMsg = el("div", { id: "cust-new-message", role: "status" });
  const useNew = el("button", { type: "button", class: "primary", id: "cust-new-use" }, "Use this new customer");
  useNew.addEventListener("click", () => {
    const v = x => x.value.trim();
    if (!v(company) && !v(first) && !v(last)) {
      newMsg.replaceChildren(el("p", { class: "error" }, "Give a first or last name, or a company."));
      return;
    }
    if (v(email) && !v(email).includes("@")) {
      newMsg.replaceChildren(el("p", { class: "error" }, "That email address doesn't look right."));
      return;
    }
    const c = { customer_type: type.value, company: v(company), first_name: v(first), last_name: v(last), phone: v(phone),
                email: v(email), address: v(street), city: v(city), state: v(st), zip: v(zip) };
    Object.keys(c).forEach(k => { if (!c[k]) delete c[k]; });
    close();
    onPicked(c, c);
  });
  // -- The popup
  const tabOld = el("button", { type: "button", class: "tab", id: "cust-tab-existing", onclick: () => show("old") }, "Use an existing customer");
  const tabNew = el("button", { type: "button", class: "tab", id: "cust-tab-new", onclick: () => show("new") }, "＋ New customer");
  const paneOld = el("div", { id: "cust-pane-existing" }, find, list);
  const paneNew = el("div", { id: "cust-pane-new", hidden: true },
    el("div", { class: "form-grid" }, el("label", {}, "Type", type), companyL, firstL, lastL, phoneL, emailL, streetL, cityL, stL, zipL),
    newMsg, el("div", { class: "row" }, useNew));
  const show = which => {
    paneOld.hidden = which !== "old"; paneNew.hidden = which === "old";
    tabOld.classList.toggle("on", which === "old"); tabNew.classList.toggle("on", which !== "old");
    (which === "old" ? find : (first.value ? phone : first)).focus();
  };
  const box = el("div", { class: "cust-pop card", id: "cust-picker", role: "dialog", "aria-modal": "true", "aria-label": "Choose the customer" },
    el("div", { class: "cust-pop-head" }, el("strong", {}, "Who is the customer?"),
      el("button", { type: "button", class: "link-btn", id: "cust-close", "aria-label": "Close", onclick: leave }, "✕")),
    el("p", { class: "muted small" }, "A job needs a customer. Pick one already in AI-Prowler, so the job lands on their record, or create a new one."),
    el("div", { class: "row tabs" }, tabOld, tabNew), paneOld, paneNew);
  const back = el("div", { class: "cust-pop-back", id: "cust-picker-back", onclick: e => { if (e.target === back) leave(); } }, box);
  document.body.append(back);
  document.addEventListener("keydown", onKey);
  show(first_ === "new" ? "new" : "old");
  search();
}

// Send one est_director_next step. Emailing a customer or creating a job asks a yes/no question first.
async function step(j, body, msg, confirmed) {
  state.busy = true;
  if (JP.saving) { msg.replaceChildren(el("p", { class: "muted" }, "Putting the pictures in the quote…")); await JP.saving; }
  msg.replaceChildren(el("p", { class: "muted" }, "Working…"));
  try {
    const r = await api("POST", "/jobs/" + j.job.id + "/next", { ...body, rev: j.job.rev, ...(confirmed ? { confirm: true } : {}) });
    if (r.needs_confirmation) {
      const yes = el("button", { class: "primary", type: "button", id: "job-confirm" }, "Yes");
      const no = el("button", { class: "button", type: "button", id: "job-cancel" }, "Cancel");
      msg.replaceChildren(el("div", { class: "confirm", id: "job-confirm-box" }, el("p", {}, el("strong", {}, r.question)),
        el("div", { class: "row" }, yes, no)));
      no.addEventListener("click", () => { state.busy = false; msg.replaceChildren(el("p", { class: "muted" }, "Cancelled — nothing was sent.")); });
      yes.addEventListener("click", () => { yes.disabled = no.disabled = true; step(j, body, msg, true); });
      yes.focus();
      return;
    }
    state.busy = false;
    if (j.after) await j.after(r.notes || [], r);        // the Director panel on a project or estimate page
    else await renderJobKeepNotes(j.job.id, r.notes || []);
    return r;
  } catch (e) {
    state.busy = false;
    if (e.status === 401) return;
    msg.replaceChildren(errorBox(e));
  }
}

// Redraw the job and keep the Director's notes (e.g. "not approved: it still uses sample prices") on top.
async function renderJobKeepNotes(id, notes) {
  await renderJob($("main"), id);
  const box = $("job-next");
  if (box && notes.length) box.insertBefore(el("div", { id: "job-notes" }, notes.map(n => el("p", { class: "note warn" }, n))), box.children[1] || null);
}

// ------------------------------------------------------------------ Director panel (2026-11-12, David)
// Every project has a Director job. The panel on the project and estimate pages says what to do next and why, ticks
// off the steps done, and carries the buttons through to approving, sending the quote and the customer's answer.
function directorPanel(eid) {
  const card = el("div", { class: "card section director-panel", id: "director-panel" },
    el("p", { class: "muted" }, "🧭 Director: looking at where this project stands…"));
  loadDirectorPanel(card, eid, []);
  followChanges(card, eid);
  return card;
}

// The panel looks again when the project changes, while it's on screen (a page that's gone drops its listener).
function followChanges(card, eid) {
  let timer = null;
  const on = ev => {
    if (!card.isConnected) { if (card.dataset.seen) window.removeEventListener("estimator:changed", on); return; }
    card.dataset.seen = "1";
    const id = ev.detail && ev.detail.estimate_id;
    if (id && String(id) !== String(eid)) return;
    clearTimeout(timer);
    // Never while a question is waiting for an answer in it (the same rule as the page's live redraw).
    const look = () => {
      if (!card.isConnected) return;
      if (state.busy && card.querySelector(".confirm")) { timer = setTimeout(look, 1200); return; }
      loadDirectorPanel(card, eid, []);
    };
    timer = setTimeout(look, 1200);
  };
  window.addEventListener("estimator:changed", on);
  setTimeout(() => { if (card.isConnected) card.dataset.seen = "1"; }, 0);
}

// The Director on the working pages - Measure, a plan set, Reviews (2026-11-21, David: "we want the director to guide
// the user all the way through the full estimate and approval process as a master guide"). The same panel as on the
// project page, folded into one line that says the next step; open it for the checklist and the buttons. Open or
// folded is remembered while the app is open.
let DIRECTOR_OPEN = true;
// 2026-12-05 (human-style step 5): on 📏 Measure the open Director card was ~750 px tall and pushed the plan below the
// bottom of a laptop screen - the person landed on Measure and saw no plan. There it starts folded (its folded line
// still shows the next step) and remembers its own open / folded.
let DIRECTOR_OPEN_MEASURE = false;
function directorGuide(eid, where) {
  const onMeasure = where === "measure";
  const panel = directorPanel(eid);
  panel.classList.remove("card", "section");
  const box = el("details", { class: "card section director-guide", id: "director-guide",
                              open: onMeasure ? DIRECTOR_OPEN_MEASURE : DIRECTOR_OPEN },
    el("summary", {}, el("strong", {}, "🧭 Director"), el("span", { class: "muted", id: "director-guide-next" }, " — next step")),
    panel);
  box.addEventListener("toggle", () => { if (onMeasure) DIRECTOR_OPEN_MEASURE = box.open; else DIRECTOR_OPEN = box.open; });
  // The folded line shows the next step itself, so it guides even when folded.
  new MutationObserver(() => {
    const say = panel.querySelector("#director-say");
    const line = box.querySelector("#director-guide-next");
    if (line) line.textContent = say ? " — " + say.textContent : " — next step";
  }).observe(panel, { childList: true, subtree: true });
  return box;
}

// "Which trades does this project need?" (2026-11-14, David): tick one or more; they're all priced and sent in one
// quote. Construction trades first, then services. value() is the ticked module ids in list order.
let TRADE_LIST = null;
function tradePicker(prefix, selected) {
  const chosen = new Set(selected || []);
  const box = el("div", { class: "trade-pick", id: prefix + "-trades", role: "group", "aria-label": "Trades in this quote" },
    el("p", { class: "muted" }, "Loading the trades…"));
  const fill = mods => {
    const group = (label, list) => list.length ? el("fieldset", { class: "trade-group" }, el("legend", {}, label),
      list.map(m => el("label", { class: "trade-opt" },
        el("input", { type: "checkbox", value: m.id, "data-trade": m.id, checked: chosen.has(m.id) }), " " + m.name))) : null;
    box.replaceChildren(group("Construction trades", mods.filter(m => m.category === "construction")),
                        group("Services", mods.filter(m => m.category !== "construction")));
  };
  (async () => {
    try {
      if (!TRADE_LIST) {
        const r = await api("GET", "/modules?all=1");
        TRADE_LIST = r.modules.filter(m => m.id !== "custom").map(m => ({ id: m.id, name: m.name, category: m.category, off: !!m.off }));
      }
      // A trade switched off in AI-Prowler's Estimator tab isn't offered, unless this quote already has it (2026-11-17).
      fill(TRADE_LIST.filter(m => !m.off || chosen.has(m.id)));
    } catch (e) { if (e.status !== 401) box.replaceChildren(errorBox(e)); }
  })();
  return { node: box, value: () => [...box.querySelectorAll("input[data-trade]:checked")].map(i => i.value) };
}

// The project page's Trades tile counts the trades in the quote (picked or priced), not only the
// priced ones, and refreshes every time the Director panel reloads, e.g. after "Save the trades".
// 2026-12-29 (the owner changed the highlights and "the director did not sense that"): the pictures say another size than the price. Price it again, or
// keep the price; until one is pressed, nothing is approved or sent from here.
function sizesChangedBox(px, eid) {
  const msg = el("div", { id: "sizes-message", role: "status" });
  const go1 = el("button", { class: "primary", type: "button", id: "sizes-reprice" }, "🔄 Price it again with the new size…");
  go1.addEventListener("click", () => askThen(msg, go1, "/estimates/" + eid + "/reprice-pictures", { rev: px.rev },
    r => "Priced again: " + money(r.before_cents) + " → " + money(r.total_cents) + ". Check it and approve it.", "sizes", "Pricing it again…"));
  const keep = el("button", { class: "button", type: "button", id: "sizes-keep", title: "The price stays. You're asked again only if the highlights change again." }, "Keep the price as it is");
  keep.addEventListener("click", async () => {
    keep.disabled = true;
    try { await api("POST", "/estimates/" + eid + "/keep-price", {}); toast("The price stays as it is"); route(); }
    catch (e) { keep.disabled = false; if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
  });
  return el("div", { class: "note warn", id: "sizes-changed" }, el("p", { id: "director-say" }, el("strong", {}, px.say)),
    px.reopens ? el("p", { class: "small" }, "It's " + words(px.status) + ": pricing it again takes it back to draft, and you approve it again.") : null,
    el("div", { class: "row" }, go1, keep), msg);
}

function updateTradesTile(ns) {
  const t = document.getElementById("tile-trades");
  if (!t || (!Array.isArray(ns.trades_wanted) && !Array.isArray(ns.trades_priced))) return;
  const priced = ns.trades_priced || [];
  const all = new Set([...(ns.trades_wanted || []), ...priced]);
  t.querySelector(".num").textContent = String(all.size);
  const label = workLabel([...all].map(id => ({ category: (ns.kinds || {})[id] })));
  t.querySelector(".lbl").textContent = label + (all.size && priced.length < all.size ? " (" + priced.length + " priced)" : "");
}

async function loadDirectorPanel(card, eid, notes, last) {
  // last: the answer to the step just taken. The panel is redrawn from a fresh look at the job, which no longer knows
  // that "the estimate is ready" was just stopped by the measurement audit - so that comes from the step's answer.
  const auditStopped = !!(last && last.next_step && last.next_step.audit_blocked);
  let d;
  try { d = await api("POST", "/estimates/" + eid + "/director", {}); }
  catch (e) {
    if (e.status === 401) return;
    card.replaceChildren(el("strong", {}, "🧭 Director"), errorBox(e));
    return;
  }
  if (!d.job) { card.replaceChildren(el("strong", {}, "🧭 Director"), el("p", { class: "muted" }, "This project is finished.")); return; }
  const j = { ...d, after: (n, r) => loadDirectorPanel(card, eid, n, r) };
  const ns = d.next_step || {};
  updateTradesTile(ns);
  const done = d.job.state === "done" || d.job.state === "cancelled";
  const kids = [el("div", { class: "page-head" }, el("strong", {}, "🧭 Director — " + (done ? "finished" : "next step")),
    el("a", { href: "#/jobs/" + d.job.id, id: "director-job-link", class: "small" }, "Job " + d.job.id + " · all steps →"))];
  for (const n of notes || []) kids.push(el("p", { class: "note warn" }, n));
  // The plans were measured again after approval (2026-11-21): that comes first - approve the new counts, then
  // update the prices (which reopens the estimate; the next approval checks only what changed).
  const pc = d.plans_changed, px = !pc && !done ? d.pictures_changed : null, lead = pc || px;
  if (px) kids.push(sizesChangedBox(px, eid));
  window.dispatchEvent(new CustomEvent("estimator:sizes", { detail: { eid, px } }));          // the pictures' card says it too
  const msgPc = el("div", { id: "director-plans-message" });
  if (pc) {
    const box = el("div", { class: "note warn", id: "director-plans-changed" });
    if (pc.waiting) {
      box.append(el("p", { id: "director-say" }, el("strong", {}, "The plans were measured again: approve the " + pc.waiting +
        " new measurement(s) first. ")), el("a", { class: "button", href: "#/takeoffs/" + eid, id: "director-plans-approve" },
        "📏 Approve them in Measure"));
    } else {
      const upd = el("button", { class: "primary", type: "button", id: "director-plans-update" }, "🔄 Update from the plans…");
      upd.addEventListener("click", () => askThen(msgPc, upd, "/estimates/" + eid + "/update-from-plans", { rev: pc.rev },
        r => "Updated from the plans — approve the estimate again (only what changed)", "director-update"));
      box.append(el("p", { id: "director-say" }, el("strong", {}, "The approved measurements changed (" + pc.trades.join(", ") +
        "). Update the prices: the estimate goes back to draft, then you approve it again and a new quote is made.")),
        el("div", { class: "row" }, upd));
    }
    kids.push(box, msgPc);
  }
  // 2026-12-16 (Vicki): the prices changed after the Tax collection review - say how to change and re-check
  if (d.tax_review_outdated && !done) kids.push(el("div", { class: "note warn", id: "director-tax-outdated" },
    el("strong", {}, "Something changed? "),
    "The tax review is older than this estimate's prices. To change the job, press ✏️ Edit, change the answers, then Price it " +
    "(the sales tax is looked up again). Then ", el("a", { href: "#/estimates/" + eid, id: "director-tax-open" }, "🧮 open the estimate"),
    " and press Run the review again in the Tax collection review."));
  if (ns.say && !lead) kids.push(el("p", { id: "director-say" }, el("strong", {}, sayFor(ns))));
  else if (ns.say && pc) kids.push(el("p", { class: "muted small" }, "After that: " + sayFor(ns)));
  if (!done && !lead && noticesOf(ns).length) {                      // U6: the warnings under the one-line next step
    kids.push(el("div", { id: "director-notices" }, noticesOf(ns).map(n => noticeEl(n, null))));
  }
  // 2026-12-02 (David): an older version points to the one that replaced it
  if (ns.newer_estimate_id) kids.push(el("p", {}, el("a", { href: "#/projects/" + ns.newer_estimate_id,
    id: "director-newer-link" }, "Open the newer version (project #" + ns.newer_estimate_id + ") →")));
  if (ns.why && !px) kids.push(el("p", { class: "muted small", id: "director-why" }, "Why: " + ns.why + "."));
    if (ns.error) kids.push(el("p", { class: "error" }, "The last step didn't work (" + idWords(ns.error) + ")."));
  // A step that's done on this page (?go=...) jumps there even when the link is the page's own address already.
  const goLink = (link, text, attrs, target) => {
    const a = el("a", { href: link, ...(attrs || {}) }, text);
    a.addEventListener("click", ev => {
      if (target && !link.includes("?")) { ev.preventDefault(); estimatorShow(link, target); return; }       // "?go=" and "?audit=" find their own place
      const go = new URLSearchParams(link.split("?")[1] || "").get("go");
      if (go && link.split("?")[0] === location.hash.split("?")[0] && projectGo(go)) {
        ev.preventDefault();
        if (location.hash !== link) history.replaceState(null, "", link);
      }
    });
    return a;
  };
  // 2026-11-29 (David): a step with more than one way to do it (no plans yet: upload them, ✨ AI design, or type the
  // measurements trade by trade) shows one button per way, each going straight to its page.
  const choiceRow = (list, id) => el("div", { class: "row director-choices", ...(id ? { id } : {}) },
    ...list.map(c => goLink(c.link, c.label, { class: "button" })));
  if (Array.isArray(ns.choices) && ns.choices.length && !lead) kids.push(choiceRow(ns.choices, "director-choices"));
  const now = !done && !lead && ns.next_key && !(ns.choices && ns.choices.length) ? (ns.todo || []).find(t => t.key === ns.next_key && !t.done) : null;
  if (now && now.link) {                                       // how the next step is done, in Lexi's words, and straight to its button
    if (now.how) kids.push(el("p", { class: "muted small", id: "director-how" }, now.how));
    kids.push(el("p", {}, goLink(now.link, "👉 Show me", { class: "button", id: "director-show-me" }, now.target)));
  }
  if (Array.isArray(ns.todo) && ns.todo.length) {
    kids.push(el("ul", { class: "checklist", id: "director-todo" }, ns.todo.map(t => el("li", { "data-key": t.key, class: t.done ? "done" : "" },
      (t.done ? "✅ " : "⬜ ") , t.link && !t.done ? goLink(t.link, t.text, null, t.target) : t.text,
      !t.done && Array.isArray(t.choices) && t.choices.length && !(ns.choices && ns.choices.length) ? choiceRow(t.choices) : null))));
  }
  const msg = el("div", { id: "director-message", role: "status" });
  if (!done && ns.stage === "build") {
    // The trades in this quote (2026-11-14): asked first when none are picked; changeable any time after.
    const have = (ns.trades_wanted && ns.trades_wanted.length) ? ns.trades_wanted : (ns.trades_priced || []);
    const picker = tradePicker("director", have);
    const saveTrades = el("button", { class: ns.pick_trades ? "primary" : "button", type: "button", id: "director-trades-save" },
      ns.pick_trades ? "Use these" : "Save");
    saveTrades.addEventListener("click", async () => {
      const t = picker.value();
      if (!t.length) { msg.replaceChildren(el("p", { class: "error" }, "Tick at least one trade or service.")); return; }
      askThen(msg, saveTrades, "/estimates/" + eid + "/work", { trades: t }, () => "Saved what this quote is for", "director-work");
    });
    const tradeBox = el("div", { class: "card section", id: "director-trades" },
      el("strong", {}, ns.pick_trades ? "Which trades or services does this project need?" : "Trades and services in this quote"),
      el("p", { class: "muted small" }, "Tick everything you're quoting. Each is priced on its own and they go out together in one quote."),
      picker.node, el("div", { class: "row" }, saveTrades));
    if (ns.pick_trades) kids.push(tradeBox);
    else kids.push(el("details", { id: "director-trades-edit" }, el("summary", {}, "✏️ Change the trades or services"), tradeBox));
    if (ns.needs_customer) {
      const name = el("input", { id: "director-cust-name", maxlength: 200, placeholder: "Customer name", "aria-label": "Customer name" });
      const email = el("input", { id: "director-cust-email", type: "email", maxlength: 200, placeholder: "customer@example.com",
                                  "aria-label": "Customer email" });
      const save = el("button", { class: "button", type: "button", id: "director-cust-save" }, "Save the customer");
      save.addEventListener("click", () => {
        const c = { name: name.value.trim(), email: email.value.trim() };
        if (!c.name && !c.email) { msg.replaceChildren(el("p", { class: "error" }, "Enter a name or an email.")); return; }
        step(j, { customer: c }, msg);
      });
      kids.push(el("div", { class: "row", id: "director-customer" }, el("label", {}, "Customer", name), el("label", {}, "Email", email), save));
    }
    const ready = el("button", { class: "primary", type: "button", id: "director-ready", disabled: !ns.ready_ok || !!px,
                                 title: ns.ready_ok ? null : "Price something on the estimate first" },
      "✓ The estimate is ready — check it and get it approved");
    ready.addEventListener("click", () => step(j, { ready: true }, msg));
    const row = el("div", { class: "row" }, ready);
    // 2026-11-20 (David): the Director runs the measurement audit - any time from here, and as the last check when
    // the estimate is said to be ready (it stops on counts priced twice or out of step with the drawing).
    const au = ns.audit || {};
    if (au.can_run) {
      row.append(el("a", { class: "button", id: "director-audit", href: au.link,
        title: "Find counts priced twice, old counts and counts the drawing disagrees with — and fix them in one click" },
        "🧹 Audit & clean up" + (au.problems ? " (" + au.problems + ")" : "")));
    }
    if ((ns.audit_blocked || auditStopped) && au.problems) {
      const anyway = el("button", { class: "button", type: "button", id: "director-skip-audit",
        title: "Move on without fixing what the audit found (it's noted on the job)" }, "Move on anyway");
      anyway.addEventListener("click", () => step(j, { ready: true, skip_audit: true }, msg));
      row.append(anyway);
    }
    kids.push(row);
  } else if (!done) {
    if (!px) kids.push(...nextControls(j, ns, msg));
  } else {                                  // finished (lost, expired, or won and made a job): still changeable (2026-12-01)
    const ch = changeButton(j, msg);
    if (ch) kids.push(el("div", { class: "row", id: "director-after" }, ch));
  }
  if (d.bid && d.can_open_bids) kids.push(el("p", {}, el("a", { href: "#/bids/" + d.bid.id, id: "director-open-bid" },
    "Quote " + d.bid.number + " · " + words(d.bid.status) + " · " + money(d.bid.total_cents))));
  kids.push(msg);
  card.replaceChildren(...kids);
  projectGo();                    // a "?go=trades" or "?go=customer" link lands here once the panel is drawn
}

// ------------------------------------------------------------------ Bids (Sprint 4)
const BID_STATUSES = ["draft", "sent", "viewed", "won", "lost", "expired", "void"];

async function renderBids(main, screen) {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const status = BID_STATUSES.includes(q.get("status")) ? q.get("status") : "";
  const list = await api("GET", "/bids" + (status ? "?status=" + status : ""));
  const pick = el("select", { id: "bids-status", "aria-label": "Status" }, el("option", { value: "" }, "All quotes"),
    BID_STATUSES.map(s => el("option", { value: s, selected: s === status }, words(s))));
  pick.addEventListener("change", () => { location.hash = "#/bids" + (pick.value ? "?status=" + pick.value : ""); });
  const parts = [el("div", { class: "page-head" }, el("h2", {}, screen.label), helpLink("bids")),
    el("p", { class: "muted" }, "Quotes made from estimates. Open one to see it as the customer will, send it, mark the answer, or make it a job."),
    el("div", { class: "row filters" }, el("label", {}, "Status", pick))];
  if (!list.bids.length) {
    parts.push(el("div", { class: "card empty", id: "bids-empty" }, "No quotes yet — price a job (⚡ Quick estimate), approve it, and the quote is made for you."));
  } else {
    parts.push(el("table", { class: "list clickable", id: "bids" },
      el("thead", {}, el("tr", {}, el("th", {}, "Quote"), el("th", {}, "Customer"), el("th", {}, "Status"), el("th", {}, "Total"),
        el("th", {}, "Valid until"))),
      el("tbody", {}, list.bids.map(b => el("tr", { "data-id": b.id, onclick: () => go("#/bids/" + b.id) },
        el("td", {}, el("a", { href: "#/bids/" + b.id }, b.number), b.version > 1 ? " (v" + b.version + ")" : ""),
        el("td", {}, (b.customer && (b.customer.name || b.customer.email)) || "—"),
        el("td", {}, el("span", { class: "status" }, words(b.status)), b.job_id ? " → " + b.job_id : b.status === "won" ? " · not a job yet" : ""),
        el("td", { class: "money" }, money(b.total_cents)),
        el("td", {}, b.valid_until || ""))))));
  }
  main.replaceChildren(...parts);
}

async function renderBid(main, id) {
  const b = await api("GET", "/bids/" + id);
  const msg = el("div", { id: "bid-message", role: "status" });
  const parts = [el("p", {}, b.estimate_id ? el("a", { href: "#/projects/" + b.estimate_id }, "← Project home") : el("a", { href: "#/bids" }, "← Bids")),
    el("div", { class: "page-head" }, el("h2", {}, "Quote " + b.number), helpLink("bids")),
    el("p", { class: "muted" }, words(b.status) + " · " + money(b.total_cents) + " · valid until " + (b.valid_until || "—") +
      (b.sent_to ? " · sent to " + b.sent_to + " " + when(b.sent_at) : "") + (b.job_id ? " · job " + b.job_id : ""))];
  const fileUrl = API + "/bids/" + b.id + "/file?kind=";
  if (!APP_TOKEN) {
    // The quote as the customer sees it: its own HTML, in a sandboxed frame (no scripts, nothing from outside).
    parts.push(el("iframe", { class: "bid-frame", id: "bid-frame", title: "Quote " + b.number, sandbox: "", src: fileUrl + "html" }),
      el("p", {}, el("a", { href: fileUrl + "html", target: "_blank", rel: "noopener" }, "Open in a new tab"),
        b.has_pdf ? " · " : null, b.has_pdf ? el("a", { href: fileUrl + "pdf", id: "bid-pdf" }, "Download the PDF") : null));
  } else {
    // Inside the Jobs app the sign-in is a Bearer token, which a frame or a plain link can't send: show the text
    // copy, and fetch the PDF with the token.
    parts.push(el("pre", { class: "bid-text card section", id: "bid-text-main" }, b.text || ""));
    if (b.has_pdf) {
      const dl = el("button", { class: "button", type: "button", id: "bid-pdf" }, "Download the PDF");
      dl.addEventListener("click", async () => {
        try {
          const r = await fetch(fileUrl + "pdf", { headers: { Authorization: "Bearer " + APP_TOKEN } });
          if (!r.ok) throw new Error("the PDF couldn't be downloaded (" + r.status + ")");
          const url = URL.createObjectURL(await r.blob());
          const a = el("a", { href: url, download: b.number + ".pdf" });
          document.body.append(a); a.click(); a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 10000);
        } catch (e) { msg.replaceChildren(errorBox(e)); }
      });
      parts.push(el("p", {}, dl));
    }
  }
  const acts = [];
  if (b.status === "draft" && b.estimate_id) parts.push(quotePictures(b.estimate_id, () => { const f = $("bid-frame"); if (f) f.src = fileUrl + "html&v=" + Date.now(); }));
  if (b.pictures_changed) parts.push(sizesChangedBox(b.pictures_changed, b.estimate_id));
  if (b.status === "void") acts.push(el("p", {}, "This quote is void: it can't be sent or accepted."),
    b.estimate_id ? el("p", {}, el("a", { class: "button", href: "#/projects/" + b.estimate_id, id: "bid-void-next" }, "🧭 Go to the project to change it or make a new quote")) : null);
  if (["draft", "sent", "viewed"].includes(b.status)) {
    const to = el("input", { type: "email", id: "bid-to", value: (b.customer && b.customer.email) || b.sent_to || "",
                             placeholder: "customer@example.com", "aria-label": "Customer email" });
    const note = el("input", { id: "bid-note", maxlength: 500, placeholder: "Short message (optional)", "aria-label": "Message" });
    const send = el("button", { class: "primary", type: "button", id: "bid-send" }, b.status === "draft" ? "📨 Send…" : "📨 Send again…");
    send.addEventListener("click", async () => { if (JP.saving) await JP.saving; askThen(msg, send, "/bids/" + b.id + "/send", { to: to.value.trim() || null, message: note.value.trim() || null },
      r => "Sent " + b.number + " to " + r.sent_to + ((r.warnings || []).length ? " — " + r.warnings[0] : "")); });
    acts.push(el("div", { class: "row" }, el("label", {}, "Send to", to), el("label", {}, "Message", note), send));
  }
  if (["sent", "viewed"].includes(b.status)) {
    acts.push(el("div", { class: "row", id: "bid-outcome" },
      statusButton(b, "won", "👍 Won", msg), statusButton(b, "lost", "Lost", msg), statusButton(b, "viewed", "Customer viewed it", msg)));
  }
  if (["draft", "sent", "viewed"].includes(b.status)) acts.push(el("div", { class: "row" }, statusButton(b, "void", "Void this quote", msg)));
  if (["sent", "viewed", "won"].includes(b.status) && !b.job_id) {
    const date = el("input", { type: "date", id: "bid-service-date", "aria-label": "Service date" });
    // 2026-11-14: the button asks who the customer is first - an existing AI-Prowler customer or a new one.
    const conv = el("button", { class: "primary", type: "button", id: "bid-convert" }, "Make it a job in AI-Prowler…");
    conv.addEventListener("click", () => bidMakeJob(b, false, date.value));
    if (b.status === "won") acts.push(notAJobYet(b));
    acts.push(el("div", { class: "row" }, el("label", {}, "Service date (optional)", date), conv));
  }
  parts.push(el("div", { class: "card section", id: "bid-actions" }, acts.length ? acts : el("p", { class: "muted" }, "Nothing more to do on this quote.")), msg);
  parts.push(el("details", { class: "card section" }, el("summary", {}, "Plain-text copy"), el("pre", { class: "bid-text" }, b.text || "")));
  main.replaceChildren(...parts);
}

function bidMakeJob(b, ask, date) {
  makeJob({ p: "bid", bid: b, ask, date, prefill: b.customer || {}, call: body => api("POST", "/bids/" + b.id + "/convert", body),
    done: r => {
      toast(r.already_converted ? "Already a job: " + r.job_id
        : "Created " + Object.entries(r.created || {}).filter(([, v]) => v).map(([k, v]) => k.replace(/_/g, " ") + " " + v).join(", ")
          + ((r.warnings || []).length ? ". " + r.warnings.join(" ") : ""));              // 2026-11-15: no address / no crew
      route();
    } });
}

function statusButton(b, status, label, msg) {
  const btn = el("button", { class: status === "won" ? "primary" : "button", type: "button", id: "bid-" + status }, label);
  // 2026-12-05 (human-style step 5, Q1): "Lost" and "Void this quote" sat beside Won and Send and took one click, with
  // no way back from the page - they ask first now, saying what happens.
  const ASK = { lost: "Mark " + b.number + " lost? It stays on record for the win / loss report and can't be sent again.",
                void: "Void " + b.number + "? The customer can't accept it any more and it can't be sent again." };
  btn.addEventListener("click", async () => {
    if (ASK[status] && !btn.dataset.sure) {
      const yes = el("button", { class: "primary", type: "button", id: "bid-" + status + "-yes" }, "Yes, " + label.toLowerCase());
      const no = el("button", { class: "button", type: "button", id: "bid-" + status + "-no" }, "Cancel");
      msg.replaceChildren(el("div", { class: "confirm", id: "bid-" + status + "-box" }, el("p", {}, el("strong", {}, ASK[status])),
        el("div", { class: "row" }, yes, no)));
      no.addEventListener("click", () => msg.replaceChildren());
      yes.addEventListener("click", () => { btn.dataset.sure = "1"; msg.replaceChildren(); btn.click(); });
      yes.focus();
      return;
    }
    btn.disabled = true;
    try {
      await api("POST", "/bids/" + b.id + "/status", { status });
      toast(b.number + " marked " + words(status));
      await route();
      if (status === "won" && !b.job_id) bidMakeJob({ ...b, status }, true);
    } catch (e) { if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
    finally { btn.disabled = false; }
  });
  return btn;
}

// Ask the server's yes/no question (needs_confirmation), then repeat the call with confirm=true.
async function askThen(msg, btn, path, body, doneText, prefix, workingText) {
  const p = prefix || "bid";                             // ids for the page's tests: bid-confirm, plan-confirm, ...
  btn.disabled = true;
  state.busy = true;
  msg.replaceChildren();
  try {
    const r = await api("POST", path, body);
    if (!r.needs_confirmation) { state.busy = false; toast(doneText(r)); route(); return; }
    const yes = el("button", { class: "primary", type: "button", id: p + "-confirm" }, "Yes");
    const no = el("button", { class: "button", type: "button", id: p + "-cancel" }, "Cancel");
    msg.replaceChildren(el("div", { class: "confirm", id: p + "-confirm-box" }, el("p", {}, el("strong", {}, r.question)), el("div", { class: "row" }, yes, no)));
    yes.focus();
    no.addEventListener("click", () => { state.busy = false; msg.replaceChildren(el("p", { class: "muted" }, "Cancelled — nothing changed.")); });
    yes.addEventListener("click", async () => {
      yes.disabled = no.disabled = true;
      // 2026-12-11 (David): after Yes, show that it's working - some answers take a while (AI calls), and a page that
      // just sits there looks stuck.
      const box = $(p + "-confirm-box");
      if (box) box.append(el("div", { class: "bp-running", id: p + "-working" }, el("span", { class: "plan-spin" }),
        " " + (workingText || "Working on it…")));
      try {
        const done = await api("POST", path, { ...body, confirm: true });
        state.busy = false;
        toast(doneText(done));
        route();
      } catch (e) { state.busy = false; if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
    });
  } catch (e) {
    state.busy = false;
    if (e.status !== 401) msg.replaceChildren(errorBox(e));
  } finally { btn.disabled = false; }
}

// ------------------------------------------------------------------ Help: how-to guides (Sprint 4, first guides)
async function renderHelp(main, screen) {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const text = (q.get("q") || "").slice(0, 200), forScreen = q.get("screen") || "";
  const r = await api("GET", "/help/guides?" + new URLSearchParams({ q: text, screen: forScreen }));
  const find = el("input", { type: "search", id: "help-find", value: text, placeholder: "e.g. how do I send a quote?", "aria-label": "Search the guides" });
  const form = el("form", { class: "row filters" }, el("label", {}, "Search", find), el("button", { class: "button", type: "submit" }, "Search"));
  form.addEventListener("submit", ev => { ev.preventDefault(); location.hash = "#/help?" + new URLSearchParams({ q: find.value.trim() }); });
  const parts = [el("h2", {}, screen.label), el("p", { class: "muted" }, "Step-by-step guides. You can also ask your AI — e.g. \"how do I send a quote?\""), form];
  if (forScreen) {
      // The screen's own menu label, not its id: the label is what the left menu shows.
      const forLabel = (state.me.menu.find(s => s.id === forScreen) || {}).label || words(forScreen);
      parts.push(el("p", {}, "Guides for the " + forLabel + " screen · ", el("a", { href: "#/help" }, "all guides")));
    }
  parts.push(r.guides.length
    ? el("ul", { class: "guides", id: "help-list" }, r.guides.map(g => el("li", {}, el("a", { href: "#/help/" + g.id }, g.title),
        g.steps ? el("span", { class: "muted small" }, " · " + g.steps + " steps") : null)))
    : el("div", { class: "card empty" }, "No guide matches that yet. Try fewer words, or ask your AI."));
  if (typeof TOUR_IDS !== "undefined" && typeof tourReplayBtn === "function") {
    // Sprint 18: replay any guided tour. 2026-11-21, David: tours only run when asked, so there's nothing to track -
    // no done / skipped any more.
    parts.push(el("h3", {}, "Guided tours"));
    parts.push(el("p", { class: "muted" }, "A short walkthrough of each screen, pointing at the real controls. "
      + "They only start when you ask: run any of them here, or click 🎓 Show me this screen on the screen itself."));
    parts.push(el("ul", { class: "guides", id: "help-tours" }, TOUR_IDS.map(id =>
      el("li", {}, TOUR_BY_ID[id] ? TOUR_BY_ID[id].title : id,
        " ", tourReplayBtn(id),
        // 2026-11-21: a page tour needs that page open (a particular project, sheet, estimate…)
        typeof TOUR_OPEN_FIRST !== "undefined" && TOUR_OPEN_FIRST[id] && !TOUR_HOME[id]
          ? el("span", { class: "muted small" }, " open " + TOUR_OPEN_FIRST[id] + " first") : null))));
  }
  main.replaceChildren(...parts);
}

async function renderGuide(main, id) {
  const g = (await api("GET", "/help/guides/" + encodeURIComponent(id))).guide;
  main.replaceChildren(el("p", {}, el("a", { href: "#/help" }, "← All guides")), el("h2", {}, g.title),
    el("div", { class: "card section guide", id: "guide" }, markdown(g.text)));
}

// A tiny Markdown reader for the guides: headings, numbered steps, bullets, paragraphs, **bold** and `code`.
// Everything goes in as text nodes, so a guide can never inject HTML.
function markdown(text) {
  const out = [];
  let list = null, kind = "";
  const inline = s => s.split(/(\*\*[^*]+\*\*|`[^`]+`)/).filter(Boolean).map(p =>
    p.startsWith("**") ? el("strong", {}, p.slice(2, -2)) : p.startsWith("`") ? el("code", {}, p.slice(1, -1)) : p);
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    const num = line.match(/^\d+\.\s+(.*)$/), bullet = line.match(/^[-*]\s+(.*)$/), head = line.match(/^(#{2,4})\s+(.*)$/);
    if (num || bullet) {
      const want = num ? "ol" : "ul";
      if (!list || kind !== want) { list = el(want, {}); kind = want; out.push(list); }
      list.append(el("li", {}, inline((num || bullet)[1])));
      continue;
    }
    list = null;
    if (!line) continue;
    if (head) out.push(el(head[1].length === 2 ? "h3" : "h4", {}, head[2]));
    else out.push(el("p", {}, inline(line)));
  }
  return out;
}

// ------------------------------------------------------------------ Company assemblies (takeoff parity F5, 2026-12-03)
// The company's own priced recipes beside the trades' built-in ones, and starter kits to copy. Opened from the Price
// Book. Saving checks the assembly like a trade module and prices it with the default answers before it asks.
async function renderAssemblies(main, key) {
  if (key) return renderAssembly(main, key);
  const r = await api("GET", "/assemblies");
  const msg = el("div", { id: "asm-message", role: "status" });
  const parts = [el("p", {}, el("a", { href: "#/price_book" }, "← Price Book")),
    el("div", { class: "page-head" }, el("h2", {}, "🧩 Company assemblies"), helpLink("price_book")),
    el("p", { class: "muted" }, "Your own priced recipes — a deck, an AC pad, a bathroom floor. Each line comes from your price book with a quantity " +
      "worked out from the answers. Add one from a project (🧩 Add an assembly), the Quick estimate's list, or when the Director offers it. " +
      "You can also ask the AI: \"draft an assembly for a 10x12 composite deck\".")];
  if (r.can_save) {
    const make = el("button", { class: "primary", type: "button", id: "asm-new" }, "＋ New assembly…");
    make.addEventListener("click", () => assemblyEditor(main, null, {
      name: "", module_id: null, description: "",
      inputs: [{ label: "Length", type: "number", unit: "ft", default: 10, min: 1 }],
      components: [{ price_key: "", quantity: "length" }], options: [] }));
    parts.push(el("div", { class: "row" }, make));
  }
  parts.push(msg, el("h3", {}, "Yours"));
  parts.push(r.company.length ? el("table", { class: "list clickable", id: "asm-list" },
    el("thead", {}, el("tr", {}, el("th", {}, "Assembly"), el("th", {}, "Trade"), el("th", {}, "Inputs"), el("th", {}, "Lines"),
      el("th", {}, "Options"), el("th", {}, "Version"), el("th", {}, "Saved"))),
    el("tbody", {}, r.company.map(a => el("tr", { "data-key": a.key, onclick: () => go("#/assemblies/" + encodeURIComponent(a.key)) },
      el("td", {}, el("a", { href: "#/assemblies/" + encodeURIComponent(a.key) }, a.name)),
      el("td", {}, a.module_id ? words(a.module_id) : "—"), el("td", {}, a.inputs), el("td", {}, a.components),
      el("td", {}, a.options.join(", ") || "—"), el("td", {}, "v" + a.version), el("td", {}, when(a.saved_at) + " · " + a.saved_by)))))
    : el("div", { class: "card empty", id: "asm-empty" }, "None yet — copy a starter kit below or make a new one."));
  parts.push(el("h3", {}, "Starter kits"), el("p", { class: "muted small" }, "Ready-made for common jobs. Copy one to make it yours, then change it to fit how you work."));
  parts.push(el("table", { class: "list", id: "asm-starters" },
    el("thead", {}, el("tr", {}, el("th", {}, "Starter"), el("th", {}, "Trade"), el("th", {}, "What it is"), el("th", {}, ""))),
    el("tbody", {}, r.starters.map(s => {
      const look = el("a", { class: "button small", href: "#/assemblies/" + encodeURIComponent("starter:" + s.key) }, "Look");
      const copy = el("button", { class: "button small", type: "button", "data-copy": s.key, disabled: !r.can_save }, s.copied ? "Copy again…" : "Copy…");
      copy.addEventListener("click", () => askThen(msg, copy, "/assemblies/save", { from_starter: s.key },
        x => "Copied — " + x.name + " is yours now (v" + x.version + ")", "asm"));
      return el("tr", { "data-starter": s.key }, el("td", {}, s.name + (s.copied ? " ✓" : "")), el("td", {}, words(s.module_id || "")),
        el("td", { class: "muted small" }, s.description || ""), el("td", {}, look, " ", copy));
    }))));
  parts.push(el("h3", {}, "Built into the trades"), el("p", { class: "muted small" },
    "Each trade is an assembly too (its questions and lines). They're priced from the Quick estimate and the estimate page: ",
    r.built_in.map(b => b.name).join(", ") + "."));
  main.replaceChildren(...parts);
}

function assemblyTables(a) {
  const inputs = el("table", { class: "list", id: "asm-inputs" },
    el("thead", {}, el("tr", {}, el("th", {}, "Input"), el("th", {}, "Type"), el("th", {}, "Default"), el("th", {}, "Filled from"))),
    el("tbody", {}, a.inputs.map(i => el("tr", {}, el("td", {}, i.label + " (" + i.id + ")"),
      el("td", {}, i.type + (i.unit ? ", " + i.unit : "") + (i.choices ? ": " + i.choices.map(c => c.label).join(" / ") : "")),
      el("td", {}, String(i.default)), el("td", {}, i.from_measurement ? "takeoff: " + i.from_measurement : "—")))));
  const comps = el("table", { class: "list", id: "asm-components" },
    el("thead", {}, el("tr", {}, el("th", {}, "Line"), el("th", {}, "Price book"), el("th", {}, "Quantity"), el("th", {}, "Waste"), el("th", {}, "Only when"))),
    el("tbody", {}, a.components.map(c => el("tr", {}, el("td", {}, c.description), el("td", {}, el("code", {}, c.price_key)),
      el("td", {}, el("code", {}, c.quantity), " " + c.unit), el("td", {}, Math.round(parseFloat(c.waste) * 100) + "%"),
      el("td", {}, c.when ? el("code", {}, c.when) : "—")))));
  const prev = (a.preview || []);
  const preview = el("table", { class: "list", id: "asm-preview" },
    el("thead", {}, el("tr", {}, el("th", {}, "With the default answers"), el("th", {}, "Quantity"), el("th", { class: "money" }, "Cost"))),
    el("tbody", {}, prev.map(l => el("tr", {}, el("td", {}, l.description + (l.sample_price ? " (sample price)" : "")),
      el("td", {}, l.quantity + " " + l.unit), el("td", { class: "money" }, money(l.cost_cents))))),
    el("tfoot", {}, el("tr", {}, el("td", {}, el("strong", {}, "Total before markup")), el("td", {}),
      el("td", { class: "money" }, el("strong", {}, money(prev.reduce((s, l) => s + l.cost_cents, 0)))))));
  return [el("h3", {}, "Inputs"), inputs, el("h3", {}, "Lines"), comps,
    a.options && a.options.length ? el("p", {}, el("strong", {}, "Options: "), a.options.map(o => o.label).join(" · ")) : null,
    el("h3", {}, "Priced"), preview];
}

async function renderAssembly(main, key) {
  const a = await api("GET", "/assemblies/" + encodeURIComponent(key));
  const msg = el("div", { id: "asm-message", role: "status" });
  const canSave = state.me && ["owner", "manager", "staff"].includes(state.me.role);
  const parts = [el("p", {}, el("a", { href: "#/assemblies" }, "← Company assemblies")),
    el("div", { class: "page-head" }, el("h2", {}, (a.starter ? "Starter: " : "") + a.name), helpLink("price_book")),
    el("p", { class: "muted" }, (a.module_id ? words(a.module_id) + " · " : "") + (a.description || "") +
      (a.version ? " · version " + a.version + (a.status === "archived" ? " (archived)" : "") : ""))];
  if (a.problem) parts.push(el("p", { class: "note warn", id: "asm-problem" }, "It can't be priced right now: " + a.problem));
  if (a.warnings && a.warnings.length) parts.push(el("p", { class: "note warn" }, a.warnings.join(" · ")));
  if (canSave) {
    const row = el("div", { class: "row", id: "asm-actions" });
    if (a.starter) {
      const copy = el("button", { class: "primary", type: "button", id: "asm-copy" }, "Copy to my assemblies…");
      copy.addEventListener("click", () => askThen(msg, copy, "/assemblies/save", { from_starter: key.replace("starter:", "") },
        x => "Copied — " + x.name + " is yours now", "asm"));
      row.append(copy);
    } else {
      const edit = el("button", { class: "primary", type: "button", id: "asm-edit" }, "Edit…");
      edit.addEventListener("click", () => assemblyEditor(main, key, a));
      const arch = el("button", { class: "button", type: "button", id: "asm-archive" }, a.status === "archived" ? "Bring back…" : "Archive…");
      arch.addEventListener("click", () => askThen(msg, arch, "/assemblies/save",
        a.status === "archived" ? { key } : { key, archive: true }, () => a.status === "archived" ? "Brought back" : "Archived", "asm"));
      row.append(edit, arch);
    }
    parts.push(row);
  }
  parts.push(msg, ...assemblyTables(a).filter(Boolean));
  if (a.versions && a.versions.length > 1) parts.push(el("h3", {}, "Versions"), el("ul", { id: "asm-versions" },
    a.versions.map(v => el("li", {}, "v" + v.version + " — " + when(v.saved_at) + " by " + v.saved_by + (v.status === "archived" ? " (archived)" : "")))));
  main.replaceChildren(...parts);
}

// The editor: the assembly as text (JSON), checked by the server exactly like a trade module before it asks to save.
function assemblyEditor(main, key, a) {
  const spec = { name: a.name || "", module_id: a.module_id || null, description: a.description || "",
    inputs: a.inputs || [], components: (a.components || []).map(c => {
      const o = { id: c.id, price_key: c.price_key, quantity: c.quantity };
      if (c.description) o.description = c.description;
      if (c.waste && c.waste !== "0") o.waste = c.waste;
      if (c.when) o.when = c.when;
      return o;
    }), options: a.options || [] };
  assemblyForm(main, key, a, spec);
}

// 2026-12-05 (A2, human-style step 5): the assembly as a form - what it asks (a table) and the lines it makes (a table,
// each line a price book item picked by name, its quantity built with the input buttons) - instead of JSON text. The
// text is still there under "Advanced" (options, and anything the form doesn't show).
const ASM_TYPES = [["number", "Number"], ["integer", "Whole number"], ["boolean", "Yes / no"], ["choice", "Choice"]];

function asmSlug(text, taken) {
  let s = String(text || "").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 30) || "input";
  if (!/^[a-z]/.test(s)) s = "x_" + s;
  let k = s, n = 2;
  while (taken.has(k)) k = s + "_" + n++;
  taken.add(k);
  return k;
}

async function assemblyForm(main, key, a, spec) {
  let book = [], mods = [];
  try { book = ((await api("GET", "/price-book")).prices || []).slice().sort((x, y) => String(x.description).localeCompare(String(y.description))); } catch (e) { book = []; }
  try { mods = ((await api("GET", "/modules")).modules || []).slice().sort((x, y) => x.name.localeCompare(y.name)); } catch (e) { mods = []; }
  const msg = el("div", { id: "asm-message", role: "status" });
  const name = el("input", { id: "asm-name", maxlength: 120, value: spec.name, "aria-label": "Name" });
  const trade = el("select", { id: "asm-trade", "aria-label": "Trade" }, el("option", { value: "" }, "— no trade —"),
    mods.map(m => el("option", { value: m.id, selected: m.id === spec.module_id }, m.name)));
  const desc = el("input", { id: "asm-desc", maxlength: 300, value: spec.description, "aria-label": "Description", class: "wide" });

  // What it asks
  let measured = [];                                 // the trade's measured questions an input can be filled from
  const loadMeasured = async () => {
    measured = [];
    if (!trade.value) return;
    try {
      const qs = (await api("GET", "/modules/" + encodeURIComponent(trade.value) + "/questions")).questions || [];
      measured = qs.filter(q => q.type === "number" && q.unit).map(q => ({ value: trade.value + "." + q.id, label: q.label + " (" + q.unit + ")" }));
    } catch (e) { measured = []; }
  };
  const inBody = el("tbody", {});
  const inRow = i => {
    const f = (n, node) => { node.dataset.f = n; return node; };
    const type = f("type", el("select", { "aria-label": "Kind" }, ASM_TYPES.map(([v, l]) => el("option", { value: v, selected: v === (i.type || "number") }, l))));
    const choices = f("choices", el("input", { maxlength: 300, placeholder: "e.g. Broom, Stamped, Exposed", "aria-label": "Choices",
      value: (i.choices || []).map(c => c.label).join(", ") }));
    const dflt = f("default", el("input", { maxlength: 40, "aria-label": "Default",
      value: i.type === "choice" ? ((i.choices || []).find(c => c.value === i.default) || {}).label || ""
        : i.type === "boolean" ? (i.default ? "yes" : "no") : (i.default ?? "") }));
    const unit = f("unit", el("input", { maxlength: 12, value: i.unit || "", "aria-label": "Unit", placeholder: "sqft, lf, ea…" }));
    const meas = f("measured", el("select", { "aria-label": "Fill from the takeoff" }));
    const fillMeas = () => {
      const opts = [el("option", { value: "" }, "— typed —"), ...measured.map(o => el("option", { value: o.value }, o.label))];
      if (i.from_measurement && !measured.some(o => o.value === i.from_measurement)) opts.push(el("option", { value: i.from_measurement }, words(i.from_measurement)));
      meas.replaceChildren(...opts);
      meas.value = i.from_measurement || "";
    };
    fillMeas();
    meas._refill = () => { i.from_measurement = meas.value || i.from_measurement; fillMeas(); };
    const label = f("label", el("input", { maxlength: 80, value: i.label || "", "aria-label": "Question", placeholder: "e.g. Deck length" }));
    const del = el("button", { class: "button small", type: "button", title: "Remove this input", "aria-label": "Remove" }, "✕");
    const row = el("tr", { "data-in-row": i.id || "" }, el("td", {}, label), el("td", {}, type), el("td", {}, unit),
      el("td", {}, dflt), el("td", {}, choices), el("td", {}, meas), el("td", {}, del));
    row._orig = i;
    const showFor = () => { choices.hidden = type.value !== "choice"; unit.hidden = meas.hidden = type.value !== "number"; };
    type.addEventListener("change", showFor);
    label.addEventListener("change", chips);
    del.addEventListener("click", () => { row.remove(); chips(); });
    showFor();
    return row;
  };
  const addIn = el("button", { class: "button small", type: "button", id: "asm-in-add" }, "＋ Add a question");
  addIn.addEventListener("click", () => { inBody.append(inRow({ type: "number", default: 1 })); chips(); });

  // The lines it makes
  const chipBox = el("div", { class: "row", id: "asm-chips" });
  let lastFormula = null;
  const lnBody = el("tbody", {});
  const lnRow = c => {
    const f = (n, node) => { node.dataset.f = n; node.addEventListener("focus", () => { if (n === "quantity" || n === "when") lastFormula = node; }); return node; };
    const opts = [el("option", { value: "" }, "— pick a price book item —"), ...book.map(p => el("option", { value: p.price_key, selected: p.price_key === c.price_key },
      p.description + " — per " + p.unit + (p.sample ? " (sample price)" : "")))];
    if (c.price_key && !book.some(p => p.price_key === c.price_key)) opts.push(el("option", { value: c.price_key, selected: true }, words(c.price_key)));
    const item = f("price_key", el("select", { "aria-label": "Price book item" }, opts));
    const qty = f("quantity", el("input", { maxlength: 300, value: c.quantity || "", "aria-label": "Quantity", placeholder: "e.g. length × width", class: "formula" }));
    const waste = f("waste", el("input", { maxlength: 6, inputmode: "decimal", "aria-label": "Waste percent",
      value: c.waste ? String(Math.round(parseFloat(c.waste) * 1000) / 10) : "" , placeholder: "0" }));
    const when = f("when", el("input", { maxlength: 200, value: c.when || "", "aria-label": "Only when", placeholder: "always", class: "formula" }));
    const del = el("button", { class: "button small", type: "button", title: "Remove this line", "aria-label": "Remove" }, "✕");
    const row = el("tr", { "data-line-row": c.id || "" }, el("td", {}, item), el("td", {}, qty), el("td", {}, waste, " %"), el("td", {}, when), el("td", {}, del));
    row._orig = c;
    del.addEventListener("click", () => row.remove());
    return row;
  };
  const addLn = el("button", { class: "button small", type: "button", id: "asm-line-add" }, "＋ Add a line");
  addLn.addEventListener("click", () => { const r = lnRow({}); lnBody.append(r); r.querySelector("select").focus(); });

  // The input buttons: click one to put it in the quantity (or "only when") box you were last in.
  function chips() {
    const ins = [...inBody.querySelectorAll("tr")];
    const taken = new Set();
    for (const r of ins) if (r._orig.id && !r._auto) taken.add(r._orig.id);
    const btns = ins.map(r => {
      // a question added here gets its name from its label (and follows it while the label changes)
      if (r._auto || !r._orig.id) {
        const was = r._orig.id;
        r._auto = true;
        r._orig.id = asmSlug(r.querySelector("[data-f=label]").value, taken);
        if (was && was !== r._orig.id) {                // the quantities that used the old name follow the new one
          const rx = new RegExp("\\b" + was + "\\b", "g");
          lnBody.querySelectorAll("[data-f=quantity], [data-f=when]").forEach(b => { b.value = b.value.replace(rx, r._orig.id); });
        }
      }
      r.dataset.inRow = r._orig.id;
      const b = el("button", { class: "button small chip", type: "button", "data-insert": r._orig.id,
        title: "Put " + (r.querySelector("[data-f=label]").value || r._orig.id) + " in the quantity box" }, r._orig.id);
      b.addEventListener("click", () => {
        const box = lastFormula || lnBody.querySelector("[data-f=quantity]");
        if (!box) return;
        const s = box.selectionStart ?? box.value.length, e2 = box.selectionEnd ?? s;
        const ins2 = (s > 0 && !/[\s(]$/.test(box.value.slice(0, s)) ? " " : "") + r._orig.id;
        box.value = box.value.slice(0, s) + ins2 + box.value.slice(e2);
        box.focus();
      });
      return b;
    });
    const ops = ["+", "−", "×", "÷", "(", ")"].map(o => {
      const b = el("button", { class: "button small", type: "button", "data-insert-op": o }, o);
      b.addEventListener("click", () => {
        const box = lastFormula || lnBody.querySelector("[data-f=quantity]");
        if (!box) return;
        box.value = (box.value + " " + ({ "−": "-", "×": "*", "÷": "/" }[o] || o) + " ").replace(/\s+/g, " ");
        box.focus();
      });
      return b;
    });
    chipBox.replaceChildren(el("span", { class: "muted small" }, "Use in a quantity: "), ...btns, el("span", { class: "muted small" }, " "), ...ops);
  }

  // Advanced: the whole assembly as text (options, and anything the form doesn't cover)
  const text = el("textarea", { id: "asm-json", rows: 20, spellcheck: "false", "aria-label": "Assembly as text", class: "code-box" });
  let textEdited = false;
  text.addEventListener("input", () => { textEdited = true; });
  const adv = el("details", { class: "card section", id: "asm-advanced" },
    el("summary", {}, "Advanced: edit as text (good / better / best options, formulas)"),
    el("p", { class: "muted small" }, "Quantities can use + − × ÷, min, max, ceil, floor, round, ceil_to(x, step), sqrt and 'a if b else c'. " +
      "A choice counts as its position (1, 2, 3…) in a formula. If you change the text here, the text is what's saved."), text);
  adv.addEventListener("toggle", () => { if (adv.open && !textEdited) text.value = JSON.stringify(gather(), null, 2); });

  function gather() {
    chips();                                         // gives new inputs their ids
    const inputs = [...inBody.querySelectorAll("tr")].map(r => {
      const g = n => r.querySelector("[data-f=" + n + "]");
      const o = { ...r._orig, label: g("label").value.trim(), type: g("type").value };
      delete o.from_measurement; delete o.unit; delete o.choices;
      const d = g("default").value.trim();
      if (o.type === "number" || o.type === "integer") {
        o.default = d === "" ? 0 : Number(d);
        if (o.type === "number" && g("unit").value.trim()) o.unit = g("unit").value.trim();
        if (o.type === "number" && g("measured").value) o.from_measurement = g("measured").value;
      } else if (o.type === "boolean") {
        o.default = /^(yes|true|1|y)$/i.test(d);
        delete o.min; delete o.max;
      } else {
        const old = r._orig.choices || [];
        const taken = new Set(old.map(c => c.value));
        let top = Math.max(0, ...old.map(c => Number(c.factor) || 0));
        o.choices = g("choices").value.split(",").map(s => s.trim()).filter(Boolean).map(lbl => {
          const was = old.find(c => c.label.toLowerCase() === lbl.toLowerCase());
          return was ? { ...was, label: lbl } : { value: asmSlug(lbl, taken), label: lbl, factor: ++top };
        });
        const pick = o.choices.find(c => c.label.toLowerCase() === d.toLowerCase()) || o.choices[0];
        o.default = pick ? pick.value : "";
        delete o.min; delete o.max;
      }
      return o;
    });
    const taken = new Set();
    const components = [...lnBody.querySelectorAll("tr")].map(r => {
      const g = n => r.querySelector("[data-f=" + n + "]");
      const o = { id: r._orig.id || null, price_key: g("price_key").value, quantity: g("quantity").value.trim()
        .replace(/×/g, "*").replace(/÷/g, "/").replace(/−/g, "-") };
      const item = book.find(p => p.price_key === o.price_key);
      if (!o.id) o.id = asmSlug(item ? item.description : o.price_key || "line", taken); else taken.add(o.id);
      if (r._orig.description) o.description = r._orig.description;
      const w = parseFloat(g("waste").value);
      if (w > 0) o.waste = String(Math.round(w * 10) / 1000);
      if (g("when").value.trim()) o.when = g("when").value.trim();
      return o;
    });
    return { name: name.value.trim(), module_id: trade.value || null, description: desc.value.trim(), inputs, components,
             options: spec.options || [] };
  }

  for (const i of spec.inputs) inBody.append(inRow(i));
  for (const c of spec.components) lnBody.append(lnRow(c));
  if (!spec.components.length) lnBody.append(lnRow({}));
  trade.addEventListener("change", async () => { await loadMeasured(); inBody.querySelectorAll("[data-f=measured]").forEach(s => s._refill()); });
  await loadMeasured();
  inBody.querySelectorAll("[data-f=measured]").forEach(s => s._refill());

  const save = el("button", { class: "primary", type: "button", id: "asm-save" }, "Check and save…");
  const back = el("a", { class: "button", href: key ? "#/assemblies/" + encodeURIComponent(key) : "#/assemblies" }, "Cancel");
  main.replaceChildren(el("p", {}, el("a", { href: "#/assemblies" }, "← Company assemblies")),
    el("h2", {}, key ? "Edit: " + a.name : "New assembly"),
    el("p", { class: "muted" }, "An assembly asks a few questions and makes priced lines from your price book. " +
      "Saving checks it, prices it with the defaults and asks first; it becomes a new version (estimates that used the old one keep their lines)."),
    el("div", { class: "card section" }, el("div", { class: "row" }, el("label", {}, "Name ", name), el("label", {}, "Trade ", trade)),
      el("label", {}, "What it is ", desc)),
    el("h3", {}, "What it asks"),
    el("table", { class: "list", id: "asm-inputs-edit" },
      el("thead", {}, el("tr", {}, ...["Question", "Kind", "Unit", "Default", "Choices", "Fill from the takeoff", ""].map(h => el("th", {}, h)))), inBody),
    el("div", { class: "row" }, addIn),
    el("h3", {}, "The lines it makes"), chipBox,
    el("table", { class: "list", id: "asm-lines-edit" },
      el("thead", {}, el("tr", {}, ...["Price book item", "Quantity", "Waste", "Only when", ""].map(h => el("th", {}, h)))), lnBody),
    el("div", { class: "row" }, addLn),
    adv, el("div", { class: "row" }, save, back), msg);
  chips();
  save.addEventListener("click", () => {
    let body;
    if (adv.open && textEdited) {
      try { body = JSON.parse(text.value); } catch (e) { msg.replaceChildren(el("p", { class: "error" }, "The text isn't valid: " + e.message)); return; }
    } else body = gather();
    askThen(msg, save, "/assemblies/save", { assembly: body, key: key || null },
      x => "Saved " + x.name + " v" + x.version, "asm");
  });
  name.focus();
}

function renderComing(main, screen) {
  main.replaceChildren(el("div", { class: "coming-page" },
    el("h2", {}, screen.icon + " " + screen.label),
    el("p", {}, "This screen is coming in Sprint " + screen.sprint + "."),
    el("p", { class: "muted" }, "Until then you can do the same things by asking your AI (Claude, Grok or Muse) — it uses these Estimator tools:"),
    el("ul", {}, screen.tools.map(t => el("li", {}, el("code", {}, t))))));
}

// ------------------------------------------------------------------ Working together (2026-12-04, takeoff parity F9)
// Presence: the sheet page says who else is on which sheet, from a heartbeat every 20 s while it's open.
function startPresence(estimateId, sheetId) {
  clearInterval(state.presenceTimer);
  // 2026-12-05 (human-style step 5, C1): the first beat ran before the sheet page was drawn, found no presence line,
  // and stopped the timer for good - so nobody was ever shown on a sheet. Now only leaving the sheet stops it; the first
  // beat waits for the page.
  const beat = async () => {
    if (state.page !== "sheet" || String(state.pageArg) !== String(sheetId)) { clearInterval(state.presenceTimer); return; }
    const line = $("presence-line");
    if (!line) { setTimeout(beat, 300); return; }                     // the page is still being drawn
    try {
      const r = await api("POST", "/estimates/" + estimateId + "/presence", { sheet_id: sheetId });
      line.textContent = r.text ? "👥 " + r.text : "";
    } catch (e) { /* presence is a nicety: never an error on the page */ }
  };
  setTimeout(beat, 300);
  state.presenceTimer = setInterval(beat, 20000);
}

// Comments pinned to a spot on a sheet: 📍 then click the drawing; anyone who can see the plans can add one.
function sheetComments(sheetId, stage) {
  const card = el("section", { class: "card section", id: "sheet-comments" }, el("h3", {}, "💬 Comments"));
  const list = el("ul", { class: "plain", id: "comment-list" });
  const text = el("textarea", { id: "comment-text", rows: "2", maxlength: "1000", placeholder: "What should someone look at here?" });
  const spot = el("span", { class: "muted small", id: "comment-spot" }, "No spot picked - the comment goes on the whole sheet.");
  let pick = null, picking = false;
  const pinBtn = el("button", { class: "button", type: "button", id: "comment-pin" }, "📍 Pick a spot…");
  const add = el("button", { class: "button primary", type: "button", id: "comment-add" }, "Add comment");
  const msg = el("div", { role: "status" });
  const pins = [];
  const draw = async () => {
    try {
      const r = await api("GET", "/sheets/" + sheetId + "/comments");
      pins.splice(0).forEach(p => p.remove());
      list.replaceChildren(...(r.comments.length ? r.comments.map((c, i) => {
        if (stage && c.x != null && c.y != null) {
          const pin = el("span", { class: "comment-pin", title: c.text, "data-comment": c.id }, String(i + 1));
          pin.style.left = (c.x * 100) + "%"; pin.style.top = (c.y * 100) + "%";
          stage.append(pin); pins.push(pin);
        }
        const done = el("button", { class: "button small", type: "button", "data-resolve": c.id }, "✓ Resolve");
        done.addEventListener("click", async () => {
          try { await api("POST", "/comments/" + c.id + "/resolve", {}); draw(); } catch (e) { msg.replaceChildren(errorBox(e)); }
        });
        return el("li", {}, el("b", {}, (i + 1) + ". "), c.text,
          el("span", { class: "muted small" }, " — " + (c.author_name || c.author) + ", " + when(c.created_at)), r.can_resolve ? done : "");
      }) : [el("li", { class: "muted" }, "No open comments.")]));
    } catch (e) { list.replaceChildren(errorBox(e)); }
  };
  if (stage) {
    pinBtn.addEventListener("click", () => {
      picking = !picking;
      stage.classList.toggle("picking", picking);
      pinBtn.textContent = picking ? "Click the drawing…" : "📍 Pick a spot…";
    });
    stage.addEventListener("click", ev => {
      if (!picking) return;
      const box = stage.getBoundingClientRect();
      pick = { x: Math.min(1, Math.max(0, (ev.clientX - box.left) / box.width)),
               y: Math.min(1, Math.max(0, (ev.clientY - box.top) / box.height)) };
      picking = false; stage.classList.remove("picking"); pinBtn.textContent = "📍 Pick a spot…";
      spot.textContent = "Spot picked (" + Math.round(pick.x * 100) + "% across, " + Math.round(pick.y * 100) + "% down).";
      ev.stopPropagation();
    }, true);
  }
  add.addEventListener("click", async () => {
    if (!text.value.trim()) { msg.replaceChildren(errorBox(new Error("Write the comment first."))); return; }
    try {
      await api("POST", "/sheets/" + sheetId + "/comments", Object.assign({ text: text.value.trim() }, pick || {}));
      text.value = ""; pick = null; spot.textContent = "No spot picked - the comment goes on the whole sheet.";
      msg.replaceChildren(); draw();
    } catch (e) { msg.replaceChildren(errorBox(e)); }
  });
  card.append(list, text, el("div", { class: "row" }, stage ? pinBtn : "", add, spot), msg);
  draw();
  state.redrawComments = () => { if ($("sheet-comments") === card) draw(); };   // a comment someone else adds shows live
  return card;
}

// The change feed and "What changed since I left?" (the AI writes it when the Reviewer agent is on).
function changeFeedCard(estimateId) {
  const box = el("details", { class: "card section", id: "change-feed" }, el("summary", {}, "🔔 Changes by the team"));
  const out = el("div", { id: "change-summary" });
  const list = el("ul", { class: "plain", id: "change-list" });
  const ask = el("button", { class: "button", type: "button", id: "since-i-left" }, "What changed since I left?");
  ask.addEventListener("click", async () => {
    ask.disabled = true;
    out.replaceChildren(el("p", { class: "muted" }, "Reading the changes…"));
    try {
      const r = await api("POST", "/estimates/" + estimateId + "/changes/since-i-left", {});
      out.replaceChildren(el("p", {}, r.summary),
        el("p", { class: "muted small" }, r.by === "ai" ? "Summary by the AI from the change list." :
          "Summary by the app" + (r.ai_why_not && r.count ? " (" + r.ai_why_not + ")" : "") + "."));
    } catch (e) { out.replaceChildren(errorBox(e)); }
    ask.disabled = false;
  });
  box.addEventListener("toggle", async () => {
    if (!box.open || box.dataset.loaded) return;
    box.dataset.loaded = "1";
    try {
      const r = await api("GET", "/estimates/" + estimateId + "/changes?limit=50");
      list.replaceChildren(...(r.items.length ? r.items.slice().reverse().map(i => el("li", {}, when(i.at) + " — " + i.text))
        : [el("li", { class: "muted" }, "No changes yet.")]));
    } catch (e) { list.replaceChildren(errorBox(e)); }
  });
  box.append(el("div", { class: "row" }, ask), out, list);
  return box;
}

// ------------------------------------------------------------------ 📐 Estimate from the plans (2026-12-11)
// David: "I have a multi trade estimate, and I am confused how to run the individual estimates and how to see what
// uploaded images are used and counted for the estimation. We need buttons ... to run estimates using the plans."
// One card per trade the project quotes, in order: 1 the sheets it uses (switch each on or off), 2 measure (the
// wall-and-room model and/or the AI on one sheet), 3 approve what is waiting, 4 price it from the approved measurements.
// Route: #/plan-estimate/<estimate id>   ?module=<trade> opens that trade's card.
const PE_STEP = { sheets: "1 · Pick its sheets", measure: "2 · Measure it", approve: "3 · Approve what's waiting",
                  price: "4 · Price it", done: "✅ Priced from the plans" };

function peMoney(cents) {
  if (cents === null || cents === undefined) return "";
  return "$" + (cents / 100).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

async function renderPlanEstimate(main, eid) {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const want = q.get("module");
  const head = [el("p", {}, el("a", { href: "#/projects/" + eid }, "← Project page"), " · ",
      el("a", { href: "#/takeoffs/" + eid }, "📏 Measure"), " · ", el("a", { href: "#/quantities/" + eid }, "📐 Plan quantities"),
      " · ", el("a", { href: "#/estimates/" + eid }, "🧮 Estimate")),
    el("div", { class: "page-head" }, el("h2", {}, "📐 Estimate from the plans"), helpLink("takeoffs"))];
  let r;
  try {
    r = await api("GET", "/estimates/" + eid + "/plan-trades");
  } catch (e) {
    main.replaceChildren(...head, errorBox(e));
    return;
  }
  const msg = el("div", { id: "pe-message", role: "status" });
  const parts = [...head, el("p", { class: "muted" }, r.title + " · each trade in four steps: pick the sheets it uses, measure it from them, "
    + "approve the measurements, then price it. Nothing is priced until you approve.")];
  if (!r.sheets) {
    parts.push(el("div", { class: "card empty", id: "pe-no-plans" }, "This project has no read plans yet. Upload them on the ",
      el("a", { href: "#/projects/" + eid }, "project page"), " - then each trade can be measured from them here."));
    main.replaceChildren(...parts);
    return;
  }
  if (!r.ai.on || !r.ai.ready) {
    parts.push(el("p", { class: "note warn", id: "pe-ai-off" }, "🤖 AI measuring is " + (r.ai.on ? "on but not ready: " + r.ai.why_not : "off") +
      ", so the 🤖 buttons can't run. Turn it on in AI-Prowler's 🏗 Estimator tab → 🤖 AI agents and budget (AI measuring → Suggest). "
      + "The 🏠 wall-and-room model works without it."));
  }
  const m = r.model || {};
  parts.push(el("p", { class: "small muted", id: "pe-model" }, "🏠 The wall-and-room model has " + (m.rooms || 0) + " room(s)" +
    (m.used && m.used.length ? " from " + m.used.length + " sheet(s)" : "") + (m.rooms ? "" : " - give each floor plan a scale so it can find rooms") + "."));
  const priceAll = el("button", { class: "button", type: "button", id: "pe-price-all" }, "💲 Price every trade from its approved measurements…");
  priceAll.addEventListener("click", () => askThen(msg, priceAll, "/estimates/" + eid + "/update-from-plans", { rev: r.rev },
    () => { setTimeout(route, 1200); return "Priced from the approved measurements."; }, "pe-all"));
  if (r.trades.some(t => t.measurements.approved)) parts.push(el("div", { class: "row" }, priceAll));
  parts.push(msg);
  parts.push(el("div", { class: "tiles", id: "pe-summary" }, r.trades.map(t => el("a", { class: "tile", href: "#/plan-estimate/" + eid + "?module=" + t.module_id },
    el("strong", {}, t.name), el("span", { class: "small" }, PE_STEP[t.next] || t.next)))));
  for (const t of r.trades) parts.push(peTradeCard(r, t, eid));
  main.replaceChildren(...parts);
  if (want) { const c = document.getElementById("pe-trade-" + want); if (c) c.scrollIntoView({ block: "start" }); }
}

function peTradeCard(r, t, eid) {
  const msg = el("div", { class: "pe-msg", "data-msg": t.module_id, role: "status" });
  const ms = t.measurements;
  const reload = () => { setTimeout(route, 1000); };
  // ---- 1 · the sheets it uses
  const rows = t.sheets.map(s => {
    const tick = el("input", { type: "checkbox", checked: s.on, "aria-label": "Use " + (s.sheet_no || "page " + s.page_no) + " for " + t.name });
    tick.addEventListener("change", async () => {
      tick.disabled = true;
      try { await api("POST", "/sheets/" + s.id + "/trade-active", { module_id: t.module_id, active: tick.checked }); route(); }
      catch (e) { tick.disabled = false; tick.checked = !tick.checked; if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
    });
    const scale = s.all_nts ? el("span", { class: "muted small" }, "not to scale")
      : s.needs_scale ? el("a", { class: "chip warn", href: "#/sheets/" + s.id, title: "No view on this sheet has a scale: nothing on it can be measured" }, "⚠️ needs a scale")
      : el("span", { class: "small" }, "✅ " + s.measurable_views + " view(s) scaled");
    const used = [s.on && s.ai_rank ? (s.ai_rank === 1 ? "🤖 the AI reads this first" : "🤖 AI #" + s.ai_rank) : null,
      s.model_uses ? "🏠 wall-and-room model" : null].filter(Boolean);
    const run = s.last_run ? (s.last_run.status === "running" ? "⏳ AI measuring…" : s.last_run.status === "failed"
      ? "❌ last AI run failed" : "🤖 last run: " + s.last_run.measurements + " measured") : "";
    const meas = (s.measured.approved ? s.measured.approved + " approved" : "") + (s.measured.proposed ? (s.measured.approved ? " · " : "") + s.measured.proposed + " waiting" : "");
    let go = null;
    if (t.can_ai && s.on && r.ai.on && r.ai.ready && !s.all_nts) {
      go = el("button", { class: "button small", type: "button", "data-ai-sheet": s.id }, "🤖 AI measure this sheet");
      go.addEventListener("click", () => peRunAi(eid, t, s, go, msg));
    }
    return el("tr", { class: s.on ? "" : "muted", "data-sheet": s.id },
      el("td", {}, tick), el("td", {}, el("a", { href: "#/sheets/" + s.id }, (s.sheet_no || "Page " + s.page_no) + (s.title ? " — " + s.title : "")),
        el("div", { class: "small muted" }, s.file)),
      el("td", {}, scale), el("td", { class: "small" }, used.join(" · ") || (s.on ? "" : "off for " + t.name)),
      el("td", { class: "small" }, meas, run ? el("div", {}, run) : null), el("td", {}, go));
  });
  const sheets = el("table", { class: "list", "data-sheets": t.module_id },
    el("thead", {}, el("tr", {}, el("th", {}, "Use"), el("th", {}, "Sheet"), el("th", {}, "Scale"), el("th", {}, "Read by"),
      el("th", {}, "Measured here"), el("th", {}, ""))), el("tbody", {}, rows));
  // ---- 2 · measure
  const measure = [];
  if (t.can_model) {
    const b = el("button", { class: t.next === "measure" ? "primary" : "button", type: "button", "data-model": t.module_id },
      "🏠 Measure " + t.name + " from the wall-and-room model…");
    b.addEventListener("click", () => askThen(msg, b, "/estimates/" + eid + "/plan-trades/" + t.module_id + "/from-model", {},
      x => { reload(); return (x.measurements || []).length + " measurement(s) proposed - approve them below."; }, "pe-model-" + t.module_id,
      "Working out " + t.name + " from the rooms and walls…"));
    measure.push(el("p", {}, b, el("span", { class: "small muted" }, " One number per question, from every floor plan the model uses (🏠 in the list above). No AI cost.")));
  }
  if (t.can_ai) {
    const first = t.sheets.find(s => s.on && s.ai_rank === 1);
    if (!(r.ai.on && r.ai.ready)) measure.push(el("p", { class: "small muted" }, "🤖 AI measuring is off - see the note at the top."));
    else if (first) {
      const b = el("button", { class: !t.can_model && t.next === "measure" ? "primary" : "button", type: "button", "data-ai": t.module_id },
        "🤖 AI measure " + t.name + " on " + (first.sheet_no || "page " + first.page_no) + "…");
      b.addEventListener("click", () => peRunAi(eid, t, first, b, msg));
      measure.push(el("p", {}, b, el("span", { class: "small muted" }, " The AI reads one sheet per run (1-3 minutes, uses AI budget). Another sheet: its 🤖 button in the list above.")));
    } else measure.push(el("p", { class: "small note warn" }, "No sheet is switched on for " + t.name + " - tick the sheets it uses above."));
  }
  if (!t.can_ai && !t.can_model) measure.push(el("p", { class: "small muted" }, "Measure it by hand on ", el("a", { href: "#/takeoffs/" + eid }, "📏 Measure"), "."));
  // ---- 3 · approve
  const approve = [];
  if (ms.proposed) {
    const b = el("button", { class: t.next === "approve" ? "primary" : "button", type: "button", "data-approve": t.module_id }, "✅ Approve the " + ms.proposed + " waiting…");
    b.addEventListener("click", () => askThen(msg, b, "/measurements/approve", { measurement_ids: ms.waiting_ids },
      () => { reload(); return "Approved - now price " + t.name + "."; }, "pe-approve-" + t.module_id));
    approve.push(el("ul", { class: "small" }, ms.waiting.map(w => el("li", {}, (w.label || "measurement") + ": " + w.qty + " " + w.unit,
        w.sheet_id ? el("a", { href: "#/takeoffs/" + eid + "?m=" + w.id, class: "muted" }, " · see it") : el("span", { class: "muted" }, " · 🏠 model")))),
      el("p", {}, b, " ", el("a", { class: "button", href: "#/takeoffs/" + eid }, "📏 Check them in Measure first")));
  } else approve.push(el("p", { class: "small muted" }, ms.approved ? ms.approved + " approved" + (ms.suggested ? " · " + ms.suggested + " with a suggested change (accept it in Measure)" : "") : "Nothing measured yet."));
  // ---- 4 · price
  const price = [];
  if (t.priced) price.push(el("p", {}, "On the estimate: " + (t.priced.subtotal_cents !== undefined ? peMoney(t.priced.subtotal_cents) + ", " : "") + t.priced.lines + " line(s).", " ",
    el("a", { href: "#/estimates/" + eid }, "🧮 Open the estimate")));
  if (t.can_price) {
    const b = el("button", { class: t.next === "price" ? "primary" : "button", type: "button", "data-price": t.module_id },
      "💲 Price " + t.name + " from the approved measurements…");
    b.addEventListener("click", () => askThen(msg, b, "/estimates/" + eid + "/use-measurements", { module_id: t.module_id, rev: r.rev },
      () => { reload(); return t.name + " priced from the plans."; }, "pe-price-" + t.module_id));
    price.push(el("p", {}, b));
  } else if (!t.priced) price.push(el("p", { class: "small muted" }, "Approve measurements first."));
  const step = (n, title, body, now) => el("div", { class: "pe-step" + (now ? " now" : ""), "data-step": n }, el("h4", {}, title), ...body);
  return el("div", { class: "card section", id: "pe-trade-" + t.module_id, "data-trade": t.module_id },
    el("h3", {}, t.name, " ", el("span", { class: "chip" + (t.next === "done" ? " ok" : "") }, PE_STEP[t.next] || t.next), t.running ? el("span", { class: "chip" }, "⏳ AI measuring") : null),
    step("sheets", "1 · Sheets " + t.name + " uses (" + t.sheets_on + " of " + t.sheets.length + " on)", [sheets], t.next === "sheets"),
    step("measure", "2 · Measure", measure, t.next === "measure"),
    step("approve", "3 · Approve", approve, t.next === "approve"),
    step("price", "4 · Price", price, t.next === "price"), msg);
}

// 🤖 AI measure one sheet for a trade: start the run (asks nothing - it only proposes), then watch it until it's done.
async function peRunAi(eid, t, s, btn, msg) {
  btn.disabled = true;
  const line = el("div", { class: "bp-running" }, el("span", { class: "plan-spin" }), " Starting the AI on " + (s.sheet_no || "page " + s.page_no) + "…");
  msg.replaceChildren(line);
  let run;
  try {
    run = await api("POST", "/auto-run", { estimate_id: eid, module_id: t.module_id, sheet_id: s.id });
  } catch (e) { btn.disabled = false; if (e.status !== 401) msg.replaceChildren(errorBox(e)); return; }
  if (run.status === "failed") { btn.disabled = false; msg.replaceChildren(el("p", { class: "error" }, run.error || "The AI couldn't start.")); return; }
  const id = run.run_id;
  for (let i = 0; i < 200; i++) {                                   // up to ~10 minutes
    await new Promise(ok => setTimeout(ok, 3000));
    if (!document.body.contains(msg)) return;                      // the page changed
    let x;
    try { x = await api("GET", "/auto-run/" + id); } catch (e) { continue; }
    const rr = x.run || x;
    if (rr.status === "running") { line.replaceChildren(el("span", { class: "plan-spin" }), " 🤖 " + t.name + " on " + (s.sheet_no || "page " + s.page_no) + ": " + (rr.step || "working") + "…"); continue; }
    btn.disabled = false;
    if (rr.status === "failed") { msg.replaceChildren(el("p", { class: "error" }, "The AI run failed: " + (rr.error || "no reason given"))); return; }
    msg.replaceChildren(el("p", { class: "ok" }, "Done: " + (rr.measurement_ids || []).length + " measurement(s) proposed - approve them below."));
    setTimeout(route, 1200);
    return;
  }
}

const SCREENS = { quick: (m) => renderQuick(m, null), jobs: (m) => renderJobs(m, null), dashboard: renderDashboard, projects: renderProjects, plans: renderPlans, price_book: renderPriceBook,
                  bids: renderBids, help: renderHelp };
const PAGES = { project: renderProject, quick: renderQuick, start: renderStart, jobs: renderJobs, job: renderJob, bid: renderBid, guide: renderGuide,
                plan_set: renderPlanSet, sheet: renderSheet, assemblies: renderAssemblies, plan_estimate: renderPlanEstimate };

// ------------------------------------------------------------------ live updates
function setLive(cls, title) { const l = $("live"); l.className = "live " + cls; l.title = title; }

let refreshTimer = null;
function onChange(ev) {
  state.cursor = ev.id;
  if (!/director|job_/.test(ev.action || "")) projectChanged(ev.estimate_id || null);
  if (ev.actor && state.me && ev.actor !== state.me.user_id) {
    toast("Updated by " + ev.actor + (ev.estimate_id ? " (estimate " + ev.estimate_id + ")" : ""));
  }
  // 2026-12-04 F9: a comment added or resolved by anyone shows on the open sheet within a second or two
  if (/^comment_/.test(ev.action || "") && state.page === "sheet" && state.redrawComments) state.redrawComments();
  const listScreen = (!state.page && ["dashboard", "projects", "bids", "jobs"].includes(state.screen)) || state.page === "jobs";
  const thisProject = state.page === "project" && ev.estimate_id === state.pageArg;
  const thisJob = state.page === "job" && ev.estimate_id === state.jobEstimate;   // e.g. approved in chat
  if (!listScreen && !thisProject && !thisJob) return;             // never redraw the quick-estimate form under the user
  if (thisProject && planUpsBusy(state.pageArg)) { planUpsRefresh(state.pageArg); return; }      // files are being added: no redraw
  // One redraw for a burst of changes (e.g. an agent pricing many lines).
  clearTimeout(refreshTimer);
  const scheduledOn = location.hash;
  refreshTimer = setTimeout(() => {
    // 2026-12-05 (human-style step 5): a change seen on the project page, redrawn 0.4 s later, redrew whatever page
    // the person had moved on to - an assembly's "Add these lines?" question on the estimate page vanished under them.
    if (location.hash !== scheduledOn) return;
    if (state.busy) return;                             // an upload is waiting for "Attach"
    const a = document.activeElement;                   // never wipe a form someone is typing in
    if (a && $("main").contains(a) && (a.tagName === "INPUT" || a.tagName === "SELECT")) return;
    if (document.querySelector("form[data-unsaved='1']")) return;   // answers still being saved (2026-12-01)
    if ($("main").querySelector(".confirm")) return;    // a yes/no question is waiting for the person (2026-12-05)
    // 2026-12-23 (David: "I loose the read scale listings"): not under an open drawing or a list being checked; when that's closed
    if (typeof somethingOpen === "function" && somethingOpen()) { state.stale = true; return; }
    route();
  }, 400);
}

function startLive() {
  stopLive();
  // EventSource can't send an Authorization header, so with the Jobs app's token the page polls instead.
  if (window.EventSource && !APP_TOKEN) {
    const es = new EventSource(API + "/events");
    state.es = es;
    es.addEventListener("open", () => setLive("on", "Live updates on"));
    es.addEventListener("change", m => { try { onChange(JSON.parse(m.data)); } catch (e) { /* ignore bad event */ } });
    es.addEventListener("error", () => {
      setLive("retry", "Reconnecting…");
      if (es.readyState === EventSource.CLOSED) { state.es = null; startPolling(); }
    });
  } else {
    startPolling();
  }
}

async function startPolling() {
  setLive("on", "Live updates on (polling)");
  const tick = async () => {
    try {
      const u = await api("GET", "/updates" + (state.cursor === null ? "" : "?since=" + state.cursor));
      if (state.cursor !== null) u.events.forEach(onChange);
      state.cursor = u.cursor;
    } catch (e) { if (e.status === 401) return; setLive("retry", "Reconnecting…"); }
    state.pollTimer = setTimeout(tick, 5000);
  };
  tick();
}

function stopLive() {
  if (state.es) { state.es.close(); state.es = null; }
  clearTimeout(state.pollTimer);
  setLive("off", "Live updates off");
}

// ------------------------------------------------------------------ "a new version is installed" (2026-11-13)
// An open page keeps running the code it loaded, so after an update is installed and AI-Prowler restarted, nothing
// changed until someone reloaded by hand. The server reports a hash of the web app's files (/health -> build); the
// page remembers the one it started with and checks again when it comes back into view, on a screen change (at
// most once a minute) and every 10 minutes. A different build shows a banner: Refresh now, or Later (it comes back
// on the next screen change, like the Jobs app's). Nothing reloads by itself - someone may be mid-edit.
// Inside the Jobs app the Jobs app's own banner covers this (its version includes the Estimator's files).
let webBuild = null, updateWaiting = false, lastUpdateCheck = 0;
async function checkForUpdate(force) {
  if (!force && Date.now() - lastUpdateCheck < 60000) return;
  lastUpdateCheck = Date.now();
  try {
    const r = await fetch(API + "/health", { cache: "no-store", credentials: "same-origin" });
    const b = r.ok ? (await r.json()).build : null;
    if (!b) return;
    if (webBuild === null) webBuild = b;
    else if (b !== webBuild) { updateWaiting = true; showUpdateBanner(); }
  } catch (e) { /* offline or restarting: try again later */ }
}
function showUpdateBanner() {
  if (!updateWaiting || document.getElementById("update-banner")) return;
  const later = el("button", { class: "button", type: "button", id: "update-later" }, "Later");
  const now = el("button", { class: "primary", type: "button", id: "update-refresh", onclick: () => location.reload() }, "🔄 Refresh now");
  const bar = el("div", { class: "update-banner", id: "update-banner", role: "status" },
    el("span", {}, "A newer version of the Estimator is installed."), now, later);
  later.addEventListener("click", () => bar.remove());
  document.body.append(bar);
}
function watchForUpdates() {
  if (EMBEDDED) return;
  checkForUpdate(true);
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") checkForUpdate(true); });
  window.addEventListener("hashchange", () => { showUpdateBanner(); checkForUpdate(false); });
  setInterval(() => checkForUpdate(true), 10 * 60 * 1000);
}

// ------------------------------------------------------------------ boot
async function boot() {
  if (EMBEDDED) document.body.classList.add("embedded");   // inside the Jobs app's Estimates tab
  $("login-form").addEventListener("submit", doLogin);
  $("logout").addEventListener("click", doLogout);
  $("menu-toggle").addEventListener("click", () => $("nav").classList.toggle("open"));
  window.addEventListener("hashchange", route);
  watchForUpdates();
  try {
    const r = await api("GET", "/me");
    start(r.me);
  } catch (e) {
    if (e.status !== 401) {
      document.body.replaceChildren(el("div", { class: "login" }, el("div", { class: "card login-card" },
        el("h1", {}, "🏗 AI-Prowler Estimator"), el("p", { class: "error" }, "Can't reach the Estimator: " + e.message))));
    }
  }
}

document.addEventListener("DOMContentLoaded", boot);
