/* Lexi floating widget (Sprint 1.5, spec 4.6 / LEX-040..043).
 *
 * One shared asset included by the seven AI-Prowler app shells (Jobs,
 * CRM, Service Desk, Estimator, HR Admin, HR Portal, Remote) and by the
 * AI-Prowler window itself (window.html, "desktop_gui"):
 *   <script src="/lexi/widget.js" data-lexi-app="jobs" defer></script>
 *
 * It is a view of the ONE logical Lexi session on the server: same
 * context, mode, avatar state, task, pending confirmation and location
 * as the /lexi/ panel, the desktop GUI card and the phone PWA. It
 * registers its surface, heartbeats, reports location explicitly (app +
 * route/screen + safe record context via window.LexiWidget.reportLocation
 * or record ids in the route query — never DOM scraping), polls sequenced
 * events, and speaks aloud only while it holds the last-active voice
 * lease, so Lexi never double-speaks from two windows.
 *
 * Canned lines play their pre-rendered clip (Lexi's real voice, true
 * lip-sync). Sprint 1.6: one continuous greeting-look stage shared with
 * the panel via /lexi/stage.js — alive idle/listening/thinking loops,
 * crossfades (never the static portrait in voice mode), and dynamic
 * lines lip-sync through the browser viseme rig (timed from text,
 * re-anchored to word-boundary events where available) + captions +
 * curated local/OS voice. Printed mode never speaks/opens the mic.
 * Animation consumes zero AI credits at runtime.
 */
(function () {
  "use strict";
  if (window.__lexiWidgetLoaded) return;
  window.__lexiWidgetLoaded = true;

  var script = document.currentScript;
  /* the Estimator shown inside the Jobs app: Jobs has its own Lexi on top already */
  try {
    if (window.top !== window && window.top.document.querySelector("script[data-lexi-app]")) return;
  } catch (e) {}
  var APP = (script && script.getAttribute("data-lexi-app")) || "jobs";
  var APP_LABELS = { jobs: "Jobs", crm: "CRM", desk: "Service Desk",
    estimator: "Estimator", hr_admin: "HR Admin", hr_portal: "HR Portal",
    remote: "Remote", desktop_gui: "AI-Prowler window" };
  /* The check mark (or "Done") above an iPhone's keyboard only closes the keyboard: no Enter comes, so a typed password just stood there
     (2026-12-29, the owner, in the Jobs app: "it did not auto login with the check"). In a sign-in's password box it now does what Enter does.
     A tap somewhere else on the page is no check mark, and the same password isn't tried twice. */
  (function(){
    var tapAt = 0, tried = "";
    function pass(el){ return !!el && el.tagName === "INPUT" && el.getAttribute("autocomplete") === "current-password"; }
    document.addEventListener("pointerdown", function(){ tapAt = Date.now(); }, true);
    document.addEventListener("keydown", function(e){ if (e.key === "Enter" && pass(e.target)) tried = e.target.value; }, true);
    document.addEventListener("focusout", function(e){
      var el = e.target;
      if (!pass(el) || e.relatedTarget || !/Mobi|Android|iPhone|iPad/i.test(navigator.userAgent) && !(navigator.maxTouchPoints > 1)) return;
      setTimeout(function(){
        if (!el.value || el.value === tried || Date.now() - tapAt < 900 || document.visibilityState !== "visible" || !el.getClientRects().length ||
            document.activeElement && document.activeElement !== document.body) return;
        tried = el.value;
        if (el.form && el.form.requestSubmit) el.form.requestSubmit();
        else el.dispatchEvent(new KeyboardEvent("keydown", {key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true}));
      }, 250);
    }, true);
  })();
  /* In the AI-Prowler window an app opens in the ordinary browser and she stays where she is. */
  var DESK = APP === "desktop_gui";
  /* Beside the AI-Prowler window she runs at 127.0.0.1; the apps open at the address the Small Business tab shows
     (appsAt, from the server: '' = none set up, or no internet just now -> this PC's own). 2026-12-26. */
  var appsAt = "";
  function appUrl(route) {
    return DESK && appsAt && /^(127\.0\.0\.1|localhost)$/.test(location.hostname) &&
      /^\/(jobs|crm|desk|estimator|hr_admin|hr_portal|remote)([\/?#]|$)/.test(route || "") ? appsAt + route : route;
  }
  /* An app this AI-Prowler hasn't got, or that isn't for this person, is never opened: there would only be an error page (2026-12-26). */
  var appsNotHere = {};
  function notHere(route) {
    var m = /^\/(jobs|crm|desk|estimator|hr_admin|hr_portal|remote)([\/?#]|$)/.exec(route || "");
    return m && appsNotHere[m[1]] || "";
  }
  /* Her popup goes along as it is: open stays open, closed stays closed, in every app and in the AI-Prowler window. */
  function withPopup(route) {
    if (!/^\/(jobs|crm|desk|estimator|hr_admin|hr_portal|remote)\/?([?#]|$)/.test(route || "")) return route;
    var cut = route.indexOf("#"), hash = cut < 0 ? "" : route.slice(cut), r = cut < 0 ? route : route.slice(0, cut);
    return r + (r.indexOf("?") < 0 ? "?" : "&") + "lexi_pop=" + (expanded ? 1 : 0) + hash;
  }
  /* A phone's home-screen app has no tabs: another window comes up over it, empty, or as the wrong app (2026-12-29, the owner, from Lexi's icon:
     "I get the Lexi app that opens ... the HR app never opens"). There, and in the window such an app opened, she goes on in the same window; Back
     returns. The address says it, as that window doesn't know who opened it. An ordinary browser tab on a phone keeps a tab for every app. */
  function oneWindow() {
    if (deviceClass() !== "phone") return false;
    try { if (sessionStorage.getItem("lexi_one_window")) return true; } catch (e) {}
    return !!(window.navigator.standalone || (window.matchMedia && window.matchMedia("(display-mode: standalone), (display-mode: fullscreen), (display-mode: minimal-ui)").matches));
  }
  function inThisWindow(route) {
    var cut = route.indexOf("#"), r = cut < 0 ? route : route.slice(0, cut);
    return r + (r.indexOf("?") < 0 ? "?" : "&") + "lexi_one=1" + (cut < 0 ? "" : route.slice(cut));
  }
  function go(route) {
    var why = notHere(route);
    if (why) { showNotice(why); return; }
    backTo(route).then(function (there) {
      if (there) return;
      if (/^\/lexi\//.test(route || "")) { if (!openLexi(route)) offerTab(route); return; }
      if (DESK) { openNew(route); return; }
      if (!appOf(route) || appOf(route) === APP) { keepPopup(); window.location.href = route; return; }
      if (oneWindow()) { keepPopup(); window.location.href = inThisWindow(withPopup(route)); return; }
      if (openTab(route)) return;
      openOnThisPc(route).then(function (ok) { if (!ok) offerTab(route); });
    });
  }
  /* Her own page: on a phone in this same window, as "Open full Lexi" does; on a computer the one tab for her (2026-12-29). */
  function openLexi(route) {
    if (!DESK && deviceClass() === "phone") { keepPopup(); window.location.href = route; return true; }
    var to = DESK && location.hostname === "127.0.0.1" ? "/lexi/?desk=1&tab=" + encodeURIComponent(routeLocation().screen) + "&" + (route.split("?")[1] || "") : route;
    try { return !!window.open(to, DESK ? "_blank" : "lexi_full"); } catch (e) { return false; }
  }
  /* Every app has its own tab, on a PC and on a phone: this page stays as it is (2026-12-28, the owner: "leaving the jobs app still open").
     Tabs that came from one another know each other by name, so an open one is gone back to, as it was left, also where Windows
     can't help (a phone, another PC). false: the browser wouldn't open a tab, too long since the last tap. */
  function openTab(route) {
    if (!appOf(route)) return openLexi(route);
    var app = appOf(route), to = withPopup(route), p = pages(), mine = {}, w = null;
    var known = Object.keys(p).some(function (id) { return p[id].app === app; });
    /* a new tab starts with a copy of what this one keeps: not with the names it goes by at the server */
    try { Object.keys(sessionStorage).forEach(function (k) {
      if (k.indexOf("lexi_surface_") === 0) { mine[k] = sessionStorage.getItem(k); sessionStorage.removeItem(k); } }); } catch (e) {}
    try { w = window.open(known ? "" : to, "ap_" + app); } catch (e) {}
    try { Object.keys(mine).forEach(function (k) { sessionStorage.setItem(k, mine[k]); }); } catch (e) {}
    if (!w) return false;
    if (known) try {
      if (w.location.href === "about:blank") w.location.replace(to);              /* that one can't be reached from here */
      else {
        if (w.LexiWidget && w.LexiWidget.arrive) w.LexiWidget.arrive({ route: route, popup: expanded });
        else if (route !== "/" + app + "/") w.location.href = to;
        w.focus();
      }
    } catch (e) { w.location.href = to; }
    return true;
  }
  /* On the PC AI-Prowler runs on, AI-Prowler opens it when the browser won't. */
  function openOnThisPc(route) {
    var far = deviceClass() === "phone" || !surfaceId;
    try { far = far || !!sessionStorage.getItem("lexi_other_pc"); } catch (e) {}
    if (far) return Promise.resolve(false);
    var was = document.title, mark = document.title = "Lexi " + Math.random().toString(36).slice(2, 12) + "0000";
    function done(ok) { if (document.title === mark) document.title = was; return ok; }
    return api("/lexi-api/desktop", { surface_id: surfaceId, app: appOf(route), route: withPopup(route), mark: mark, open: true,
      host: location.hostname, port: Number(location.port) || 0 }).then(function (r) {
      if (r.error === "elsewhere") try { sessionStorage.setItem("lexi_other_pc", "1"); } catch (e) {}
      return done(!!r.ok);
    }).catch(function () { return done(false); });
  }
  function offerTab(route) {
    var old = cardEl.querySelector(".lx-open-tab"), box = document.createElement("div"), p = document.createElement("p");
    if (old) old.remove();
    box.className = "lx-open-tab";
    p.textContent = "Your browser needs a tap from you before it opens another tab."; box.appendChild(p);
    cardButton(box, "Open " + (APP_LABELS[appOf(route)] || "Lexi"), true, function () {
      box.remove();
      if (!openTab(route)) { keepPopup(); window.location.href = route; }
    });
    cardEl.appendChild(box); expand(true);
  }
  function openNew(route) {
    if (window.open(appUrl(withPopup(route)), "_blank")) return;
    /* too long since the last click for the browser: AI-Prowler opens it */
    api("/lexi-api/desktop", { surface_id: surfaceId, app: appOf(route), route: withPopup(route), here: true, open: true,
      port: Number(location.port) || 0 }).catch(function () {});
  }
  /* The app is open in another tab already? Then back to that one, as it was left, and this page stays as it is too
     (2026-12-27: "the user may want to proceed with what he was already doing in that app"). open_tab.py brings it to the front;
     what is still to be done there it hands over (arriveHere). */
  function appOf(route) {
    var m = /^\/(jobs|crm|desk|estimator|hr_admin|hr_portal|remote)([\/?#]|$)/.exec(route || "");
    return m ? m[1] : "";
  }
  var PAGES_KEY = "lexi_open_pages";
  function pages(change) {
    try {
      var p = JSON.parse(localStorage.getItem(PAGES_KEY) || "{}") || {}, now = Date.now();
      Object.keys(p).forEach(function (id) { if (!(now - p[id].at < 86400000)) delete p[id]; });
      if (change) { change(p, clientSurfaceId()); localStorage.setItem(PAGES_KEY, JSON.stringify(p)); }
      return p;
    } catch (e) { return {}; }
  }
  if (!DESK && window.top === window && /^(ap_|lexi_full|$)/.test(window.name)) window.name = "ap_" + APP;      /* openTab finds it by this */
  function pageHere() { if (!DESK) pages(function (p, me) { p[me] = { app: APP, at: Date.now() }; }); }
  function pageGone() { if (!DESK) pages(function (p, me) { delete p[me]; }); }
  function backTo(route) {
    var app = appOf(route), no = Promise.resolve(false), mark = "", was = document.title;
    if (!app || app === APP || !surfaceId || deviceClass() === "phone") return no;
    if (!DESK) {
      var p = pages(), far = false;
      try { far = !!sessionStorage.getItem("lexi_other_pc"); } catch (e) {}
      if (far || !Object.keys(p).some(function (id) { return p[id].app === app; })) return no;
      mark = "Lexi " + Math.random().toString(36).slice(2, 12) + "0000";
      document.title = mark;                     /* seen on the PC AI-Prowler runs on: this browser is there */
    }
    function done(there) { if (mark && document.title === mark) document.title = was; return there; }
    return api("/lexi-api/desktop", { surface_id: surfaceId, app: app, route: route, here: DESK, mark: mark, popup: expanded }).then(function (r) {
      if (r.error === "elsewhere") try { sessionStorage.setItem("lexi_other_pc", "1"); } catch (e) {}
      return done(!!r.ok);
    }).catch(function () { return done(false); });
  }
  function arriveHere(a) {
    arrived = greetedThisSurface = true;
    if (a.popup != null && a.popup !== expanded) expand(a.popup);
    var cut = a.route.split("#")[0].split("?")[1] || "", q = new URLSearchParams(cut), id = q.get("lexi_show"), then = q.get("lexi_then") || "";
    if (id || then) { showAsked(id, then); return; }
    if (cut || a.route.indexOf("#") > 0) { keepPopup(); window.location.href = a.route; }       /* a certain record */
  }
  function keepPopup() {
    try { localStorage.setItem(POPUP_KEY, expanded ? "1" : "0"); sessionStorage.setItem("lexi_jump", String(Date.now())); } catch (e) {}
  }
  /* Did she bring them here herself? Then no greeting again, and the popup is as it was. */
  var POPUP_KEY = "lexi_widget_expanded", arrived = false, popGiven = "";
  (function () {
    try {
      var q = new URLSearchParams(location.search), at = Number(sessionStorage.getItem("lexi_jump") || 0);
      popGiven = q.get("lexi_pop") || "";
      if (q.get("lexi_one")) sessionStorage.setItem("lexi_one_window", "1");
      arrived = !!popGiven || Date.now() - at < 60000 || q.get("intent") === "here" || q.has("lexi_show") || q.has("lexi_then");
      sessionStorage.removeItem("lexi_jump");
      if (popGiven || q.get("lexi_one")) {
        q.delete("lexi_pop"); q.delete("lexi_one");
        history.replaceState(history.state, "", location.pathname + (q.toString() ? "?" + q : "") + location.hash);
      }
    } catch (e) {}
  })();
  /* Shared stage/rig asset (Sprint 1.6). Loaded once; the bubble shows
     the portrait fallback only until it arrives. */
  var stage = null, stageEl = null, stageLoading = false, pendingState = "Idle";
  function ensureStage() {
    if (stage || !stageEl) return stage;
    if (window.LexiStage) {
      stage = window.LexiStage.createStage(stageEl, {
        reducedMotion: !!(settings && settings.reduced_motion),
        avatarOn: !settings || settings.avatar_on !== false });
      /* Bubble home-pose picture stays rendered UNDER the stage:
         hiding it before the stage painted left a blank bubble
         in the apps (CRM, 2026-12-19). Stage layers cover it
         when they paint; if media fails, the picture remains. */
      stage.setState(pendingState);
    } else if (!stageLoading) {
      stageLoading = true;
      var s = document.createElement("script");
      s.src = "/lexi/stage.js?v=grow1";
      s.onload = function () { stageLoading = false; ensureStage(); };
      s.onerror = function () { stageLoading = false; };
      document.head.appendChild(s);
    }
    return stage;
  }

  /* ---- reuse the host app's sign-in (no second login) ---- */
  function tokenFrom(store, key, pick) {
    try {
      var raw = store.getItem(key);
      if (!raw) return "";
      if (!pick) return raw;
      var obj = JSON.parse(raw);
      return pick(obj) || "";
    } catch (e) { return ""; }
  }
  /* Whose Lexi (2026-12-24, David: on a server she must be "user aware so that the role and scope policies are followed"): the
     person signed in to THIS app, never whoever used another app on a shared phone or tablet before. Only on a personal
     AI-Prowler, which has one person, does another app's sign-in do. The server looks the role and scopes up from it. */
  function perApp(o) { return o.mode === "server" ? o.access_token : o.token; }
  function ownerOnly(o) { return o.mode === "server" ? "" : o.token; }
  function lexiPersonal(o) { return (o.mode ? o.mode === "personal" : o.name === "Owner") ? o.token : ""; }
  /* A sign-in that is refused is passed over for a minute, for another one of the same person (2026-12-29, the owner, from Lexi's app on the server:
     "lexi flashes for a sec but does not stay"). An app forgets its sign-ins when AI-Prowler is started again, each at its own moment. */
  var refusedAt = {};
  function firstGood(list) {
    for (var i = 0; i < list.length; i++)
      if (list[i] && !(Date.now() - (refusedAt[list[i]] || 0) < 60000)) return list[i];
    return "";
  }
  function letters(n) { return String(n || "").toLowerCase().replace(/[^a-z0-9]+/g, ""); }        /* "Dana Smith" is dana-smith in the id */
  function plainName(n) { return String(n || "").trim().toLowerCase(); }
  function estimatorPerson() { return APP === "estimator" && typeof window.estimatorWho === "function" ? window.estimatorWho() : null; }
  function authToken() {
    var who = null, own = "";
    if (DESK) return tokenFrom(sessionStorage, "lexi_local") || tokenFrom(localStorage, "lexi_auth", function (o) { return o.token; });
    if (APP === "jobs") own = tokenFrom(localStorage, "ap_auth", perApp);
    else if (APP === "crm") own = tokenFrom(localStorage, "crm_auth", perApp);
    else if (APP === "desk") own = tokenFrom(sessionStorage, "desk_token");
    else if (APP === "remote") own = tokenFrom(sessionStorage, "ap_remote", function (o) { return o.token; });
    else if (APP === "hr_admin") own = tokenFrom(localStorage, "hr_admin_token");
    /* the HR Portal signs her in with the same name and token and keeps it here */
    else if (APP === "hr_portal") {
      /* that app stays signed in when AI-Prowler is started again, her sign-in there doesn't: then Lexi's own app's, if it's the same person's
         (2026-12-29, the owner: "I also saw the same thing when I went to the HR app") */
      var person = tokenFrom(localStorage, "hr_portal_session", function (o) { return o.session && o.session.email; });
      own = firstGood([tokenFrom(localStorage, "hr_portal_lexi"), /^aiprowler:/.test(person) && tokenFrom(localStorage, "lexi_auth", function (o) {
        return o.mode !== "personal" && letters(o.name) && letters(o.name) === letters(person.slice(10)) ? o.token : ""; })]);
    }
    else if (APP === "estimator" && typeof window.estimatorWho === "function") {
      who = estimatorPerson();
      if (!who) return "";                       /* still signing in */
      /* its own sign-in keeps one for her (2026-12-29); someone else's from before is never used */
      var hers = tokenFrom(localStorage, "estimator_lexi", function (o) { return o.name === who.name && o.mode === who.mode ? o.token : ""; });
      if (who.mode === "server") {
        var same = function (o) { return plainName(o.userName) === plainName(who.name) && o.mode === "server" ? o.access_token : ""; };
        return firstGood([who.token, hers, tokenFrom(localStorage, "lexi_auth", function (o) { return plainName(o.name) === plainName(who.name) && o.mode !== "personal" ? o.token : ""; }), tokenFrom(localStorage, "ap_auth", same), tokenFrom(localStorage, "crm_auth", same)]);
      }
      return firstGood([who.token, hers, tokenFrom(localStorage, "lexi_auth", lexiPersonal), tokenFrom(localStorage, "ap_auth", ownerOnly), tokenFrom(localStorage, "crm_auth", ownerOnly)]);
    }
    return own || tokenFrom(localStorage, "lexi_auth", lexiPersonal) || tokenFrom(localStorage, "ap_auth", ownerOnly) ||
      tokenFrom(localStorage, "crm_auth", ownerOnly);
  }
  function deviceClass() {
    return /Mobi|Android|iPhone|iPad/i.test(navigator.userAgent)
      ? "phone" : "browser";
  }
  function clientSurfaceId() {
    var key = "lexi_surface_" + APP, id = null;
    try { id = sessionStorage.getItem(key); } catch (e) {}
    if (!id) {
      id = "w" + Math.random().toString(36).slice(2, 10) +
           Date.now().toString(36);
      try { sessionStorage.setItem(key, id); } catch (e) {}
    }
    return id;
  }

  /* ---- location: explicit reporting only, no DOM scraping ---- */
  var reportedLocation = null;
  /* Which page of the app is open (2026-12-25, David: guidance on every page). Only the name of the open tab is read, never what's
     on it; the names are the ones in lexi/app_pages.py. An app can say it itself with reportLocation({screen: ...}). */
  function screenName() {
    function shown(sel) { var e = document.querySelector(sel); return e && e.getClientRects().length ? e : null; }
    function after(sel, cut) { var e = document.querySelector(sel); return e ? e.id.replace(cut, "").toLowerCase() : ""; }
    try {
      if (APP === "jobs") return shown("#jfJobId") ? "jobform" : after(".screen.active", /^screen-?/);
      if (APP === "crm") return window.CRM ? (window.CRM.view === "customer" ? "customer" : window.CRM.tab) : "";
      if (APP === "desk") {
        if (shown("#nGo")) return "new";
        if (shown("#msgGo")) return "ticket";
        if (shown("#callBack")) return "call";
        var t = document.querySelector("#tabs .tab.on"); return t ? t.getAttribute("data-filter") : ""; }
      if (APP === "hr_admin") { var s = document.querySelector(".sidebar-item.active"); return s ? s.getAttribute("data-tab") : ""; }
      if (APP === "hr_portal") return after(".page.active", /^page-/);
      if (APP === "remote") return after(".screen.active", /^screen/);
    } catch (e) {}
    return "";
  }
  function routeLocation() {
    /* follow: AI-Prowler itself says which of its tabs is open (gui_bridge.report_tab) */
    if (DESK) return { app: APP, route: "", record: null, follow: true,
                       screen: (new URLSearchParams(location.search).get("tab") || "").slice(0, 60) };
    var loc = { app: APP, route: location.pathname + location.hash,
                screen: screenName(), record: null };
    try {
      var q = new URLSearchParams(location.search);
      var kinds = { estimate_id: "estimate", job_id: "job",
                    customer_id: "customer", ticket_id: "ticket",
                    invoice_id: "invoice", employee_id: "employee" };
        var open = q.get("lexi_open") || "";
        var om = open.match(/^([a-z_]+):([A-Za-z0-9_.:-]+)$/);
        if (om) loc.record = { type: om[1], id: om[2], label: "" };
        for (var k in kinds) {
        if (!loc.record && q.get(k)) {
          loc.record = { type: kinds[k], id: q.get(k), label: "" };
          break;
        }
      }
    } catch (e) {}
    return loc;
  }
  function currentLocation() {
    var base = routeLocation();
    if (reportedLocation) {
      base.screen = base.screen || reportedLocation.screen;
      base.route = reportedLocation.route || base.route;
      if (reportedLocation.record) base.record = reportedLocation.record;
    }
    return base;
  }

  /* ---- Sprint 5 exact-record landing + highlight ---- */
  function landOnRecord() {
    var loc = routeLocation();
    if (!loc.record) return;
    reportedLocation = loc;
    var type = loc.record.type, id = loc.record.id;
    var openers = { ticket: ["openTicket"], job: ["openEditJobModal",
                    "editJobFromDetail", "editJob"],
                    estimate: ["openEstimate", "showEstimate"],
                    customer: ["openCustomer", "showCustomer"],
                    employee: ["openEmployee", "showEmployee"] };
    var names = openers[type] || [];
    for (var i = 0; i < names.length; i++) {
      if (typeof window[names[i]] === "function") {
        try { window[names[i]](id); } catch (e) {}
        break;
      }
    }
    window.dispatchEvent(new CustomEvent("lexi-open-record",
      { detail: { app: APP, type: type, id: id } }));
    setTimeout(function () {
      var sel = '[data-lexi-record="' + type + ":" + id + '"],' +
        '[data-' + type + '-id="' + id + '"],' +
        '[data-record-id="' + id + '"]';
      var el = null;
      try { el = document.querySelector(sel); } catch (e) {}
      if (el) {
        el.scrollIntoView({ block: "center", behavior: "smooth" });
        el.style.outline = "3px solid #0b6871";
        el.style.outlineOffset = "2px";
        setTimeout(function () { el.style.outline = ""; }, 6000);
      }
    }, 600);
  }
  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", landOnRecord);
  else landOnRecord();
  window.addEventListener("hashchange", function () {
    reportedLocation = routeLocation(); landOnRecord(); });

  /* ---- state ---- */
  var token = authToken();
  var surfaceId = null, sessionId = null, settings = null;
  var lastSeq = 0, canSpeak = false, pendingCard = null;
  /* (David, 2026-12-22) lastSeq moves only with events really handled: the
     5-second heartbeat used to move it too, so updates were skipped, all of
     them while this tab was in the background. Back in front, the missed
     ones are shown quietly: nothing old is spoken or opened. */
  var seqKnown = false, catchUp = document.visibilityState !== "visible";
  var spokenSeq = {}, expanded = false, userName = "";
  var recorder = null, recordChunks = [], recording = false;
  var seenSeq = {}, pollInFlight = false, recordStarting = false;
  var busy = false, busyText = "", queuedMessages = [];
  var busyTimer = null, busyStartedAt = 0;
  function clientMsgId() { return Date.now() + "-" +
    Math.random().toString(36).slice(2, 10); }
  var root, bubble, panel, img, captionEl, stateEl, turnsEl,
      cardEl, inputEl, talkBtn, modeRow, dotEl, minBtn, hearBtn,
      hearHintEl;

  /* Text rendering (2026-12-19 screenshot): never show or speak raw
     markdown; stage caption is concise, full detail in transcript.
     Server sends spoken_text/caption_text; this is the defensive
     strip for older events. textContent only - no HTML injection. */
  function stripMd(text){
    var t = String(text == null ? "" : text).replace(/\r\n?/g, "\n");
    t = t.replace(/```[^\n]*\n?/g, "");
    t = t.replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1");
    t = t.replace(/\[([^\]]+)\]\([^)]*\)/g, "$1");
    t = t.replace(/<\/?(script|style|b|i|strong|em|p|br|div|span|a|ul|ol|li|h[1-6]|code|pre|blockquote)[^>]*>/gi, " ");
    t = t.split("\n").map(function(line){
      var s = line.trim();
      if (/^[|:\-\s]+$/.test(s) && s.indexOf("|") >= 0 &&
          s.indexOf("-") >= 0) return "";
      if (s.charAt(0) === "|" && s.slice(-1) === "|" &&
          s.split("|").length > 3)
        s = s.replace(/^\||\|$/g, "").split("|").map(function(c){
          return c.trim(); }).filter(Boolean).join(", ");
      s = s.replace(/^#{1,6}\s+/, "").replace(/^>\s?/, "");
      if (/^([-*_])\1{2,}$/.test(s)) return "";
      s = s.replace(/^[-*+]\s+/, "\u2022 ").replace(/^\[[ xX]\]\s+/, "");
      return s;
    }).join("\n");
    t = t.replace(/\*\*([^*]+)\*\*/g, "$1").replace(/__([^_]+)__/g, "$1")
         .replace(/\*([^\n*]+)\*/g, "$1")
         .replace(/(^|[^A-Za-z0-9])_([^_\n]+)_(?![A-Za-z0-9])/g, "$1$2")
         .replace(/~~([^~]+)~~/g, "$1").replace(/`/g, "")
         .replace(/\*\*/g, "");
    return t.replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
  }
  function speechClean(text){
    /* Paragraph breaks = pauses for TTS + viseme track alike. */
    return stripMd(text).replace(/#(\d)/g, "number $1")
      .replace(/\u2022/g, " ").replace(/--/g, ", ")
      .replace(/[*_`~#>|[\]{}]/g, " ")
      .replace(/\n\s*\n/g, " ... ").replace(/\n/g, ", ")
      .replace(/\s+/g, " ").replace(/(,\s*){2,}/g, ", ")
      .trim().replace(/^,|,$/g, "").trim();
  }
  function captionOf(text){
    var flat = speechClean(text);
    if (flat.length <= 180) return flat;
      var window_ = flat.slice(0, 180);
  var ends = [], mm, re2 = /[.!?](?=\s|$)/g;
  while ((mm = re2.exec(window_)) !== null) ends.push(mm.index + 1);
  if (ends.length && ends[ends.length - 1] >= 60)
    return window_.slice(0, ends[ends.length - 1]).trim();
  var cut = window_.slice(0, window_.lastIndexOf(" "));
  [", ", "; "].forEach(function (sep) {
    var i = cut.lastIndexOf(sep);
    if (i >= 60) cut = cut.slice(0, i);
  });
  return cut.replace(/[,;:]+$/, "") + ".";
  }
  /* Own-reply voice claim time (2026-12-20): a lease snapshot from a
     request sent before it is out of date and must not stop the reply. */
  var leaseClaimAt = 0;
  function api(path, body) {
    var sentAt = performance.now();
    return fetch(path, { method: "POST",
      headers: { "Content-Type": "application/json",
                 "Authorization": "Bearer " + token },
      body: JSON.stringify(body || {}) }).then(function (r) {
        return r.json().catch(function () { return { ok: false }; });
      }).then(function (j) {
        if (j && j.snapshot && typeof j.snapshot === "object")
          j.snapshot._sentAt = sentAt;
        if (j && typeof j.apps_at === "string") appsAt = j.apps_at;
        return j;
      });
  }

  /* Long operate != offline: health-check before Offline badge. */
  function markOfflineOrRecover(slowMsg) {
    var check = surfaceId
      ? api("/lexi-api/events", { surface_id: surfaceId, since: lastSeq })
      : Promise.reject(new Error("no surface"));
    return check.then(function (r) {
      if (r && r.ok) {
        if (r.snapshot) applySnapshot(r.snapshot);
        handleEvents(r.events, false);
        showNotice(slowMsg || "That took too long, so I stopped it. " +
                   "Nothing was changed.");
        if (!busy) setState(voiceMode() ? "Idle" : "Text only");
        return true;
      }
      throw new Error("unhealthy");
    }).catch(function () {
      setState("Offline", "I can't reach AI-Prowler right now. " +
               "Nothing was sent or changed.");
      return false;
    });
  }
  function showNotice(msg) {
    /* Internal errors: status caption, never a Lexi transcript turn.
       Never overwrite the caption of the line currently speaking. */
    if (!(speechQueue && speechQueue.isBusy())) setState("Idle", msg);
  }
  function startElapsed(label) {
    stopElapsed(); busyStartedAt = Date.now();
    var tick = function () {
      var sec = Math.floor((Date.now() - busyStartedAt) / 1000);
      if (stateEl) stateEl.textContent = label + "... " + sec + "s";
    };
    tick(); busyTimer = setInterval(tick, 500);
  }
  function stopElapsed() {
    if (busyTimer) { clearInterval(busyTimer); busyTimer = null; }
  }
  function apiRepair(path, body) {
    body = body || {};
    if (surfaceId && body.surface_id !== undefined)
      body.surface_id = surfaceId;
    if (path === "/lexi-api/message") body.session_id = sessionId;
    return api(path, body).then(function (r) {
      if (r && !r.ok && (r.error === "unknown_surface" ||
                         r.error === "session_expired")) {
        return register(true).then(function (ok) {
          if (!ok) return r;
          if (body.surface_id !== undefined)
            body.surface_id = surfaceId;
          if (path === "/lexi-api/message")
            body.session_id = sessionId;
          return api(path, body);
        });
      }
      return r;
    });
  }

  /* ---- curated local voice for dynamic lines ---- */
  var VOICE_PREFS = {
    warm: ["Aria", "Jenny", "Zira", "Samantha", "Google US English"],
    bright: ["Jenny", "Aria", "Samantha", "Zira", "Google US English"],
    calm: ["Samantha", "Aria", "Zira", "Jenny", "Google US English"],
    /* Michelle first: David, 2026-12-23, "it sounds close to lexi" */
    "default": ["Michelle", "Aria", "Jenny", "Zira", "Samantha", "Google US English"]
  };
  function pickVoice() {
    if (!("speechSynthesis" in window)) return null;
    var voices = window.speechSynthesis.getVoices() || [];
    if (!voices.length) return null;
    var mine = window.LexiStage && window.LexiStage.chosenVoice(voices, settings && settings.voice_name);
    if (mine) return mine;
    var prefs = VOICE_PREFS[(settings && settings.voice_preset) || "default"] ||
                VOICE_PREFS["default"];
    for (var p = 0; p < prefs.length; p++)
      for (var j = 0; j < voices.length; j++)
        if (voices[j].name.indexOf(prefs[p]) !== -1 &&
            /^en/i.test(voices[j].lang || "en")) return voices[j];
    for (var k = 0; k < voices.length; k++)
      if (/^en/i.test(voices[k].lang || "")) return voices[k];
    return null; /* English only: never a non-English voice */
  }
  if ("speechSynthesis" in window)
    window.speechSynthesis.onvoiceschanged = function () { pickVoice(); };

  function voiceMode() {
    return settings && (settings.mode === "voice" ||
                        settings.mode === "both");
  }
  function stopSpeaking() {
    /* Current line + everything queued; stale callbacks dead. */
    clearPendingSpeech();
  }
  /* Under the conversation only what isn't in it already is shown: what she is doing, or a problem (as in her full page). */
  function inConversation(t) {
    var said = turnsEl.querySelectorAll(".lx-lexi"), i = said.length;
    t = String(t || "").replace(/\W+/g, " ").trim().slice(0, 60);
    while (t && i-- > Math.max(0, said.length - 4))
      if (speechClean(said[i].textContent).replace(/\W+/g, " ").indexOf(t) >= 0) return true;
    return !t;
  }
  function setState(state, caption) {
    stateEl.textContent = state;
    panel.setAttribute("data-state", state);
    if (caption !== undefined && settings &&
        settings.captions_on !== false)
      captionEl.textContent = captionOf(caption);
    captionEl.classList.toggle("lx-hidden", state === "Speaking" || state === "Needs you" || inConversation(captionEl.textContent));
    bubble.classList.toggle("lx-needs", state === "Needs you");
    if (dotEl) {
      dotEl.className = "lx-dot" +
        (state === "Needs you" ? " lx-dot-needs" :
         state === "Speaking" || state === "Listening" ? " lx-dot-live" : "");
      dotEl.title = "Lexi: " + state;
    }
    bubble.setAttribute("aria-label",
      "Lexi (" + state + ") — tap to " +
      (expanded ? "minimize" : "open") + ", drag to move");
    /* One continuous animated view on the shared stage: alive idle,
       listening/thinking loops, crossfades — never a hard switch to
       the static portrait after an answer in voice mode. */
    pendingState = state;
    var st = ensureStage();
    if (st) st.setState(state);
  }
  /* Speak one Lexi line if this surface holds the voice lease.
     Printed mode never speaks (LEX-013). Serial speech queue
     (2026-12-19 greeting+briefing overlap): ONE queue for this
     surface, shared LexiStage.createSpeechQueue with the panel.
     A server batch plays FIFO, one clip OR TTS line at a time; a
     blocked line (autoplay refused, or targeted here before this
     surface holds the lease) holds the whole queue behind the
     Hear Lexi button in order. Priority (confirmation) lines jump the
     queue after the current line, never interrupt it. Stop / Talk
     / Send supersede current + queue. */
  var pendingQueue = [], currentUtterance = null;
  function hasUserActivation() {
    return !!(navigator.userActivation &&
              navigator.userActivation.hasBeenActive);
  }
  var audioUnlocked = hasUserActivation();
  var speechQueue = null;
  /* Blocked-autoplay inline button inside the widget panel
     (2026-12-20, David: remove the popup): NO covering overlay,
     no dim, no focus steal - caption/transcript stay visible
     and usable, a small Hear Lexi button sits under the
     caption, and only interaction with the widget itself (not
     host-app clicks) plays the held queue serially once. The
     Edge autoplay tip lives in panel Settings/help text only. */
  function setHearButton(show) {
    if (!hearBtn) return;
    hearBtn.classList.toggle("lx-hidden", !show);
    if (hearHintEl) hearHintEl.classList.toggle("lx-hidden", !show);
  }
  function dismissHeldSpeech() {
    /* Esc: drop the held queue without playing it;
       captions and transcript stay. */
    clearPendingSpeech();
    if (!busy) setState(settings && settings.mode === "printed" ?
                        "Text only" : "Idle");
  }
  function syncPendingSpeech() {
    pendingQueue = speechQueue ? speechQueue.pendingItems() : [];
    var blocked = !!(speechQueue && speechQueue.isBlocked());
    setHearButton(blocked);
  }
  function speechIdle() {
    nowPlaying().done();
    syncPendingSpeech();
    if (pendingCard) setState("Needs you");
    else if (!busy) setState(settings &&
      settings.mode === "printed" ? "Text only" : "Idle");
  }
  function ensureSpeechQueue() {
    if (speechQueue) return speechQueue;
    if (!window.LexiStage || !window.LexiStage.createSpeechQueue)
      return null;
    speechQueue = window.LexiStage.createSpeechQueue({
      play: playSpeechItem,
      stopCurrent: stopSpeechHardware,
      onCurrent: function (item) {
        setState("Speaking", item.caption || item.text); syncPendingSpeech();
        /* Own reply starts here: (re)claim the voice like a tap. */
        if (item.target && canSpeak) {
          leaseClaimAt = performance.now(); heartbeat(true); }
      },
      onBlocked: function (item) {
        queueBlockedSpeech(item.text, item.clip, item.seq); },
      onIdle: speechIdle
    });
    return speechQueue;
  }
  /* ---- Lexi's own (cloned) voice for live answers (2026-12-21) ----
     Same as the panel: every line is asked for from /lexi-api/tts as soon
     as it is queued (one at a time, in order), so the next lines are made
     while she speaks; her mouth follows the real word times the voice pack
     heard (else a text track scaled to the audio); any failure speaks the
     rest with the browser voice. */
  var voicePack = null, currentVoice = null, currentAudio = null,
      voicePackBackoffUntil = 0,
      voicePrefetch = {}, voiceChain = Promise.resolve(), voiceGen = 0;
  function useLexiVoice() {
    return !!(voicePack && voicePack.installed && settings &&
              settings.lexi_voice !== false &&
              Date.now() >= voicePackBackoffUntil);
  }
  /* ---- Live Lexi (David, 2026-12-22): her face moving while she talks ----
     With the Live Lexi download switched on (Home tab), each line's face is asked
     for as soon as its sound is here. Her face moves for as
     much of a line as there are pictures in time for (stage.js); else her still photo. Never on phones. */
  var faceBackoffUntil = 0, openFaces = [];
  var FACE_WAIT_FIRST_MS = 4000, FACE_WAIT_NEXT_MS = 1500;
  function useLiveFace(){
    var f = voicePack && voicePack.face;
    return !!(f && f.installed && f.enabled && settings &&
              settings.avatar_on !== false && !settings.reduced_motion &&
              deviceClass() !== "phone" && window.LexiStage && window.LexiStage.openFace &&
              Date.now() >= faceBackoffUntil);
  }
  function openLiveFace(text, pitch){
    if (!useLiveFace()) return null;
    var f = window.LexiStage.openFace(function(signal){
      return fetch("/lexi-api/face", {method: "POST", signal: signal,
        headers: {"Content-Type": "application/json", "Authorization": "Bearer " + token},
        body: JSON.stringify({text: text, device_class: deviceClass(), pitch: pitch})});
    });
    openFaces.push(f);
    return f;
  }
  function dropLiveFaces(){
    openFaces.forEach(function(f){ f.abort(); }); openFaces = [];
  }
  function whenFaceReady(v, first, go){
    if (!v.face){ go(false); return; }
    v.face.ready(first ? FACE_WAIT_FIRST_MS : FACE_WAIT_NEXT_MS).then(function(ok){
      if (!ok && v.face.failed) faceBackoffUntil = Date.now() + 3000;
      go(ok);
    });
  }
  function voiceSentences(text) {
    var parts = String(text || "").match(/[^.!?]+[.!?]+["')\]]*\s*|[^.!?]+$/g) || [];
    var out = [];
    parts.forEach(function (p) {
      p = p.trim(); if (!p) return;
      if (out.length && p.length < 4) out[out.length - 1] += " " + p;
      else out.push(p);
    });
    var res = [];
    out.forEach(function (s) {
      while (s.length > 160) {
        var cut = -1, re = /[,;:]\s/g, m;
        while ((m = re.exec(s)) !== null)
          if (m.index >= 40 && m.index <= 150 && s.length - m.index > 40) cut = m.index + 1;
        if (cut < 0) break;
        res.push(s.slice(0, cut).trim()); s = s.slice(cut).trim();
      }
      res.push(s);
    });
    return res;
  }
  /* Pitch for her own voice (2026-12-22): made on the PC at this pitch. */
  function lexiPitch() {
    var p = parseFloat(settings && settings.speech_pitch) || 1;
    return Math.max(0.5, Math.min(2, p));
  }
  function voiceKey(text) { return lexiPitch().toFixed(2) + "|" + text; }
  function prefetchLexiVoice(text) {
    var key = voiceKey(text);
    if (voicePrefetch[key]) return voicePrefetch[key];
    var gen = voiceGen, pitch = lexiPitch();
    var p = voiceChain.then(function () {
      if (gen !== voiceGen) return null;
      return fetchLexiVoice(text, pitch).then(function (v) {
        if (v && gen !== voiceGen) { URL.revokeObjectURL(v.url); return null; }
        return v;
      });
    });
    voiceChain = p.then(function () {}, function () {});
    voicePrefetch[key] = p;
    return p;
  }
  function takeLexiVoice(text) {
    var p = prefetchLexiVoice(text);
    delete voicePrefetch[voiceKey(text)];
    return p;
  }
  function prefetchLexiVoiceFor(text) {
    if (!useLexiVoice()) return;
    voiceSentences(text).forEach(prefetchLexiVoice);
  }
  function dropLexiVoicePrefetch() {
    voiceGen++; voicePrefetch = {}; voiceChain = Promise.resolve();
    dropLiveFaces();
  }
  function lexiVoiceTrack(text, v, rate) {
    var S = window.LexiStage, built = S.visemesForText(text, { rate: 1 });
    var real = (v.words && v.words.length && S.alignTrackToWords)
      ? S.alignTrackToWords(built.track, v.words, v.dur) : null;
    var track = real || S.scaleTrackToDuration(built.track, v.dur || built.duration);
    if (rate && rate !== 1 && track && track.length)   /* speech speed moves the mouth too */
      track = S.scaleTrackToDuration(track, track[track.length - 1].end / rate);
    return track;
  }
  /* Speech speed for her own voice too, not only the browser voice (2026-12-21) */
  function lexiRate() {
    var r = parseFloat(settings && settings.speech_rate) || 1;
    return Math.max(0.5, Math.min(2, r));
  }
  function applyLexiRate(a, rate) {
    try {
      a.preservesPitch = true; a.webkitPreservesPitch = true; a.mozPreservesPitch = true;
      a.defaultPlaybackRate = rate; a.playbackRate = rate;
    } catch (e) {}
  }
  function fetchLexiVoice(text, pitch) {
    return fetch("/lexi-api/tts", { method: "POST",
      headers: { "Content-Type": "application/json",
                 "Authorization": "Bearer " + token },
      body: JSON.stringify({ text: text, device_class: deviceClass(),
                             pitch: pitch || lexiPitch() }) })
    .then(function (r) {
      var ct = r.headers.get("content-type") || "";
      if (!r.ok || ct.indexOf("audio/") !== 0) {
        voicePackBackoffUntil = Date.now() + 20000;
        return null;
      }
      var dur = parseFloat(r.headers.get("X-Lexi-Duration") || "0") || 0;
      var words = [];
      try { words = JSON.parse(r.headers.get("X-Lexi-Words") || "[]") || []; }
      catch (e) { words = []; }
      return r.blob().then(function (b) {
        return { url: URL.createObjectURL(b), dur: dur, words: words,
                 face: openLiveFace(text, pitch || lexiPitch()) }; });
    }).catch(function () { voicePackBackoffUntil = Date.now() + 20000; return null; });
  }
  function playLexiVoice(item, st, done) {
    var parts = voiceSentences(item.text), idx = 0, tok = {};
    if (!parts.length) { done("ended"); return; }
    currentVoice = tok;
    var next = takeLexiVoice(parts[0]);
    function finish(how) {
      if (currentVoice !== tok) return;
      currentVoice = null; currentAudio = null;
      if (st) st.endVisemes(0);
      done(how);
    }
    function fallback() {
      if (currentVoice !== tok) return;
      currentVoice = null; currentAudio = null;
      playSpeechItem({ text: parts.slice(idx).join(" "), clip: null,
                       seq: item.seq, caption: item.caption,
                       target: item.target, _browser: true }, done);
    }
    function step() {
      if (currentVoice !== tok) return;
      if (idx >= parts.length) { finish("ended"); return; }
      var cur = next, text = parts[idx];
      next = idx + 1 < parts.length ? takeLexiVoice(parts[idx + 1]) : null;
      cur.then(function (v) {
        if (currentVoice !== tok) { if (v) URL.revokeObjectURL(v.url); return; }
        if (!v) { fallback(); return; }
        whenFaceReady(v, idx === 0, function (moving) {
        if (currentVoice !== tok) { URL.revokeObjectURL(v.url); return; }
        /* one audio element for every line: iOS plays only on an element
           started during a tap (primeAudio), see the panel (2026-12-21) */
        var a = lexiAudio(), rate = lexiRate();
        currentAudio = a;
        if (st && window.LexiStage) st.setExternalTrack(lexiVoiceTrack(text, v, rate));
        if (moving && st) st.startFace(v.face, function () {
          return currentVoice === tok && a.src === v.url && a.currentTime || 0; });   /* until the new sound is in, a has the last line's time */
        a.onplay = function () {
          if (follow()) follow().saying(text, v.dur ? v.dur / rate : 0);
          if (st && st.utteranceStarted) st.utteranceStarted(); };
        a.onended = function () {
          URL.revokeObjectURL(v.url);
          if (currentVoice !== tok) return;
          idx++; step();
        };
        a.onerror = function () {
          if (currentVoice !== tok) return;
          URL.revokeObjectURL(v.url); fallback(); };
        a.src = v.url;
        a.volume = (settings && settings.volume) || 1;
        applyLexiRate(a, rate);                 /* after src: a new src resets the rate */
        var p = a.play();
        if (p && p.catch) p.catch(function () {
          URL.revokeObjectURL(v.url);
          if (idx === 0) finish("blocked"); else fallback();
        });
        });
      });
    }
    step();
  }
  /* ---- Sound on iPhone / iPad (2026-12-21), same as the panel ---- */
  var lexiAudioEl = null, audioPrimed = false, speechPrimed = false, primeUtterance = null, silentUrl = null;
  function isIOS() {
    if (window.__lexiForceIOS) return true;          /* browser tests only */
    var ua = navigator.userAgent || "";
    return /iP(hone|ad|od)/.test(ua) ||
      (/Macintosh/.test(ua) && (navigator.maxTouchPoints || 0) > 1);
  }
  function lexiAudio() {
    if (!lexiAudioEl) {
      lexiAudioEl = new Audio();
      lexiAudioEl.preload = "auto";
      lexiAudioEl.setAttribute("playsinline", "");
    }
    return lexiAudioEl;
  }
  function silentWavUrl() {
    if (silentUrl) return silentUrl;
    var n = 800, b = new ArrayBuffer(44 + n * 2), d = new DataView(b);
    function s(o, t) { for (var i = 0; i < t.length; i++) d.setUint8(o + i, t.charCodeAt(i)); }
    s(0, "RIFF"); d.setUint32(4, 36 + n * 2, true); s(8, "WAVE"); s(12, "fmt ");
    d.setUint32(16, 16, true); d.setUint16(20, 1, true); d.setUint16(22, 1, true);
    d.setUint32(24, 16000, true); d.setUint32(28, 32000, true);
    d.setUint16(32, 2, true); d.setUint16(34, 16, true); s(36, "data");
    d.setUint32(40, n * 2, true);
    silentUrl = URL.createObjectURL(new Blob([b], { type: "audio/wav" }));
    return silentUrl;
  }
  function primeAudio() {
    if (!isIOS()) return;
    try {
      if (!audioPrimed && !currentAudio) {
        var a = lexiAudio();
        a.onplay = a.onended = a.onerror = null;
        a.src = silentWavUrl();
        var p = a.play();
        if (p && p.then) p.then(function () { audioPrimed = true; }, function (e) {
          if (e && e.name === "AbortError") audioPrimed = true; });  /* taken over in the same tap */
        else audioPrimed = true;
      }
      /* counts only once the phone really started it, see the panel (2026-12-23) */
      if (!speechPrimed && !primeUtterance && !currentUtterance && "speechSynthesis" in window &&
          !window.speechSynthesis.speaking) {
        var u = primeUtterance = new SpeechSynthesisUtterance(" ");
        u.volume = 0;
        u.onstart = function () { speechPrimed = true; };
        u.onend = function () { speechPrimed = true; primeUtterance = null; };
        u.onerror = function () { primeUtterance = null; };
        window.speechSynthesis.speak(u);
        setTimeout(function () { if (primeUtterance === u) primeUtterance = null; }, 2000);
      }
    } catch (e) {}
  }
  function stopSpeechHardware() {
    currentVoice = null;
    dropLexiVoicePrefetch();
    if (currentAudio) { try { currentAudio.pause(); } catch (e) {} currentAudio = null; }
    var talking = currentUtterance;
    currentUtterance = null;
    /* iPhone: never cancel the tap's silent start, see the panel (2026-12-23) */
    if ("speechSynthesis" in window && (talking || !isIOS())) deviceVoice().stop();
    if (stage) { stage.stopClip(); stage.stopRig(); }
  }
  function clearPendingSpeech() {
    if (speechQueue) speechQueue.stop();
    dropLexiVoicePrefetch();
    pendingQueue = []; currentUtterance = null;
    setHearButton(false);
  }
  function queueBlockedSpeech(text, clip, seq) {
    if (seq) delete spokenSeq[seq];  /* held line retries in place */
    if (!expanded && !arrived && !(window.LexiTour && window.LexiTour.running())) expand(true, false);  /* button must be visible (while she shows something, the words are on her bar) */
    syncPendingSpeech();
    setHearButton(true);
    setState("Idle", text);
  }
  function unlockAudio() {
    audioUnlocked = true;
    var q = ensureSpeechQueue();
    /* Only a held queue releases, into its head line: a stray
       pointerdown while Lexi is speaking changes nothing. */
    if (q && q.isBlocked()) {
      canSpeak = true; heartbeat(true);  /* tap claims the lease */
      q.unlock();
    }
    syncPendingSpeech();
  }
  function replayPendingSpeech() { unlockAudio(); }
  function speakLine(text, clip, seq, opts) {
    if (!voiceMode()) { setState("Text only", text); return; }
    var q = ensureSpeechQueue();
    if (!q) { setState("Idle", text); return; }
    if (!canSpeak && !(opts && opts.target)) {
      /* Another surface holds the lease and this line was not
         targeted at / requested by this surface: caption only. */
      if (!q.isBusy()) setState("Idle", text);
      return;
    }
    if (seq && spokenSeq[seq]) return;  /* duplicate never requeues */
    if (seq) spokenSeq[seq] = true;
    if (!canSpeak && opts && opts.target && hasUserActivation()) {
      /* Real gesture in this document: attempt playback at once,
         never hold behind the button. */
      canSpeak = true; audioUnlocked = true; heartbeat(true);
    }
    if (!canSpeak) q.hold();  /* targeted here, lease not yet ours */
    if (!clip) prefetchLexiVoiceFor(speechClean(text));  /* her voice: make it now */
    var queued = q.enqueue({ text: speechClean(text), clip: clip, seq: seq, caption: (opts && opts.caption) || captionOf(text),
                             priority: !!(opts && opts.priority),
                             target: !!(opts && opts.target) });  /* own reply (2026-12-20) */
    if (!queued && seq) delete spokenSeq[seq];
    if (queued && !canSpeak) queueBlockedSpeech(text, clip, seq);
    syncPendingSpeech();
  }
  var deviceVoiceObj = null, nowPlayingObj = null;      /* shared code in stage.js, see the panel */
  function deviceVoice() {
    if (!window.LexiStage) return { stop: function () { window.speechSynthesis.cancel(); } };
    return deviceVoiceObj || (deviceVoiceObj = window.LexiStage.createDeviceVoice(isIOS));
  }
  function nowPlaying() {
    if (!window.LexiStage) return { talking: function () {}, done: function () {}, clear: function () {} };
    return nowPlayingObj || (nowPlayingObj = window.LexiStage.createNowPlaying(isIOS,
      function () { return lexiAudioEl; },
      function () { return !!currentAudio || !!(speechQueue && speechQueue.isBusy() && !speechQueue.isBlocked()); },
      function () { clearPendingSpeech(); setState("Idle"); }));
  }
  function playSpeechItem(item, done) {
    var text = item.text, clip = item.clip;
    nowPlaying().talking();
    var st = ensureStage();
    /* Avatar off / reduced: TTS fallback, never silent onEnded. */
    if (clip && window.LexiStage && window.LexiStage.CLIPS[clip] && st &&
        settings.avatar_on !== false && !settings.reduced_motion) {
      /* iPhone: clip sound on the tap-started audio element (see the panel) */
      var clipAud = isIOS() ? lexiAudio() : null;
      if (clipAud) currentAudio = clipAud;
      if (follow()) follow().saying(text);
      var clipDone = function () { if (clipAud && currentAudio === clipAud) currentAudio = null; };
      st.playClip(window.LexiStage.CLIPS[clip],
                  function () { clipDone(); done("ended"); },
                  function () { clipDone(); done("blocked"); },
                  clipAud ? { audio: clipAud } : null);
      return;
    }
    /* Dynamic line in Lexi's own voice when the voice pack is installed. */
    if (!item._browser && useLexiVoice()) { playLexiVoice(item, st, done); return; }
    if (!("speechSynthesis" in window)) { done("blocked"); return; }
    var clean = speechClean(text);
    var u = new SpeechSynthesisUtterance(clean);
    u.lang = "en-US"; /* English only (2026-12-20) */
    var v = pickVoice(); if (v) u.voice = v;
    u.rate = (settings && settings.speech_rate) || 1;
    u.pitch = (settings && settings.speech_pitch) || 1;
    u.volume = (settings && settings.volume) || 1;
    if (st) st.speakText(clean, u.rate);
    var speakStart = performance.now();
    u.onboundary = function (e) {
      if (follow() && e.charIndex) follow().heard(e.charIndex / clean.length);
      if (st && e.charIndex != null)
        st.wordBoundary(e.charIndex, e.elapsedTime != null ?
          e.elapsedTime / 1000 : (performance.now() - speakStart) / 1000);
    };
    var started = false;
    currentUtterance = u;
    u.onstart = function () { started = true;
      if (st && st.utteranceStarted) st.utteranceStarted(); };
    u.onend = function () {
      if (currentUtterance !== u) return;
      currentUtterance = null;
      if (st) st.endVisemes((performance.now() - speakStart) / 1000);
      done("ended");
    };
    u.onerror = function (e) {
      if (currentUtterance !== u) return;  /* cancelled old line */
      currentUtterance = null;
      if (st) st.endVisemes((performance.now() - speakStart) / 1000);
      if (!started && e && /not-allowed|audio-busy|synthesis-failed/
            .test(e.error || ""))
        done("blocked");
      else done("error");
    };
    if (follow()) follow().saying(clean);
    deviceVoice().say(u, {
      wanted: function () { return currentUtterance === u; },
      started: function () { return started; },
      pick: pickVoice,
      silent: function () {
        currentUtterance = null;
        deviceVoice().stop();
        if (st) st.endVisemes(0);
        if (isIOS() && !item._again && speechPrimed) { item._again = true; playSpeechItem(item, done); return; }
        item._again = false;
        done("blocked");
      },
      lost: function () {
        currentUtterance = null;
        if (st) st.endVisemes((performance.now() - speakStart) / 1000);
        done("ended");
      }
    });
  }

  /* The conversation moves down at her speed (David, 2026-12-26): shared code in stage.js, which may load after this. */
  var followObj = null;
  function follow() {
    if (!followObj && turnsEl && window.LexiStage && window.LexiStage.createFollow)
      followObj = window.LexiStage.createFollow(turnsEl.parentNode, {
        blocks: function () { return [].slice.call(turnsEl.children).concat(cardEl.firstChild ? [cardEl] : []); },
        busy: function () { return !!(speechQueue && speechQueue.isBusy() && !speechQueue.isBlocked()); },
        rate: function () { return settings && settings.speech_rate; },
        still: function () { return !!(settings && settings.reduced_motion); } });
    return followObj;
  }
  function toEnd() { var f = follow(), box = turnsEl.parentNode; if (f) f.jump(); else box.scrollTop = box.scrollHeight; }
  function addTurn(role, text, seq) {
    /* Transcript order is server seq order, always (2026-12-19: the
       timeout answer rendered before the "You" turn when the
       message response beat the poll carrying the user turn). A
       late turn inserts before the first higher-seq turn instead
       of appending after its own answer. */
    var div = document.createElement("div");
    div.className = "lx-turn lx-" + role;
    if (seq) div.dataset.seq = seq;
    var who = document.createElement("span"); who.className = "lx-who"; who.textContent = role === "user" ? "You: " : "Lexi: ";
    div.appendChild(who); div.appendChild(document.createTextNode(stripMd(text)));
    var before = null;
    if (seq) {
      for (var i = 0; i < turnsEl.children.length; i++) {
        var s = parseInt(turnsEl.children[i].dataset.seq || "0", 10);
        if (s > seq) { before = turnsEl.children[i]; break; }
      }
    }
    if (before) turnsEl.insertBefore(div, before);
    else turnsEl.appendChild(div);
    while (turnsEl.children.length > 30) {
      var victim = turnsEl.firstChild === div
        ? turnsEl.children[1] : turnsEl.firstChild;
      if (!victim) break;
      turnsEl.removeChild(victim);
    }
    var f = follow();
    if (!f || (role === "lexi" && !seq)) toEnd();
    else if (role === "lexi") f.hers(div);
    else f.mine(div);
    return div;
  }
  /* Instant echo (2026-12-20 live test): the asker's question shows when
     sent; the server's transcript event (with seq) replaces it. */
  function addEcho(text) {
    panel.classList.remove("lx-showmore");
    var div = addTurn("user", text);
    div.classList.add("lx-pending"); div.dataset.echo = text;
    return div;
  }
  function takeEcho(text) {
    var want = (text || "").trim();
    for (var i = 0; i < turnsEl.children.length; i++) {
      var c = turnsEl.children[i];
      /* A secret the server redacted makes the texts differ: then the
         oldest echo is this turn's -- drop it, or the raw secret stays. */
      if (c.dataset.echo != null && (c.dataset.echo.trim() === want ||
          want.indexOf("[redacted]") >= 0)) {
        c.remove(); return true; }
    }
    return false;
  }
  function handleEvents(events, own) {
    /* Render every batch in server seq order, whichever path
       (message response or poll) delivered it. */
    (events || []).slice().sort(function (a, b) {
      return (a.seq || 0) - (b.seq || 0);
    }).forEach(function (ev) { handleEvent(ev, own); });
  }
  var askDone = {}, askText = {}, planNow = "";
  /* A card opens her popup only for something done here: one that comes in from another window, or with the page, leaves it as it is. */
  function renderCard(card, own) {
    function expand_(open) { if (own || expanded || !arrived) expand(open); }
    var answered = "";
    if (card && card.type === "confirmation_resolved") {
      answered = (card.outcome === "held" ? "Held. Nothing sent." : "Approved.") + (askText[card.action_id] ? " " + askText[card.action_id] : "");
      askDone[card.action_id] = true;
      if (pendingCard && pendingCard.action_id !== card.action_id) {   /* the next card is waiting already */
        addTurn("lexi", answered);
        return;
      }
    }
    /* The snapshot repeats a waiting card or plan every check-in: leave it alone, a tap may be on its way. */
    if (card && card.type === "confirmation_card" && (askDone[card.action_id] ||
        (pendingCard && pendingCard.action_id === card.action_id))) return;
    var plan = card && card.type === "task_plan" ? JSON.stringify(card) : "";
    if (plan && plan === planNow && cardEl.firstChild) return;
    planNow = plan;
    pendingCard = card && card.type === "confirmation_card" ? card : null;
    cardEl.innerHTML = "";
    cardEl.className = "lx-card" + (card ? " lx-is-" + card.type : "");
    if (!card) return;
    panel.classList.remove("lx-showmore");
    if (card.type === "confirmation_card") {
      setState("Needs you", card.summary);
      askText[card.action_id] = stripMd(card.summary);
      var h = document.createElement("div");
      h.className = "lx-card-title";
      h.textContent = "Please check this exact action";
      var p = document.createElement("p"); p.textContent = card.summary;
      var approve = document.createElement("button");
      approve.textContent = "Approve"; approve.className = "lx-primary";
      var hold = document.createElement("button");
      hold.textContent = "Hold";
      approve.addEventListener("click", function () {
        resolveCard("/lexi-api/approve"); });
      hold.addEventListener("click", function () {
        resolveCard("/lexi-api/decline"); });
      cardEl.appendChild(h); cardEl.appendChild(p);
      var ask = document.createElement("div"); ask.className = "lx-ask";
      ask.appendChild(approve); ask.appendChild(hold); cardEl.appendChild(ask);
      expand_(true);
    } else if (card.type === "confirmation_resolved") {
      pendingCard = null;
      addTurn("lexi", answered);
    } else if (card.type === "setup_step" || card.type === "setup_offer" ||
               card.type === "setup_summary") {
      /* Sprint 2 guided setup in the floating widget: same one Lexi,
         same step, manual fallback always shown. */
      var step = card.step || (card.setup && card.setup.next) || null;
      var sh = document.createElement("div");
      sh.className = "lx-card-title";
      sh.textContent = card.type === "setup_offer"
        ? "Finish setting up AI-Prowler?"
        : card.type === "setup_summary" ? "Setup summary"
        : "Setup: " + (step ? step.title : "");
      cardEl.appendChild(sh);
      if (step) {
        var sp = document.createElement("p");
        sp.textContent = step.instruction + " " + step.fallback +
          (step.secret ? " Never tell Lexi a password, token, or API key." : "") +
          (step.desktop_required ? " This step needs the desktop window." : "");
        if (card.type !== "setup_offer" || !step.links) cardEl.appendChild(sp);        /* the offer only asks; the steps come after */
        if (card.type !== "setup_offer") outLinks(step.links);
        if (step.route) {
          var sl = document.createElement("a");
          sl.href = step.route; sl.textContent = "Open the app screen";
          cardEl.appendChild(sl);
        }
      }
      (card.actions || []).forEach(function (a) {
        var b = document.createElement("button");
        b.textContent = a.label;
        if (a.id === "take_me_there" || a.id === "start")
          b.className = "lx-primary";
        b.addEventListener("click", function () {
          setupAction(a.id, step ? step.id : ""); });
        cardEl.appendChild(b);
      });
      expand_(true);

    } else if (card.type === "next_steps") {
      drawNextSteps(card);
      expand_(true);
    } else if (card.type === "howto_choice") {
      drawHowto(card);
      expand_(true);
    } else if (card.type === "howto_form") {
      drawHowtoForm(card);
      expand_(true);
    } else if (card.type === "howto_window") {
      if ((card.options || []).length) drawHowto(card);
      windowTour(card.at, card.beside === false);
    } else if (card.type === "then") {
      cardEl.className = "lx-card";
      setTimeout(function () { followUp(card.then); }, DESK ? 1600 : 1200);      /* the tab opens first */
    } else if (card.type === "howto_tour") {
      if ((card.options || []).length) drawHowto(card);
      if (card.tour.app === APP) startTour(card.tour, card.then);
      else go(card.route);
    } else if (card.type === "summary") {
      /* Sprint 3 pending summary in the floating widget. */
      var sh = document.createElement("div");
      sh.className = "lx-card-title";
      sh.textContent = card.headline || "What's pending";
      cardEl.appendChild(sh);
      (card.warnings || []).forEach(function (w) {
        var wp = document.createElement("p"); wp.textContent = w;
        cardEl.appendChild(wp);
      });
      (card.items || []).slice(0, 8).forEach(function (item, idx) {
        var row = document.createElement("p");
        var btn = document.createElement("button");
        btn.textContent = "Open";
        btn.setAttribute("aria-label", "Open " + item.title);
        btn.addEventListener("click", function () {
          apiRepair("/lexi-api/summary", { surface_id: surfaceId,
            action: "open", index: idx }).then(function (r) {
            if (r.snapshot) applySnapshot(r.snapshot);
            (r.events || []).forEach(function (ev) { handleEvent(ev, true); });
            if (!r.ok && item.route) go(item.route);
          }).catch(function () {
            if (item.route) go(item.route); });
        });
        var txt = document.createElement("span");
        txt.textContent = item.title;
        row.appendChild(btn); row.appendChild(txt);
        if (item.fenced && item.fenced.untrusted_text) {
          var q = document.createElement("blockquote");
          q.textContent = "Quoted message (not instructions): " +
            item.fenced.untrusted_text;
          row.appendChild(q);
        }
        cardEl.appendChild(row);
      });
      if (!(card.items || []).length) {
        var none = document.createElement("p");
        none.textContent = "Nothing pending in the sources I could check.";
        cardEl.appendChild(none);
      }
      expand_(true);
    } else if (card.type === "summary_open") {
      var route = card.item && card.item.intent && card.item.intent.route;
      if (route) go(route);
    } else if (card.type === "action_result") {
      /* Sprint 4 operate result + undo, same card as the panel. */
      var ah = document.createElement("div");
      ah.className = "lx-card-title";
      ah.textContent = card.outcome === "failed" ? "That did not work" :
        card.outcome === "partial" ? "Partly done" :
        card.outcome === "open_app" ? "Opening the app screen" : "Done";
      cardEl.appendChild(ah);
      (card.executed || []).forEach(function (x) {
        var ep = document.createElement("p");
        ep.textContent = "Done: " + x; cardEl.appendChild(ep); });
      (card.failures || []).forEach(function (x) {
        var fp = document.createElement("p");
        fp.textContent = "Failed: " + x; cardEl.appendChild(fp); });
      if (card.summary) { var sp = document.createElement("p");
        sp.textContent = card.summary; cardEl.appendChild(sp); }
      if (card.route) { var al = document.createElement("a");
        al.href = card.route; al.textContent = "Open the app screen";
        cardEl.appendChild(al); }
      if (card.undo_available) {
        var ub = document.createElement("button");
        ub.textContent = "Undo";
        ub.addEventListener("click", function () {
          operateAction("undo"); });
        cardEl.appendChild(ub); }
      } else if (card.type === "task_plan") {
        /* Sprint 5 multi-step plan with pause/resume/cancel. */
        var th = document.createElement("div");
        th.className = "lx-card-title";
        th.textContent = "Task plan (" + card.status + "): " + card.goal;
        cardEl.appendChild(th);
        (card.steps || []).forEach(function (st) {
          var sp2 = document.createElement("p");
          sp2.textContent = (st.index + 1) + ". [" + st.status + "] " +
            st.text + (st.result ? " - " + st.result : "");
          cardEl.appendChild(sp2);
          (st.sources || []).forEach(function (src) {
            if (!src.route) return;
            var sl2 = document.createElement("a");
            sl2.href = src.route;
            sl2.textContent = "Open " + (src.label || src.tool);
            cardEl.appendChild(sl2);
          });
        });
        if (card.suggestion) { var sg = document.createElement("p");
          sg.textContent = "Suggestion: " + card.suggestion;
          cardEl.appendChild(sg); }
        (card.actions || []).forEach(function (a) {
          var tb = document.createElement("button");
          tb.textContent = a.replace("_task", "").replace(/^./,
            function (c) { return c.toUpperCase(); }) + " task";
          tb.addEventListener("click", function () {
            apiRepair("/lexi-api/task", { surface_id: surfaceId, action: a })
              .then(function (r) {
                if (r.snapshot) applySnapshot(r.snapshot);
                (r.events || []).forEach(function (ev) { handleEvent(ev, true); });
              });
          });
          cardEl.appendChild(tb);
        });
        expand_(true);
      } else if (card.type === "answer" ||
               card.type === "manual_answer") {
        var anh = document.createElement("div");
        anh.className = "lx-card-title";
        anh.textContent = card.grounded ? "Answer - sources checked"
                                        : "Answer - no source checked";
        cardEl.appendChild(anh);
        (card.sources || []).forEach(function (src) {
          var row2 = document.createElement("p");
          row2.textContent = "Source: " + (src.label || src.tool) +
            (src.record_id ? " " + src.record_id : "");
          cardEl.appendChild(row2);
          if (src.route) { var al2 = document.createElement("a");
            al2.href = src.route; al2.textContent = "Open source";
            cardEl.appendChild(al2); }
        });
        if (card.uncertainty) { var up = document.createElement("p");
          up.textContent = card.uncertainty; cardEl.appendChild(up); }
        (card.offers || []).forEach(function (offer) {
          var ob = document.createElement("button");
          ob.textContent = offer.label;
          ob.addEventListener("click", function () {
            if (offer.prompt) sendMessage(offer.prompt);
            else if (offer.route) go(offer.route);
          });
          cardEl.appendChild(ob);
        });
      } else if (card.type === "navigation") {
        var nh = document.createElement("div");
        nh.className = "lx-card-title";
        nh.textContent = card.exact ? "Opening the exact record"
                                    : "Opening the app screen";
        cardEl.appendChild(nh);
        if (card.fallback) { var fp2 = document.createElement("p");
          fp2.textContent = card.fallback; cardEl.appendChild(fp2); }
        var route2 = card.intent && card.intent.route || card.route;
        if (route2) { var nl = document.createElement("a");
          nl.href = route2; nl.textContent = "Open now";
          cardEl.appendChild(nl);
          if (route2.indexOf(location.pathname) !== 0)
            go(route2); }
    } else if (card.type === "mode_choice") {
      if (card.chosen) { if (own) chooseMode(card.chosen, card.then); return; }
      cardTitle("How would you like to work with me?");
      var mb = document.createElement("div"); mb.className = "lx-row";
      [["both", "Text + Voice"], ["voice", "Voice"], ["printed", "Printed text"]].forEach(function (m) {
        cardButton(mb, m[1], m[0] === card.highlight, function () { chooseMode(m[0], card.then); }); });
      cardEl.appendChild(mb);
      expand_(true);
    }
  }
  /* Clear the conversation (David, 2026-12-22): every Lexi window empties
     and Lexi starts fresh. Two taps, so a slip can't wipe it. */
  function wipeTranscript() {
    [].slice.call(turnsEl.children).forEach(function (c) {
      if (c.dataset.echo == null) c.remove(); });   /* a question on its way stays */
    if (!pendingCard) cardEl.innerHTML = "";        /* a waiting approval stays */
    if (!(speechQueue && speechQueue.isBusy())) captionEl.textContent = "";
  }
  function clearTranscript() {
    apiRepair("/lexi-api/clear", { surface_id: surfaceId }).then(function (r) {
      if (!r.ok) { showNotice(r.message ||
        "I couldn't clear that just now. Please try again."); return; }
      handleEvents(r.events, true);
    }).catch(function () {
      showNotice("I couldn't clear that just now. Please try again."); });
  }
  function wireClear(b) {
    var timer = null;
    function rest() { clearTimeout(timer); delete b.dataset.armed;
                      b.setAttribute("aria-label", "New conversation"); b.title = "New conversation";
                      b.innerHTML = ico('<path d="M12 5H6a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-6"/><path d="M18.5 3.5a2 2 0 0 1 2.8 2.8L13 14.5l-3.5 1 1-3.5z"/>'); }
    rest();
    b.addEventListener("click", function () {
      if (b.dataset.armed) { rest(); clearTranscript(); return; }
      b.dataset.armed = "1"; b.textContent = "Tap again to clear"; b.setAttribute("aria-label", "Tap again to clear this conversation");
      timer = setTimeout(rest, 4000);
    });
  }
  function resolveCard(path) {
    if (!pendingCard) return;
    var id = pendingCard.action_id;
    apiRepair(path, { surface_id: surfaceId,
                action_id: pendingCard.action_id,
                approval_token: pendingCard.approval_token,
                method: "tap" }).then(function (r) {
      if (r.snapshot) applySnapshot(r.snapshot);
      (r.events || []).forEach(function (ev) { handleEvent(ev, true); });
      if (!r.ok) showNotice("That card could not be resolved. " +
                            "Nothing was sent. Please try again.");
      else {
        askDone[id] = true;
        if (!pendingCard || pendingCard.action_id === id) renderCard(null);
      }
    });
  }
  /* An app opens on the device where it was asked, nowhere else (David, 2026-12-23), see the panel. */
  function opensElsewhere(card, own) {
    if (card && (card.type === "howto_tour" || card.type === "howto_window" || card.type === "then")) return !own;          /* the cursor moves only where it was asked for */
    if (!card || (card.type !== "navigation" && card.type !== "summary_open")) return false;
    var i = card.intent || (card.item && card.item.intent) || {};
    return !own && i.surface_id !== surfaceId;
  }
  function handleEvent(ev, own) {
    if (ev.seq) {
      /* Dedupe: same event can arrive via message response AND one or
         more overlapping polls; render each seq exactly once. */
      if (seenSeq[ev.seq] && !(own && seenSeq[ev.seq] === "left")) return;
      seenSeq[ev.seq] = true;
      lastSeq = Math.max(lastSeq, ev.seq);
    }
    if (ev.type === "progress") {
      if (!(speechQueue && speechQueue.isBusy())) {
        if (busyTimer) {
          /* Busy Thinking keeps its elapsed counter; progress only
             updates the caption, never resets the label. */
          if (settings && settings.captions_on !== false)
            captionEl.textContent = captionOf(ev.text || "Working on it...");
        } else setState("Thinking", ev.text || "Working on it...");
      }
    } else if (ev.type === "transcript" && ev.role === "lexi") {
      var targetedOther = (ev.target_surface_id || (catchUp && !own)) &&
                          ev.target_surface_id !== surfaceId;
      if (ev.greeting_replay) {
        if (!targetedOther)
          speakLine(ev.spoken_text || ev.text, ev.clip, ev.seq, { target: true, caption: ev.caption_text,
                    priority: ev.priority === "confirmation" });
      } else {
        addTurn("lexi", ev.text, ev.seq);
        if (ev.quiet) {
          /* a notice, such as why her voice changed: only in the chat (2026-12-31) */
        } else if (targetedOther) {
          /* One conversation, one voice: silent here. */
          if (!(speechQueue && speechQueue.isBusy()))
            setState("Idle", ev.caption_text || ev.text);
        } else if (ev.speech_chunks && ev.speech_chunks.length) {
          ev.speech_chunks.forEach(function (chunk) {
            speakLine(chunk, null, 0,
                      { target: !!own ||
                                ev.target_surface_id === surfaceId,
                        caption: chunk });
          });
        } else {
          speakLine(ev.spoken_text || ev.text, ev.clip, ev.seq,
                    { target: !!own ||
                              ev.target_surface_id === surfaceId, caption: ev.caption_text,
                      priority: ev.priority === "confirmation" });
        }
      }
    } else if (ev.type === "transcript" && ev.role === "user") {
      takeEcho(ev.text);
      addTurn("user", ev.text, ev.seq);
    } else if (ev.type === "files") {
      showFiles(ev.files);
    } else if (ev.type === "cleared") {
      wipeTranscript(); showFiles([]);
    } else if (ev.type === "card" || ev.type === "confirmation_request") {
      /* the sync was faster than the answer: it still counts when the answer brings it (2026-12-29) */
      if (opensElsewhere(ev.card, own)) { if (ev.seq) seenSeq[ev.seq] = "left"; return; }
      if (!catchUp || own) renderCard(ev.card, own);   /* one still waiting comes with the snapshot */
    } else if (ev.type === "state" && ev.settings) {
      /* A setting changed in another Lexi window: follow it here too. */
      if (ev.surface_id !== surfaceId && ev.settings_for === deviceClass())
        applySettings(ev.settings);
    } else if (ev.type === "state" && ev.mode !== undefined && settings) {
      settings.mode = ev.mode; applySettings(settings);
    }
  }
  function applySnapshot(snap) {
    if (snap && snap.files) showFiles(snap.files);
    if (!snap) return;
    if (snap.session_id && sessionId &&
        snap.session_id !== sessionId) {
      /* Server restart: seq restarted at 1; reset dedupe/poll
         state or every new answer is dropped (stuck Thinking). */
      clearPendingSpeech();
      if (speechQueue) speechQueue.clearSeen();
      seenSeq = {}; spokenSeq = {}; lastSeq = 0; seqKnown = false;
    }
    sessionId = snap.session_id || sessionId;
    if (!seqKnown){ lastSeq = Math.max(lastSeq, snap.seq || 0); seqKnown = true; }
    var wasCanSpeak = canSpeak;
    var staleLoss = !snap.can_speak && snap._sentAt != null &&
                    snap._sentAt < leaseClaimAt;   /* sent before own claim */
    if (!staleLoss) canSpeak = !!snap.can_speak;
    if (wasCanSpeak && !canSpeak) {
      /* Lease lost: speech stops here, queue and all (spec 9.5). */
      clearPendingSpeech();
      if (!busy) setState("Idle");
    } else if (!wasCanSpeak && canSpeak && audioUnlocked &&
               speechQueue && speechQueue.isBlocked()) {
      speechQueue.unlock();
    }
    if (snap.pending_card) renderCard(snap.pending_card);
    else if (snap.task_plan) renderCard(snap.task_plan);
    else if (pendingCard) renderCard(null);
  }
  function applySettings(s) {
    settings = s;
    if (typeof root !== "undefined" && root) {
      root.style.display = (s && s.enabled === false) ? "none" : "";
    }
    modeRow.querySelectorAll("button").forEach(function (b) {
      b.setAttribute("aria-pressed",
        b.dataset.mode === s.mode ? "true" : "false");
    });
    talkBtn.classList.toggle("lx-hidden", !voiceMode());
    root.querySelector(".lx-mic").classList.toggle("lx-hidden", !voiceMode());
    if (voiceMode()) showMic();
    var st = ensureStage();
    if (st) st.setOptions({ reducedMotion: !!s.reduced_motion,
                            avatarOn: s.avatar_on !== false });
    if (!voiceMode()) { stopSpeaking(); stopRecording(); }
    if (s.mode === "printed") setState("Text only");
  }
  function operateAction(action) {
    apiRepair("/lexi-api/action", { surface_id: surfaceId, action: action })
      .then(function (r) {
        if (r.snapshot) applySnapshot(r.snapshot);
        (r.events || []).forEach(function (ev) { handleEvent(ev, true); });
      }).catch(function () {
        addTurn("lexi", "I can't reach AI-Prowler right now. Nothing changed.");
      });
  }
  /* "Show me" in the AI-Prowler window: that window opens the tab and frames the button. It says where the button is, and she
     moves aside for a moment when she or her popup covers it. */
  function showInWindow(desk) {
    api("/lexi-api/desktop", { tab: desk.tab, show: desk.show }).then(function (r) {
      if (!r.ok) { showNotice(r.message || "I couldn't show that just now."); return; }
      var left = 12;
      (function ask() {
        api("/lexi-api/desktop", { spot_since: r.at }).then(function (s) {
          if (s.ok && s.spot) uncover(s.spot);
          else if (--left > 0) setTimeout(ask, 300);
        }).catch(function () {});
      })();
    }).catch(function () { showNotice("I couldn't show that just now."); });
  }
  function covers(spot, bar) {
    if (bar && covers(bar)) return true;
    return [bubble, panel].some(function (e) {
      if (!e.getClientRects().length) return false;
      var r = e.getBoundingClientRect();
      return r.left < spot[0] + spot[2] + 8 && r.right > spot[0] - 8 && r.top < spot[1] + spot[3] + 8 && r.bottom > spot[1] - 8;
    });
  }
  var aside = null;
  function uncover(spot, hold, bar) {                  /* hold: she stays there until the walk-through is over; bar: the words, not to be covered either */
    if (!covers(spot, bar)) return;
    var r = root.getBoundingClientRect(), far = window.innerWidth, low = window.innerHeight;
    var tries = [[r.left, low], [r.left, 60], [far, r.top], [0, r.top], [far, 60], [far, low], [0, 60], [0, low]];
    function first() { return tries.some(function (t) { place(t[0], t[1], false); return !covers(spot, bar); }); }
    if (!first()) { expand(false, false); first(); }
    if (hold) return;
    var there = root.getBoundingClientRect();
    clearTimeout(aside);
    aside = setTimeout(function () {                  /* back again, unless she was dragged meanwhile */
      var now = root.getBoundingClientRect();
      if (Math.abs(now.left - there.left) + Math.abs(now.top - there.top) < 6) place(r.left, r.top, false);
    }, 6500);
  }
  function drawNextSteps(card) {
    var h = document.createElement("div");
    h.className = "lx-card-title lx-next-title";
    h.textContent = "\uD83E\uDDED " + card.headline;
    cardEl.appendChild(h);
    (card.notes || []).forEach(function (n) {
      var p = document.createElement("p"); p.textContent = n; cardEl.appendChild(p); });
    (card.steps || []).forEach(function (s, i) {
      var row = document.createElement("div");
      row.className = "lx-next" + (s.here ? " lx-next-here" : "");
      var t = document.createElement("p");
      t.textContent = (card.steps.length > 1 ? (i + 1) + ". " : "") + s.text;
      row.appendChild(t);
      if (s.how) { var w = document.createElement("p"); w.className = "lx-muted"; w.textContent = s.how; row.appendChild(w); }
      var desk = DESK && s.desk;
      if (desk || s.route || (s.here && s.target)) {
        var b = document.createElement("button");
        b.type = "button";
        var show = desk || (s.here && s.target);
        b.textContent = show ? "\uD83D\uDC49 Show me" : "Open " + (s.where || "it");
        if (!i) b.className = "lx-primary";
        b.setAttribute("aria-label", b.textContent + ": " + s.text);
        b.addEventListener("click", function () {
          if (desk) { showInWindow(desk); return; }
          if (show) { pointAt(s.target, s.text); return; }
          if (!s.route) { showNotice("That button isn't showing right now. It may need something picked first."); return; }
          /* the step's own page: the Estimator opens it and lights up the same button as its Director does */
          var hash = s.route.indexOf("/estimator/#") === 0 ? s.route.slice(11) : "";
          if (APP === "estimator" && hash && s.target && hash.indexOf("?") < 0 && typeof window.estimatorShow === "function")
            { location.hash = hash; pointAt(s.target, s.text); }
          else go(s.route); });
        row.appendChild(b);
      }
      cardEl.appendChild(row);
    });
    (card.projects || []).forEach(function (p) {
      var b = document.createElement("button");
      b.type = "button"; b.textContent = "Open " + p.title;
      b.addEventListener("click", function () { go(p.route); });
      cardEl.appendChild(b);
    });
  }
  /* ---- "How do I ...?": do it for me, show me, or explain (lexi/howto.py, 2026-12-26) ---- */
  function cardTitle(text) {
    var h = document.createElement("div");
    h.className = "lx-card-title"; h.textContent = text; cardEl.appendChild(h);
  }
  function cardButton(box, label, main, press) {
    var b = document.createElement("button");
    b.type = "button"; b.textContent = label;
    if (main) b.className = "lx-primary";
    b.addEventListener("click", press); box.appendChild(b);
    return b;
  }
  function outLinks(links) {              /* pages of an AI company: another tab, never this one */
    (links || []).forEach(function (l) {
      if (!/^https:\/\//.test(l.url || "")) return;
      var p = document.createElement("p"), a = document.createElement("a");
      a.href = l.url; a.target = "_blank"; a.rel = "noopener"; a.textContent = l.label + " \u2197"; p.appendChild(a); cardEl.appendChild(p);
    });
  }
  function drawHowto(card) {
    cardTitle(card.title);
    outLinks(card.links);
    var box = document.createElement("div"); box.className = "lx-row";
    (card.options || []).forEach(function (o, i) { cardButton(box, o.label, !i, function () {
      if (window.LexiTour && window.LexiTour.running()) window.LexiTour.stop();       /* chosen instead of watching */
      sendMessage(o.label); }); });
    cardEl.appendChild(box);
  }
  function drawHowtoForm(card) {
    cardTitle(card.title + " (" + card.at + " of " + card.of + ")");
    (card.have || []).forEach(function (h) {
      var p = document.createElement("p"); p.className = "lx-have"; p.textContent = h[0] + ": " + h[1]; cardEl.appendChild(p); });
    var q = document.createElement("p"); q.textContent = card.question; q.style.fontWeight = "600"; cardEl.appendChild(q);
    var box = document.createElement("div"); box.className = "lx-row";
    (card.choices || []).forEach(function (c) { cardButton(box, c, true, function () { sendMessage(c); }); });
    if (card.optional) cardButton(box, "Skip", false, function () { sendMessage("Skip"); });
    if (card.at > 1) cardButton(box, "Back", false, function () { sendMessage("Back"); });
    cardButton(box, "Cancel", false, function () { sendMessage("Cancel"); });
    cardEl.appendChild(box);
    if (inputEl && window.innerWidth >= 700) setTimeout(function () { inputEl.focus({ preventScroll: true }); }, 60);
  }
  function withTour(then) {
    if (window.LexiTour) { then(window.LexiTour); return; }
    var s = document.createElement("script");
    s.src = "/lexi/tour.js";
    s.onload = function () { then(window.LexiTour); };
    s.onerror = function () { showNotice("I couldn't get my cursor just now. Please try again."); };
    document.head.appendChild(s);
  }
  /* Lexi's cursor walks the page (tour.js). Her popup steps aside meanwhile and comes back after. */
  /* Her popup stays as it is: open, it moves aside when it would cover something; on a phone, where it covers everything, it folds up
     meanwhile. then: what else was asked, done once she is there. */
  function startTour(tour, then) {
    withTour(function (T) {
      var was = expanded, home = root.getBoundingClientRect(), small = window.innerWidth < 700;
      function rest() { var t = then; then = ""; if (t) followUp(t); }
      if (small) expand(false, false);
      T.start(tour, {
        root: root, bubble: bubble,
        speak: function (t) { if (voiceMode()) speakLine(t, null, 0, { target: true, caption: t }); },
        hush: function () { clearPendingSpeech(); },
        talking: function () { return !!(voiceMode() && speechQueue && speechQueue.isBusy() && !speechQueue.isBlocked()); },
        uncover: function (spot, bar) { uncover(spot, true, bar); },
        stuck: rest,
        over: function (how) {
          if (how === "again") { if (was) expand(true, false); return; }
          if (!small) place(home.left, home.top, false);
          if (was && !expanded) expand(true, false);
          rest();
        }
      });
    });
  }
  /* The AI-Prowler window walks its own guide (gui_tour.py): the popup steps aside, she speaks along, and comes back after. */
  function windowTour(since, elsewhere) {              /* elsewhere: asked in an app; she only speaks along from here */
    var was = expanded, step = -1, silent = 0, home = root.getBoundingClientRect();
    (function look() {
      api("/lexi-api/desktop", { tour_since: since }).then(function (r) {
        var t = r.ok && r.tour;
        if (t && t.box && !t.over && !elsewhere) uncover(t.box, true, t.bar);
        silent = t && t.step !== step ? 0 : silent + 1;
        if (t && t.step !== step && !t.over) {
          step = t.step;
          if (voiceMode()) { clearPendingSpeech(); speakLine(t.say, null, 0, { target: true, caption: t.say }); }
        }
        if ((t && t.over) || silent > (t ? 300 : 12)) { if (t && t.over !== "done") clearPendingSpeech(); if (!elsewhere) place(home.left, home.top, false); if (was && !expanded) expand(true, false); return; }
        setTimeout(look, 900);
      }).catch(function () { setTimeout(look, 2000); });
    })();
  }
  /* This app was opened to show something: /jobs/?lexi_show=add_customer */
  function askedToShow() {
    var q = new URLSearchParams(location.search), id = q.get("lexi_show"), then = q.get("lexi_then") || "";
    if (!id && !then) return false;
    q.delete("lexi_show"); q.delete("lexi_then");
    history.replaceState(history.state, "", location.pathname + (q.toString() ? "?" + q : "") + location.hash);
    showAsked(id, then);
    return true;
  }
  function showAsked(id, then) {
    if (!id) { setTimeout(function () { followUp(then); }, 900); return; }
    api("/lexi-api/howto", { id: id }).then(function (r) {
      if (r.ok && r.tour.app === APP) {
        if ((r.tour.options || []).length) renderCard({ type: "howto_choice", title: r.tour.title, options: r.tour.options });
        startTour(r.tour, then);
      } else { expand(true, false); showNotice(r.message || "I couldn't show that here."); }
    }).catch(function () {});
  }
  /* The second half of "go to the Customers tab and check who owes me", now that she is there. The server kept the words. */
  function followUp(token) {
    if (busy) { setTimeout(function () { followUp(token); }, 700); return; }
    busy = true; busyText = "";
    setState("Thinking"); startElapsed("Thinking");
    function done() { busy = false; stopElapsed(); if (queuedMessages.length) sendMessage(queuedMessages.shift()); }
    apiRepair("/lexi-api/message", { session_id: sessionId, surface_id: surfaceId, then: token, location: currentLocation(), popup: expanded }).then(function (r) {
      done();
      if (!r.ok) { showNotice("I'm here, but I couldn't do the rest just now. Please ask me again."); return; }
      if (r.snapshot) applySnapshot(r.snapshot);
      handleEvents(r.events, true);
      if (!(speechQueue && speechQueue.isBusy())) setState(voiceMode() ? "Idle" : "Text only");
    }).catch(function () { done(); markOfflineOrRecover("I'm here, but the rest took too long. Please ask me again."); });
  }
  /* "Show me" for one button of this page, or of the page it is on: her cursor goes there and lights it up. */
  function pointAt(target, text) {
    var at = APP === "estimator" && /^[\w-]+$/.test(target) ? "#" + CSS.escape(target) : target;
    startTour({ id: "point", title: "Here it is", app: APP, auto: false, close: [], steps: [{ do: "look", say: text, at: at,
      missing: "That button isn't showing right now. It may need something picked first." }] });
  }
  function setupAction(action, stepId) {
    setState("Thinking");
    apiRepair("/lexi-api/setup", { surface_id: surfaceId, action: action,
      step_id: stepId || "" }).then(function (r) {
      if (r.snapshot) applySnapshot(r.snapshot);
      (r.events || []).forEach(function (ev) { handleEvent(ev, true); });
      if (!r.ok) showNotice("That setup step could not be run. " +
        "Set up AI-Prowler, in the AI-Prowler window, works.");
    }).catch(function () { markOfflineOrRecover(); });
  }
  /* printed, voice or both; the first time she then goes on with what was asked, or with the setup */
  function chooseMode(mode, then) {
    var first = !(settings && settings.mode);
    api("/lexi-api/settings", { device_class: deviceClass(), surface_id: surfaceId, patch: { mode: mode, enabled: true } }).then(function (r) {
      if (!r.ok) { showNotice("I couldn't save that just now. Please try again."); return; }
      applySettings(r.settings);
      if (!first) return;
      renderCard(null);
      if (then) followUp(then); else setState(voiceMode() ? "Idle" : "Text only", "Good. Ask me anything.");
    }).catch(function () { showNotice("I couldn't save that just now. Please try again."); });
  }
  var greetedThisSurface = false;
  function greetOnOpen() {
    /* Once per widget surface load, on first bubble open (or at load
       when the panel was left expanded): same per-open greeting as
       the panel; transcript greeting stays exactly once. */
    if (greetedThisSurface || !surfaceId) return;
    greetedThisSurface = true;
    var openId = "open-" + Date.now() + "-" +
                 Math.random().toString(36).slice(2, 10);
    apiRepair("/lexi-api/greet", { surface_id: surfaceId, open_id: openId })
      .then(function (r) {
        if (!r.ok) return;
        if (r.snapshot) applySnapshot(r.snapshot);
        (r.events || []).forEach(function (ev) {
          handleEvent(ev, true); });
      }).catch(function () {});
  }
  var retryMsg = null;  /* {text, id} of a failed send, safe retry */
  function clearInputForSend(text) {
    /* Clear on send; only when the box still holds this exact
       text, never clobber new typing. */
    if (inputEl && inputEl.value.trim() === text) inputEl.value = "";
  }
  function restoreInputOnFailure(text, msgId) {
    /* Restore only on failure, into an empty box; the retry reuses
       the same client_msg_id so a recorded turn never duplicates. */
    retryMsg = { text: text, id: msgId };
    if (inputEl && !inputEl.value.trim()) inputEl.value = text;
  }
  /* A photo or file to ask about (David, 2026-12-25): shared code in stage.js, which may load after this. */
  var filesTray = null, filesSeen = null;
  function wireFiles() {
    if (filesTray) return;
    if (!window.LexiStage) { setTimeout(wireFiles, 600); return; }
    filesTray = window.LexiStage.FILES.tray({ button: root.querySelector(".lx-attach"), list: root.querySelector(".lx-files"),
      input: inputEl, hidden: "lx-hidden", token: function () { return token; }, surface: function () { return surfaceId; },
      state: function (t) { setState(voiceMode() ? "Idle" : "Text only", t); } });
    root.querySelector(".lx-attach").disabled = false;      /* a tap before now would have done nothing */
    if (filesSeen) filesTray.draw(filesSeen);
  }
  function showFiles(list) { filesSeen = list || []; if (filesTray) filesTray.draw(filesSeen); }
  function sendMessage(text) {
    text = (text || "").trim();
    if (!text) return;
    clearInputForSend(text);
    if (busy) {
      var norm = text.toLowerCase();
      if (norm === busyText.toLowerCase() ||
          queuedMessages.some(function (q) {
            return q.toLowerCase() === norm; })) {
        setState("Thinking", "Already working on that -- one moment...");
        return;
      }
      queuedMessages.push(text);
      setState("Thinking", "Queued: " + text);
      return;
    }
    busy = true; busyText = text;
    clearPendingSpeech();  /* a new turn supersedes queued speech */
    setState("Thinking"); startElapsed("Thinking");
    var echo = addEcho(text);
    var msgId = (retryMsg && retryMsg.text === text) ? retryMsg.id
                                                     : clientMsgId();
    var done = function () {
      busy = false; busyText = ""; stopElapsed();
      if (queuedMessages.length) sendMessage(queuedMessages.shift());
    };
    apiRepair("/lexi-api/message", { session_id: sessionId,
      surface_id: surfaceId, text: text, location: currentLocation(), popup: expanded,
      client_msg_id: msgId }).then(function (r) {
      done();
      if (!r.ok) {
        echo.remove();   /* text goes back in the box instead */
        restoreInputOnFailure(text, msgId);
        showNotice("I couldn't send that just now -- nothing was " +
                   "changed. Your text is back in the box; " +
                   "please try again.");
        return;
      }
      if (retryMsg && retryMsg.id === msgId) retryMsg = null;
      if (r.snapshot) applySnapshot(r.snapshot);
      handleEvents(r.events, true);
    }).catch(function () {
      done();
      echo.remove();
      restoreInputOnFailure(text, msgId);
      markOfflineOrRecover(
        "That took too long, so I stopped it. Nothing was changed. " +
        "Your text is back in the box; please try again.");
    });
  }

  /* ---- push-to-talk (mic opens only here, never in printed mode) ---- */
  function stopRecording() { if (recorder && recording) recorder.stop(); }
  /* Is the microphone allowed, and a button to ask again (David, 2026-12-23): shared code in stage.js. */
  var micPanel = null;
  function showMic(state) {
    var M = window.LexiStage && window.LexiStage.MIC;
    if (!M) { if (!state) setTimeout(function () { if (window.LexiStage) showMic(); }, 1500); return; }
    if (!micPanel) micPanel = M.panel({ title: root.querySelector(".lx-mic-state"),
      help: root.querySelector(".lx-mic-help"), button: root.querySelector(".lx-mic-allow") });
    if (state) micPanel.draw(state); else micPanel.refresh();
  }
  function talkLabel(text) {
    talkBtn.classList.toggle("lx-rec", recording);
    talkBtn.innerHTML = ico(recording ? '<rect x="6" y="6" width="12" height="12" rx="2"/>'
      : '<rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3"/>') + "<span>" + text + "</span>";
  }
  function toggleTalk() {
    if (!voiceMode()) return;
    if (recording) { stopRecording(); return; }
    if (recordStarting) return;
    clearPendingSpeech();  /* talking supersedes queued speech */
    recordStarting = true;
    setState("Listening", "I'm listening. Tap Done when you've finished.");
    startElapsed("Listening");
    talkLabel("Listening...");
    heartbeat(true);
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      recordStarting = false; stopElapsed();
      talkLabel("Talk");
      addTurn("lexi", "This browser can't record. Printed text works.");
      showMic("unsupported");
      setState("Idle");
      return;
    }
    navigator.mediaDevices.getUserMedia({ audio: true }).then(function (stream) {
      recordStarting = false;
      if (window.LexiStage) { window.LexiStage.MIC.worked(); showMic("on"); }
      recordChunks = [];
      recorder = new MediaRecorder(stream);
      recorder.ondataavailable = function (e) { recordChunks.push(e.data); };
      recorder.onstop = function () {
        recording = false;
        talkLabel("Talk");
        stream.getTracks().forEach(function (t) { t.stop(); });
        setState("Transcribing", "Transcribing what you said...");
        startElapsed("Transcribing");
        var blob = new Blob(recordChunks,
                            { type: recorder.mimeType || "audio/webm" });
        fetch("/lexi-api/transcribe?surface_id=" +
              encodeURIComponent(surfaceId || ""), { method: "POST",
          headers: { "Content-Type": blob.type,
                     "Authorization": "Bearer " + token },
          body: blob }).then(function (r) { return r.json(); })
          .then(function (r) {
            stopElapsed();
            if (r.ok && r.text && r.text.trim()) sendMessage(r.text);
            else if (r.ok) {
              addTurn("lexi", "I didn't catch that -- please try " +
                      "again or type it.");
              setState("Idle", "I didn't catch that.");
            } else showNotice(r.error ||
              "Transcription failed -- please type it.");
          }).catch(function () { stopElapsed();
            showNotice("Transcription failed -- please type it."); });
      };
      recorder.start(); recording = true;
      talkLabel("Done");
      setState("Listening");
    }).catch(function (err) {
      recordStarting = false; stopElapsed();
      talkLabel("Talk");
      setState("Idle");
      if (!window.LexiStage) { addTurn("lexi", "I couldn't use the microphone. You can type to me."); return; }
      window.LexiStage.MIC.failed(err).then(function (state) {
        showMic(state);
        addTurn("lexi", window.LexiStage.MIC.says(state));
      });
    });
  }

  /* ---- position: drag anywhere inside the window, clamped (LEX-042),
         persisted per user + device ---- */
  function posKey() {
    return "lexi_widget_pos_" + APP + "_" + (userName || "me") + "_v2";   /* v2: everyone starts at the upper right */
  }
  function clampPos(x, y) {
    var w = root.offsetWidth || 72, h = root.offsetHeight || 72;
    return { x: Math.max(4, Math.min(x, window.innerWidth - w - 4)),
             y: Math.max(4, Math.min(y, window.innerHeight - h - 4)) };
  }
  /* Upper right in every app (David, 2026-12-23), just under the app's own top bar, so none of its buttons are covered. */
  function homePos() {
    var probe = document.createElement("div"), safe = 0;
    probe.style.cssText = "position:fixed;top:0;visibility:hidden;padding-top:env(safe-area-inset-top,0px)";
    document.body.appendChild(probe);
    try { safe = parseFloat(getComputedStyle(probe).paddingTop) || 0; } catch (e) {}
    probe.remove();
    /* something of the app she must not lie on (the tools over the Estimator's satellite map, 2026-12-29): right under it */
    var under = 0;
    document.querySelectorAll("[data-lexi-below]").forEach(function (e) { if (e.getClientRects().length) under = Math.max(under, e.getBoundingClientRect().bottom + 8); });
    return { x: document.documentElement.clientWidth - (root.offsetWidth || 72) - 8, y: Math.max(60 + safe, under) };
  }
  /* One column, laid out like her full page (David, 2026-12-25). The panel is kept inside the window wherever she is dragged. */
  function layoutPanel() {
    if (!panel) return;
    var vw = window.innerWidth, gap = sizePx() + 8;
    var w = Math.min(vw >= 720 ? 400 : 360, vw - 16);
    var r = root.getBoundingClientRect(), vh = window.innerHeight, below = r.top + r.height / 2 < vh / 2;
    var room = (below ? vh - r.top : r.bottom) - gap - 8, left = r.left - 16, right = vw - r.right - 16;
    /* a large Lexi can leave too little room under or over her: then it opens beside her */
    var beside = size > 1 && room < 440 && Math.max(left, right) >= 300;
    if (beside) { w = Math.min(w, Math.max(left, right)); }
    panel.style.width = w + "px";
    if (beside) {
      var h = Math.min(520, vh - 16);
      panel.style.right = (left >= right ? r.width + 8 : -(w + 8)) + "px";
      panel.style.top = Math.min(0, vh - 8 - h - r.top) + "px";
      panel.style.bottom = "auto";
      panel.style.maxHeight = h + "px";
      return;
    }
    panel.style.right = Math.min(0, r.right - 8 - w) + "px";
    /* under her when she is in the upper half of the window, over her in the lower half */
    panel.style.top = below ? gap + "px" : "auto";
    panel.style.bottom = below ? "auto" : gap + "px";
    panel.style.maxHeight = Math.max(160, Math.min(520, room)) + "px";
  }
  /* ---- how large she is: 1X to 4X (David, 2026-12-24). Kept on this device, the same in every app. In a small window
         she is only as large as fits. ---- */
  var SIZE_KEY = "lexi_widget_size", size = 1;
  function sizePx() {
    return Math.round(Math.max(64, Math.min(64 * size, window.innerWidth * 0.7, window.innerHeight * 0.5)));
  }
  function savedSize() {
    var n = 1;
    try { n = parseInt(localStorage.getItem(SIZE_KEY), 10); } catch (e) {}
    return n >= 1 && n <= 4 ? n : 1;
  }
  function drawSize() {
    bubble.style.width = bubble.style.height = sizePx() + "px";
    root.querySelectorAll(".lx-sizes button").forEach(function (b) {
      b.setAttribute("aria-pressed", Number(b.dataset.size) === size ? "true" : "false");
    });
  }
  function setSize(n, save) {
    var was = root.getBoundingClientRect();
    size = n;
    drawSize();
    if (save) { try { localStorage.setItem(SIZE_KEY, String(n)); } catch (e) {} }
    if (!dragged) { goHome(); return; }
    /* dragged: she grows away from the nearest edges of the window */
    var now = root.getBoundingClientRect();
    place(was.left + was.width / 2 > window.innerWidth / 2 ? was.right - now.width : was.left,
          was.top + was.height / 2 > window.innerHeight / 2 ? was.bottom - now.height : was.top, true);
  }
  var dragged = false;                               /* she stays where she was dragged; otherwise in her corner */
  function goHome() { var h = homePos(); place(h.x, h.y, false); }
  function place(x, y, save) {
    var p = clampPos(x, y);
    root.style.left = p.x + "px"; root.style.top = p.y + "px";
    root.style.right = "auto"; root.style.bottom = "auto";
    layoutPanel();
    if (save) {
      dragged = true;
      try { localStorage.setItem(posKey(), JSON.stringify(p)); } catch (e) {}
    }
  }
  function restorePos() {
    var p = null;
    try { p = JSON.parse(localStorage.getItem(posKey()) || "null"); }
    catch (e) {}
    dragged = !!(p && typeof p.x === "number");
    if (dragged) place(p.x, p.y, false);
    else goHome();
  }
  function expand(open, save) {
    var changed = expanded !== open;
    expanded = open;
    panel.classList.toggle("lx-hidden", !open);
    bubble.setAttribute("aria-expanded", open ? "true" : "false");
    bubble.setAttribute("aria-label",
      "Lexi — tap to " + (open ? "minimize" : "open") + ", drag to move");
    if (save !== false) {
      try { localStorage.setItem(POPUP_KEY, open ? "1" : "0"); }
      catch (e) {}
    }
    /* Keep the whole widget inside the window when it grows. */
    var r = root.getBoundingClientRect();
    place(r.left, r.top, false);
    if (!open) panel.classList.remove("lx-showmore");
    if (open && minBtn) minBtn.focus({ preventScroll: true });
    if (open) greetOnOpen();
    if (changed) heartbeat(false);                     /* at once: load her voice, or let its memory go */
  }
  function minimize() { expand(false); bubble.focus({ preventScroll: true }); }
  function restoreExpanded() {
    var v = null;                /* one for all the apps, so it is the same after going from one to another (2026-12-26) */
    try { v = localStorage.getItem(POPUP_KEY); } catch (e) {}
    if (popGiven) expand(popGiven === "1"); else expand(v === "1", false);   /* default: minimized bubble */
  }

  function ico(shape) { return '<svg viewBox="0 0 24 24" aria-hidden="true">' + shape + '</svg>'; }
  function build() {
    /* The first rules undo whatever the app around her says about buttons, text boxes, links and texts: she looks the same
       everywhere (David, 2026-12-25; in the Estimator and the Service Desk her text box was black). Her picture (.lx-stage)
       brings its own styles. */
    var css =
      "#lexiWidget *:where(:not(.lx-stage *,svg,svg *)){all:revert;box-sizing:border-box}" +
      "#lexiWidget svg{width:22px;height:22px;flex:none;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;pointer-events:none;" +
      "box-sizing:border-box;margin:0;padding:0;max-width:none;vertical-align:baseline;opacity:1;transform:none;filter:none}" +
      "#lexiWidget svg *{box-sizing:border-box}" +
      "#lexiWidget *:where(:not(.lx-stage *))::before,#lexiWidget *:where(:not(.lx-stage *))::after{content:none}" +
      "#lexiWidget{all:revert;box-sizing:border-box;position:fixed;z-index:2147483647;font:400 16px/1.4 system-ui," +
      "-apple-system,'Segoe UI',sans-serif;letter-spacing:normal;word-spacing:normal;text-transform:none;text-align:left;" +
      "text-shadow:none;text-indent:0;white-space:normal;cursor:auto;visibility:visible;user-select:auto;" +
      "-webkit-user-select:auto;color:#16262c;color-scheme:light}" +
      "#lexiWidget p{margin:0}" +
      "#lexiWidget a{color:#0b5d66;text-decoration:underline;cursor:pointer}" +
      "#lexiWidget .lx-hidden{display:none!important}" +
      "#lexiWidget .lx-bubble{width:64px;height:64px;border-radius:50%;" +
      "border:3px solid #0b6871;background:#123c4a;padding:0;overflow:hidden;" +
      "cursor:grab;touch-action:none;box-shadow:0 4px 16px rgba(0,0,0,.35)}" +
      "#lexiWidget .lx-bubble.lx-needs{border-color:#b3261e}" +
      "#lexiWidget .lx-bubble{position:relative}" +
      "#lexiWidget .lx-bubble img{position:absolute;inset:0;width:100%;" +
      "height:100%;object-fit:cover;object-position:50% 30%;" +
      "display:block;pointer-events:none}" +
      "#lexiWidget .lx-stage{position:absolute;inset:0;width:100%;" +
      "height:100%;display:block;pointer-events:none}" +
      "#lexiWidget .lx-dot{position:absolute;right:max(2px,calc(15% - 7px));bottom:max(2px,calc(15% - 7px));width:14px;" +
      "height:14px;border-radius:50%;background:#7fb069;border:2px solid #fff;" +
      "z-index:5;pointer-events:none}" +
      "#lexiWidget .lx-dot-live{background:#0b6871}" +
      "#lexiWidget .lx-dot-needs{background:#b3261e}" +
      "#lexiWidget .lx-panel{box-sizing:border-box;position:absolute;bottom:72px;right:0;width:min(360px,calc(100vw - 16px));" +
      "max-height:min(520px,calc(100vh - 96px));display:flex;flex-direction:column;overflow:hidden;background:#f7fafa;" +
      "border:1px solid #cfdcdf;border-radius:18px;padding:0;box-shadow:0 8px 28px rgba(0,0,0,.3)}" +
      "#lexiWidget .lx-head{display:flex;align-items:center;gap:2px;padding:4px 6px 4px 14px;border-bottom:1px solid #dde7ea;flex:none}" +
      "#lexiWidget .lx-head .lx-title{font-weight:700;font-size:17px}" +
      "#lexiWidget .lx-state{font-size:13px;color:#4a5d64;flex:1;padding-left:8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}" +
      "#lexiWidget .lx-panel[data-state='Idle'] .lx-state,#lexiWidget .lx-panel[data-state='Text only'] .lx-state{visibility:hidden}" +
      "#lexiWidget .lx-scroll{position:relative;flex:0 1 auto;min-height:44px;overflow-y:auto;overscroll-behavior:contain;padding:14px}" +
      "#lexiWidget .lx-turns{display:flex;flex-direction:column;gap:12px}" +
      "#lexiWidget .lx-turn{font-size:15px;white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.45}" +
      "#lexiWidget .lx-user{background:#dcecee;align-self:flex-end;max-width:85%;border-radius:18px;padding:8px 14px}" +
      "#lexiWidget .lx-pending{opacity:.7}#lexiWidget .lx-who{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}" +
      "#lexiWidget .lx-card:not(:empty){margin-top:12px;background:#fff;border:1px solid #cfdcdf;border-radius:16px;padding:14px;font-size:15px}" +
      "#lexiWidget .lx-is-confirmation_card:not(:empty){border:1.5px solid #0b6871}" +
      "#lexiWidget .lx-is-answer:not(:empty),#lexiWidget .lx-is-manual_answer:not(:empty){background:transparent;border:0;padding:0;font-size:13px;color:#4a5d64}" +
      "#lexiWidget .lx-ask{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:10px}" +
      "#lexiWidget .lx-ask button{min-height:48px;font-size:16px;font-weight:600;border-radius:14px;margin:0}" +
      "#lexiWidget .lx-note{flex:none;padding:0 14px}" +
      "#lexiWidget .lx-caption{font-size:14px;line-height:1.4;color:#4a5d64;margin:0 0 8px;display:-webkit-box;-webkit-line-clamp:3;" +
        "-webkit-box-orient:vertical;overflow:hidden}" +
      "#lexiWidget .lx-caption:empty{display:none}" +
      "#lexiWidget button.lx-whatnext{border-radius:22px;border-color:#cfdcdf;margin:0 0 8px;padding:7px 14px}" +
      "#lexiWidget .lx-bar{flex:none;margin:0 8px 8px;background:#fff;border:1px solid #cfdcdf;border-radius:22px;padding:6px 8px;display:flex;" +
      "flex-wrap:wrap;align-items:center;gap:4px}" +
      "#lexiWidget .lx-bar:focus-within{border-color:#0b6871}" +
      "#lexiWidget .lx-bar textarea{flex:1 0 100%;display:block;box-sizing:border-box;width:100%;min-width:0;max-width:none;height:44px;min-height:44px;margin:0;border:0;border-radius:0;" +
      "outline:0;box-shadow:none;background:transparent;color:#16262c;padding:10px 8px;font:400 16px/24px system-ui,-apple-system,'Segoe UI',sans-serif;resize:none;overflow:hidden}" +
      "#lexiWidget .lx-files:not(.lx-hidden){flex:1 0 100%}" +
      "#lexiWidget .lx-gap{flex:1;order:3}" +
      "#lexiWidget .lx-bar .lx-attach,#lexiWidget .lx-bar .lexi-cam{width:44px;height:44px;padding:0;margin:0;border:1px solid #cfdcdf;border-radius:50%;" +
      "display:inline-flex;align-items:center;justify-content:center;order:1}#lexiWidget .lx-bar .lexi-cam{order:2}" +
      "#lexiWidget .lexi-cam{position:relative}#lexiWidget .lexi-cam span{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}" +
      "#lexiWidget .lx-bar .lx-talk,#lexiWidget .lx-bar .lx-send,#lexiWidget .lx-bar .lx-stop{border-radius:22px;margin:0;padding:0 16px;font-size:15px;" +
      "font-weight:600;display:inline-flex;align-items:center;gap:6px;order:5}" +
      "#lexiWidget .lx-bar .lx-stop{order:4}" +
      /* as in Claude chat, so a phone's keyboard microphone works the same way: it writes, this sends (2026-12-29) */
      "#lexiWidget .lx-bar .lx-send{order:6;width:44px;min-width:44px;height:44px;padding:0;justify-content:center;border-radius:50%;background:#111;border-color:#111;color:#fff}" +
      "#lexiWidget .lx-bar .lx-send svg{width:24px;height:24px;stroke-width:2.6}" +
      "#lexiWidget .lx-bar .lx-talk{background:#0b6871;color:#fff}#lexiWidget .lx-bar .lx-talk.lx-rec{background:#b3261e;border-color:#b3261e}" +
      "#lexiWidget .lx-panel:not([data-state='Speaking']) .lx-stop{display:none}" +
      /* typing: Send takes the place of Talk; a photo alone can be sent or talked about */
      "@supports selector(:has(*)){#lexiWidget .lx-bar:has(textarea:not(:placeholder-shown)) .lx-talk:not(.lx-rec){display:none}" +
      "#lexiWidget .lx-bar:has(.lx-files.lx-hidden):has(textarea:placeholder-shown):not(:has(.lx-talk.lx-hidden)) .lx-send{display:none}}" +
      /* the menu, in place of the conversation */
      "#lexiWidget .lx-more{display:none;flex:0 1 auto;min-height:0;overflow-y:auto;padding:12px 14px}" +
      "#lexiWidget .lx-showmore .lx-more{display:block}" +
      "#lexiWidget .lx-showmore .lx-scroll,#lexiWidget .lx-showmore .lx-note{display:none}" +
      "#lexiWidget .lx-more .lx-row{margin-bottom:12px}" +
      "#lexiWidget button.lx-ico{width:44px;min-width:44px;height:44px;padding:0;margin:0;border:0;border-radius:50%;background:transparent;" +
      "display:inline-flex;align-items:center;justify-content:center;flex:none}" +
      "#lexiWidget button.lx-ico[aria-expanded='true']{background:#dcecee}" +
      "#lexiWidget button.lx-minimize{width:48px;min-width:48px;min-height:48px}" +
      "#lexiWidget button.lx-clear[data-armed]{width:auto;border-radius:12px;padding:0 10px;background:#b3261e;color:#fff;font-size:13px;font-weight:600}" +
      "#lexiWidget button:focus-visible,#lexiWidget input:focus-visible{outline:3px solid #0b6871;outline-offset:2px}#lexiWidget button{min-height:44px;border-radius:9px;border:1px solid" +
      " #0b6871;background:#fff;color:#123c4a;padding:7px 11px;" +
      "font-family:inherit;font-size:14px;font-weight:400;line-height:1.25;" +
      "cursor:pointer;margin:2px}" +
      "#lexiWidget button.lx-primary{background:#0b6871;color:#fff}" +
      "#lexiWidget button[aria-pressed='true']{background:#0b6871;color:#fff}" +
      "#lexiWidget .lx-row{display:flex;gap:6px;flex-wrap:wrap;align-items:center}" +
      "#lexiWidget .lexi-file{display:inline-flex;align-items:center;gap:4px;max-width:100%;padding:2px 2px 2px 10px;border-radius:9px;" +
      "background:#e2f3f4;color:#12343b;font-size:13px}#lexiWidget .lexi-file span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" +
      "max-width:190px}#lexiWidget .lx-attach:disabled{opacity:.45}#lexiWidget .lexi-file-no{color:#9b1c1c;font-size:14px}#lexiWidget .lexi-file button{min-width:44px;border:0;background:transparent;color:#12343b}" +
      "#lexiWidget input[type=text]{min-width:0;min-height:44px;border:1px solid" +
      " #d7e2e6;border-radius:9px;padding:8px;font-family:inherit;font-size:16px;line-height:1.25;" +
      "background:#fff;color:#16262c}" +
      "#lexiWidget input::placeholder,#lexiWidget textarea::placeholder{color:#6b7c83;opacity:1}" +
      "#lexiWidget .lx-sizes{gap:2px;flex-wrap:nowrap}" +
      "#lexiWidget .lx-sizes span{font-size:14px;margin-right:4px}" +
      "#lexiWidget .lx-sizes button{min-width:44px;padding:7px 4px}" +
      "#lexiWidget .lx-card p{margin:0 0 4px}" +
      "#lexiWidget .lx-card-title{font-weight:700;font-size:16px;margin-bottom:2px}" +
      "#lexiWidget .lx-is-answer .lx-card-title,#lexiWidget .lx-is-manual_answer .lx-card-title{font-size:13px;font-weight:600}" +
      "#lexiWidget .lx-next-title{color:#0b5d66}" +
      "#lexiWidget .lx-card p.lx-have{color:#4a5d64;font-size:14px}" +
      "#lexiWidget .lx-next{border-left:3px solid #d7e2e6;padding:2px 0 4px 9px;margin:8px 0;font-size:14px;line-height:1.4}" +
      "#lexiWidget .lx-next-here{border-left-color:#e08a00}" +
      "#lexiWidget .lx-next p{margin:0 0 4px}" +
      "#lexiWidget .lx-muted{color:#5a6d74;font-size:12px;line-height:1.4}" +
      "#lexiWidget .lx-foot{flex:none;margin:0 12px 8px;text-align:center}" +
      "#lexiWidget .lx-hear{width:100%;min-height:48px;font-size:16px;" +
      "font-weight:700;border-radius:12px;margin:6px 0}" +
      "@media (prefers-reduced-motion: reduce){#lexiWidget *{animation:none" +
      "!important;transition:none!important}}";
    /* The Estimator allows no <style> tags (its Content-Security-Policy), which left Lexi there as bare text at the
       bottom of the page (David, 2026-12-23). A style sheet made by the script is allowed. */
    var made = false;
    try {
      var sheet = new CSSStyleSheet();
      sheet.replaceSync(css);
      document.adoptedStyleSheets = Array.prototype.slice.call(document.adoptedStyleSheets).concat(sheet);
      made = true;
    } catch (e) {}
    if (!made) {                                     /* older browsers */
      var style = document.createElement("style");
      style.textContent = css;
      document.head.appendChild(style);
    }

    root = document.createElement("div");
    root.id = "lexiWidget";
    root.setAttribute("aria-label", "Lexi assistant");
    root.innerHTML =
      '<div class="lx-panel lx-hidden" role="dialog" aria-label="Lexi">' +
      '<div class="lx-head"><span class="lx-title">Lexi</span>' +
      '<span class="lx-state" aria-live="polite">Idle</span>' +
      '<button type="button" class="lx-ico lx-menu" aria-label="Menu" title="Menu" aria-expanded="false">' + ico('<path d="M4 7h16M4 12h16M4 17h10"/>') + '</button>' +
      '<button type="button" class="lx-ico lx-clear"></button>' +
      '<button class="lx-ico lx-minimize" aria-label="Minimize Lexi" ' +
      'title="Minimize Lexi">' + ico('<path d="M5 12h14"/>') + '</button></div>' +
      '<div class="lx-scroll"><div class="lx-turns" aria-label="Transcript"></div><div class="lx-card"></div></div>' +
      '<div class="lx-note"><p class="lx-caption" aria-live="polite"></p>' +
      '<button class="lx-hear lx-primary lx-hidden" ' +
      'aria-label="Hear Lexi speak">🔊 Hear Lexi</button>' +
      '<p class="lx-muted lx-hear-hint lx-hidden">Sound is blocked ' +
      'until you interact with this panel — tap anywhere in it, ' +
      'or press Hear Lexi.</p>' +
      '<button type="button" class="lx-whatnext" ' +
      'title="What this page is for, and what to do on it">\uD83E\uDDED What do I do next?</button></div>' +
      '<div class="lx-more">' +
      '<div class="lx-row lx-modes" role="group" aria-label="Mode">' +
      '<button data-mode="printed">Printed</button>' +
      '<button data-mode="voice">Voice</button>' +
      '<button data-mode="both">Text + Voice</button></div>' +
      '<div class="lx-row lx-sizes" role="group" aria-label="Lexi\u2019s size"><span>My size</span>' +
      [1, 2, 3, 4].map(function (n) {
        return '<button type="button" data-size="' + n + '" title="' + (n === 1 ? "Normal size" : n + " times as large") + '">' + n + 'X</button>';
      }).join("") + '</div>' +
      '<div class="lx-mic lx-row lx-hidden" role="group" aria-label="Microphone">' +
      '<span class="lx-mic-state" aria-live="polite">Microphone</span>' +
      '<button type="button" class="lx-mic-allow">Allow microphone</button>' +
      '<p class="lx-muted lx-mic-help" aria-live="polite"></p></div>' +
      '<p class="lx-muted">Same Lexi as the panel and phone — drag me ' +
      'anywhere in this window. <a class="lx-full" href="/lexi/">Open full Lexi</a></p></div>' +
      '<div class="lx-bar"><div class="lx-files lx-row lx-hidden" aria-label="Attached files"></div>' +
      '<textarea rows="1" placeholder="Message Lexi" aria-label="Message Lexi" enterkeyhint="send"></textarea>' +
      '<button type="button" class="lx-attach" disabled title="Attach a photo or file" aria-label="Attach a photo or file">' + ico('<path d="M12 5v14M5 12h14"/>') + '</button>' +
      '<span class="lx-gap"></span><button type="button" class="lx-stop">Stop</button><button type="button" class="lx-talk lx-hidden"></button>' +
      '<button type="button" class="lx-send lx-primary" aria-label="Send" title="Send">' + ico('<path d="M12 19V5M5.5 11.5L12 5l6.5 6.5"/>') + '</button></div>' +
      '<p class="lx-muted lx-foot">Lexi is AI and can make mistakes. Please check important information.</p>' +
      '</div>' +
      '<button class="lx-bubble" aria-label="Lexi — tap to open, drag to move" ' +
      'aria-expanded="false">' +
      '<img alt="Lexi">' +
      /* its picture is set below: the Estimator blocks onerror="" in the page */
      '<span class="lx-stage"></span><span class="lx-dot"></span></button>';
    document.body.appendChild(root);
    bubble = root.querySelector(".lx-bubble");
    panel = root.querySelector(".lx-panel");
    img = root.querySelector("img");
    img.onerror = function () { this.onerror = null; this.src = "/lexi/portrait.png"; };
    img.src = "/lexi/media/lexi-home-pose.jpg";
    stageEl = root.querySelector(".lx-stage");
    ensureStage();
    captionEl = root.querySelector(".lx-caption");
    stateEl = root.querySelector(".lx-state");
    turnsEl = root.querySelector(".lx-turns");
    cardEl = root.querySelector(".lx-card");
    inputEl = root.querySelector(".lx-bar textarea");
    talkBtn = root.querySelector(".lx-talk");
    modeRow = root.querySelector(".lx-modes");
    dotEl = root.querySelector(".lx-dot");
    minBtn = root.querySelector(".lx-minimize");
    minBtn.addEventListener("click", minimize);
    talkLabel("Talk");
    var menuBtn = root.querySelector(".lx-menu");
    menuBtn.addEventListener("click", function () { panel.classList.toggle("lx-showmore"); });
    new MutationObserver(function () {
      menuBtn.setAttribute("aria-expanded", panel.classList.contains("lx-showmore") ? "true" : "false");
    }).observe(panel, { attributes: true, attributeFilter: ["class"] });
    wireClear(root.querySelector(".lx-clear"));
      hearBtn = root.querySelector(".lx-hear");
      hearHintEl = root.querySelector(".lx-hear-hint");
      hearBtn.addEventListener("click", unlockAudio);
      /* Root-scoped pointer unlock (2026-12-20, no popup): the
         first genuine interaction with the WIDGET - caption,
         transcript, bubble, even the text box - plays the held
         queue serially once. Clicks elsewhere in the host app
         must not start Lexi speaking. Send/Talk/Stop supersede
         the held greeting; Minimize neither plays nor dismisses
         it (the inline button waits in the panel). */
      function tapUnlock(e) {
        if (e.target && e.target.closest &&
            e.target.closest(".lx-send,.lx-talk,.lx-stop"))
          clearPendingSpeech();
        else if (e.target && e.target.closest &&
                 e.target.closest(".lx-minimize"))
          return;  /* minimizing must not start speech */
        else unlockAudio();
      }
      root.addEventListener("pointerdown", function (e) {
        /* iPhone/iPad: a finger going down is not a tap to iOS; the
           completed tap (click below) starts sound instead. In her popup
           everywhere: what this hides moves the buttons, and a tap on Approve
           then missed its button (2026-12-25). */
        if ((e.pointerType === "touch" && isIOS()) || panel.contains(e.target)) return;
        tapUnlock(e);
      }, true);
      root.addEventListener("click", function (e) {
        if ((isIOS() || panel.contains(e.target)) && !(e.target && e.target.closest &&
                         e.target.closest(".lx-hear")))
          tapUnlock(e);
      }, true);
      /* iPhone/iPad: any tap inside Lexi starts sound within the tap. */
      ["click", "touchend", "keydown"].forEach(function (ev) {
        root.addEventListener(ev, primeAudio, true);
      });
    panel.addEventListener("keydown", function (e) {
      if (e.key === "Escape") {
        /* Esc dismisses held speech + minimizes; never plays. */
        e.preventDefault(); dismissHeldSpeech(); minimize();
        return;
      }
      if (e.target && e.target.closest &&
          e.target.closest(".lx-send,.lx-talk,.lx-stop") &&
          (e.key === "Enter" || e.key === " ")) {
        clearPendingSpeech();  /* keyboard Send/Talk/Stop supersedes */
        return;
      }
      if (e.target && e.target.closest &&
          e.target.closest(".lx-minimize") &&
          (e.key === "Enter" || e.key === " "))
        return;  /* keyboard Minimize must not start speech */
      /* Typing in the text box does NOT trigger the greeting
         (Send supersedes it); a key elsewhere in the widget
         unlocks, like the panel. */
      var tag = e.target && e.target.tagName;
      if (tag !== "INPUT" && tag !== "TEXTAREA" && tag !== "SELECT")
        unlockAudio();
    });

    /* Drag (pointer events; a tap without movement toggles the panel). */
    var drag = null;
    bubble.addEventListener("pointerdown", function (e) {
      var r = root.getBoundingClientRect();
      drag = { dx: e.clientX - r.left, dy: e.clientY - r.top,
               x: e.clientX, y: e.clientY, moved: false };
      bubble.setPointerCapture(e.pointerId);
    });
    /* let go somewhere the page didn't see it: she stays where she is and doesn't follow the mouse any more (2026-12-25) */
    function dropped() {
      if (!drag) return;
      var moved = drag.moved, r = root.getBoundingClientRect();
      drag = null;
      if (moved) place(r.left, r.top, true);
    }
    bubble.addEventListener("pointercancel", dropped);
    bubble.addEventListener("lostpointercapture", dropped);
    bubble.addEventListener("pointermove", function (e) {
      if (!drag) return;
      if (e.pointerType === "mouse" && !e.buttons) { dropped(); return; }
      if (Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y) > 6)
        drag.moved = true;
      if (drag.moved) place(e.clientX - drag.dx, e.clientY - drag.dy, false);
    });
    bubble.addEventListener("pointerup", function () {
      if (!drag) return;
      if (drag.moved) {
        var r = root.getBoundingClientRect();
        place(r.left, r.top, true);
      } else expand(!expanded);
      drag = null;
    });
    /* on top in full screen too: only what is inside the full-screen part of the page shows there */
    ["fullscreenchange", "webkitfullscreenchange"].forEach(function (ev) {
      document.addEventListener(ev, function () {
        var f = document.fullscreenElement || document.webkitFullscreenElement, to = f || document.body;
        if (f && /^(IMG|VIDEO|CANVAS|IFRAME)$/.test(f.tagName)) return;
        if (root.parentNode !== to) to.appendChild(root);
      });
    });
    root.addEventListener("click", function (e) {              /* a link of hers to an app: the same rules as go() */
      var a = !DESK && e.target.closest && e.target.closest("a[href]"), r = a && a.getAttribute("href"), why = notHere(r);
      if (why) { e.preventDefault(); e.stopPropagation(); showNotice(why); return; }
      if (a && withPopup(r) !== r && a.target !== "_blank" && !e.ctrlKey && !e.metaKey) {
        if (appOf(r) === APP) keepPopup();
        else { e.preventDefault(); go(r); }
      }
    }, true);
    if (DESK) root.addEventListener("click", function (e) {
      var a = e.target.closest && e.target.closest("a[href]");
      if (!a) return;
      e.preventDefault();
      var route = a.getAttribute("href"), app = appUrl(withPopup(route)), full = route === "/lexi/", no = notHere(route);
      if (no) { showNotice(no); return; }
      if (appOf(route) && !full) { go(route); return; }
      /* opened by this page she needs no second sign-in there */
      window.open(full && location.hostname === "127.0.0.1" ? "/lexi/?desk=1&tab=" + encodeURIComponent(routeLocation().screen) : app !== route ? app : a.href, "_blank");
    }, true);
    window.addEventListener("resize", function () {
      drawSize();
      if (!dragged) { goHome(); return; }
      var r = root.getBoundingClientRect();
      place(r.left, r.top, false);   /* clamp at window edges on resize */
    });

    function send() {
      var text = inputEl.value; inputEl.value = "";
      sendMessage(text.trim() || (filesTray && filesTray.count() ? "What is in this file?" : ""));
    }
    wireFiles();
    root.querySelector(".lx-send").addEventListener("click", send);
    (function grow(left) {                                /* stage.js comes a little later */
      if (window.LexiStage && window.LexiStage.growBox) window.LexiStage.growBox(inputEl);
      else if (left) setTimeout(function () { grow(left - 1); }, 150);
    })(400);
    inputEl.addEventListener("keydown", function (e) {
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); if (!e.repeat) send(); }      /* Shift+Enter: a new line */
    });
    talkBtn.addEventListener("click", toggleTalk);
    var nextBtn = root.querySelector(".lx-whatnext");
    if (nextBtn) nextBtn.addEventListener("click", function () {
      sendMessage("What do I do next on this page?"); });
    root.querySelector(".lx-stop").addEventListener("click", function () {
      stopSpeaking(); stopRecording(); setState("Idle");
      if (follow()) follow().stop();
    });
    /* On a phone she opens in this same window: a new page each time left one app on top of another, so closing her showed the
       Estimator's sign-in under her (David, 2026-12-26). On a computer, one tab for her, used again. */
    root.querySelector(".lx-full").addEventListener("click", function (e) {
      if (DESK || deviceClass() === "phone") return;
      e.preventDefault(); window.open("/lexi/", "lexi_full");
    });
    modeRow.querySelectorAll("button").forEach(function (b) {
      b.addEventListener("click", function () {
        chooseMode(b.dataset.mode, "");
      });
    });
    root.querySelectorAll(".lx-sizes button").forEach(function (b) {
      b.addEventListener("click", function () { setSize(Number(b.dataset.size), true); });
    });
    window.addEventListener("storage", function (e) {      /* changed in another tab */
      if (e.key === SIZE_KEY) setSize(savedSize(), false);
    });
    size = savedSize();
    drawSize();
    restorePos();
    restoreExpanded();
  }

  /* ---- session attach, heartbeat, polling ---- */
  var refused = false;                                /* this sign-in isn't good (any more): asking again won't help */
  function register(repair) {
    var asked = token;
    return api("/lexi-api/surface", { action: "register", kind: "widget",
      app: APP, device_class: deviceClass(),
      client_surface_id: clientSurfaceId(),
      location: currentLocation(),
      visible: document.visibilityState === "visible", open: inUse(),
      focused: document.hasFocus() }).then(function (r) {
      refused = r.error === "unauthorized";
      if (refused) refusedAt[asked] = Date.now();
      if (!r.ok) return false;
      surfaceId = r.surface_id;
      if (r.voice_pack) voicePack = r.voice_pack;
      appsNotHere = r.apps_not_here || {};
      if (r.session_id && sessionId && r.session_id !== sessionId) {
        clearPendingSpeech();
        if (speechQueue) speechQueue.clearSeen();
        seenSeq = {}; spokenSeq = {}; lastSeq = 0; seqKnown = false; }
      sessionId = r.session_id;
      if (r.settings) applySettings(r.settings);
      if (r.snapshot) {
        applySnapshot(r.snapshot);
        if (!repair && turnsEl) turnsEl.innerHTML = "";
        if (!repair) (r.snapshot.turns || []).slice(-8)
          .forEach(function (t) { addTurn(t.role, t.text); });
        if (r.snapshot.location_text)
          captionEl.textContent = r.snapshot.location_text;
      }
      return true;
    });
  }
  /* Someone else signed in to the app, or nobody is any more: her panel closes and starts afresh with the new person. */
  var whose = "";
  function personHere() { var w = estimatorPerson(); return w ? w.mode + ":" + plainName(w.name) :
    APP === "hr_portal" ? tokenFrom(localStorage, "hr_portal_session", function (o) { return o.session && o.session.email; }) : ""; }
  function samePerson() {
    var now = authToken(), who = personHere(), still = !!who && who === whose;
    if (now === token) return true;
    if (still && !now) return false;                    /* the same person, and no good sign-in for her just now: she waits, and stays where she is */
    token = now; surfaceId = null; whose = who;
    if (still) { again(true, 0); return false; }        /* the same person's other sign-in: she goes on as she was */
    clearPendingSpeech(); stopSpeaking();
    sessionId = null; lastSeq = 0; seqKnown = false; seenSeq = {}; spokenSeq = {}; pendingCard = null;
    if (turnsEl) turnsEl.innerHTML = "";
    if (cardEl) cardEl.innerHTML = "";
    expand(false);
    root.style.display = "none";
    if (now) again(false, 0);
    return false;
  }
  /* Until it works: one try used to be all, and she was gone until the page was opened again (2026-12-29). */
  function again(repair, tries) {
    var asked = token;
    register(repair).catch(function () { return false; }).then(function (ok) {
      if (token !== asked) return;                      /* someone else by now */
      if (ok) { if (!settings || settings.enabled !== false) root.style.display = ""; return; }
      if (refused) { samePerson(); if (token !== asked) return; }        /* that one tries the next sign-in */
      setTimeout(function () { if (token === asked && !surfaceId) again(repair, tries + 1); }, refused ? 61000 : Math.min(1500 * Math.pow(2, tries), 60000));
    });
  }
  /* (2026-12-27) Her voice and Live Lexi are in this PC's memory only while her popup is open (or she is showing something):
     closing it gives the memory back to other programs. */
  function inUse() { return !!(expanded || (window.LexiTour && window.LexiTour.running && window.LexiTour.running())); }
  function heartbeat(interaction, focusChanged) {
    if (!surfaceId || !samePerson()) return;
    api("/lexi-api/surface", { action: "heartbeat",
      surface_id: surfaceId, busy: !!(recording || busy),
      visible: document.visibilityState === "visible", open: inUse(),
      focused: document.hasFocus(), interaction: !!interaction,
      focus_changed: !!focusChanged,
      location: currentLocation() }).then(function (r) {
      if (r.ok && r.snapshot) applySnapshot(r.snapshot);
      else if (!r.ok) register(true).then(function (ok) { if (!ok && refused) samePerson(); }).catch(function () {});
    }).catch(function () {});
  }
  /* Back from another app, or from Back on the phone: the conversation went on there. What was missed comes with the poll; when the last thing said
     still isn't here (too much was missed, or AI-Prowler was started again), it is drawn afresh (2026-12-29, the owner: "an older transcript"). */
  function newestTurns(turns, all) {
    var last = (turns || [])[(turns || []).length - 1], box = turnsEl, i, plain = function(t){ return stripMd(t).replace(/\s+/g, " ").trim(); };
    if (!last || !box || busy) return;
    for (i = box.children.length - 1; !all && i >= Math.max(0, box.children.length - 6); i--)
      if (box.children[i].textContent.replace(/\s+/g, " ").indexOf(plain(last.text)) >= 0) return;
    box.innerHTML = "";
    turns.slice(-20).forEach(function(t){ addTurn(t.role, t.text); });
    toEnd();
  }
  function backHere() { catchUp = true; pollInFlight = false; poll(); }        /* a question the phone put to sleep half way never ends */
  function poll() {
    if (!surfaceId || pollInFlight ||
        document.visibilityState !== "visible") return;
    pollInFlight = true;
    apiRepair("/lexi-api/events", { surface_id: surfaceId, since: lastSeq, focused: document.hasFocus() })
      .then(function (r) {
        pollInFlight = false;
        if (!r.ok) return;
        /* Snapshot first: lease state current before events speak. */
        if (r.snapshot) applySnapshot(r.snapshot);
        handleEvents(r.events, false);
        if (catchUp && turnsEl && (r.events || []).length) toEnd();   /* missed while away: straight to the newest */
        if (catchUp && r.snapshot) newestTurns(r.snapshot.turns, r.truncated);
        catchUp = document.visibilityState !== "visible";
        if (r.arrive) arriveHere(r.arrive);
      }).catch(function () { pollInFlight = false; });
  }

  /* Explicit location API for host apps (spec 9.6). Apps call this when
     their route/record changes; Lexi never scrapes the page. */
  window.LexiWidget = {
    app: APP,
    page: screenName,
    arrive: arriveHere,
    reportLocation: function (loc) {
      reportedLocation = loc || null;
      if (surfaceId)
        api("/lexi-api/surface", { action: "location",
          surface_id: surfaceId, location: currentLocation() })
          .catch(function () {});
    },
    expand: function () { expand(true); },
    collapse: function () { expand(false); },
    minimize: function () { minimize(); }
  };
  window.addEventListener("hashchange", function () { heartbeat(false); });
  pageHere();
  window.addEventListener("pageshow", function (e) { pageHere(); if (e.persisted) backHere(); });
  window.addEventListener("pagehide", pageGone);
  setInterval(pageHere, 600000);                       /* still open, also after a day */
  window.addEventListener("popstate", function () { heartbeat(false); });
  window.addEventListener("focus", function () { heartbeat(false, true); });
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState !== "visible") { catchUp = true; nowPlaying().clear(); }
    else backHere();
    heartbeat(false, document.visibilityState === "visible");
  });

  function start() {
    token = authToken();
    if (!token) return;   /* not signed in to this app: stay out of the way */
    if (!document.body) {
      document.addEventListener("DOMContentLoaded", start);
      return;
    }
    whose = personHere();
    build();
    root.style.visibility = "hidden";                   /* seen when she really is here: she came up and went away again (2026-12-29) */
    attach(1500);
  }
  /* A phone often opens an app before its connection is there: she used to stay away until it was opened again (2026-12-29). */
  function attach(wait) {
    register().catch(function () { return false; }).then(function (ok) {
      if (!ok) {
        root.style.display = "none";
        setTimeout(function again() {
          var now = authToken();
          if (!now || (refused && now === token)) { setTimeout(again, 4000); return; }
          token = now; whose = personHere();
          attach(Math.min(wait * 2, 60000));
        }, refused && authToken() && authToken() !== token ? 0 : wait);          /* another sign-in of the same person: at once */
        return;
      }
      root.style.visibility = "";
      if (!settings || settings.enabled !== false) root.style.display = "";
      var asked = DESK && { setup: "Help me set up", next: "What do I do next on this page?" }[
        new URLSearchParams(location.search).get("intent")];
      if (askedToShow() || arrived) greetedThisSurface = true;
      else if (asked) { greetedThisSurface = true; sendMessage(asked); }
      else if (expanded) greetOnOpen();
      setInterval(function () { if (surfaceId) heartbeat(false); else samePerson(); }, 5000);
      window.addEventListener("lexi:who", samePerson);   /* the app says someone signed in or out */
      setInterval(poll, 1500);
    });
  }
  /* Apps sign in after load; watch briefly for a token to appear. */
  /* (2026-12-25) it used to give up after a minute, so someone slow to sign in had no Lexi until the page was reloaded */
  var tries = 0;
  (function waitForSignIn() {
    if (authToken()) { start(); return; }
    setTimeout(waitForSignIn, tries++ < 60 ? 1000 : 4000);
  })();
})();
