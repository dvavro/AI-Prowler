/* Lexi floating widget (Sprint 1.5, spec 4.6 / LEX-040..043).
 *
 * One shared asset included by the seven AI-Prowler app shells (Jobs,
 * CRM, Service Desk, Estimator, HR Admin, HR Portal, Remote):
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
    remote: "Remote" };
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
      s.src = "/lexi/stage.js?v=live5";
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
  function authToken() {
    return tokenFrom(localStorage, "lexi_auth", function (o) { return o.token; }) ||
      tokenFrom(localStorage, "ap_auth", function (o) {
        return o.mode === "server" ? o.access_token : o.token; }) ||
      tokenFrom(localStorage, "crm_auth", function (o) {
        return o.mode === "server" ? o.access_token : o.token; }) ||
      tokenFrom(sessionStorage, "desk_token") ||
      tokenFrom(sessionStorage, "ap_remote", function (o) { return o.token; }) ||
      tokenFrom(localStorage, "hr_admin_token") || "";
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
  function routeLocation() {
    var loc = { app: APP, route: location.pathname + location.hash,
                screen: "", record: null };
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
      base.screen = reportedLocation.screen || base.screen;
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
        el.style.outline = "3px solid #0e7c86";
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
  function setState(state, caption) {
    stateEl.textContent = state;
    if (caption !== undefined && settings &&
        settings.captions_on !== false)
      captionEl.textContent = captionOf(caption);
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
     for as soon as its sound is here. A line starts moving only if the pictures
     will keep up; else that line shows her still photo. Never on phones. */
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
      if (!ok && v.face.failed) faceBackoffUntil = Date.now() + 10000;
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
          return currentVoice === tok && a.currentTime || 0; });
        a.onplay = function () {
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
    if (!expanded) expand(true, false);  /* button must be visible */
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

  function addTurn(role, text, seq) {
    /* Transcript order is server seq order, always (2026-12-19: the
       timeout answer rendered before the "You" turn when the
       message response beat the poll carrying the user turn). A
       late turn inserts before the first higher-seq turn instead
       of appending after its own answer. */
    var div = document.createElement("div");
    div.className = "lx-turn lx-" + role;
    if (seq) div.dataset.seq = seq;
    div.textContent = (role === "user" ? "You: " : "Lexi: ") + stripMd(text);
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
    turnsEl.scrollTop = turnsEl.scrollHeight;
    return div;
  }
  /* Instant echo (2026-12-20 live test): the asker's question shows when
     sent; the server's transcript event (with seq) replaces it. */
  function addEcho(text) {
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
  function renderCard(card) {
    pendingCard = card && card.type === "confirmation_card" ? card : null;
    cardEl.innerHTML = "";
    if (!card) return;
    if (card.type === "confirmation_card") {
      setState("Needs you", card.summary);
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
      cardEl.appendChild(approve); cardEl.appendChild(hold);
      expand(true);
    } else if (card.type === "confirmation_resolved") {
      pendingCard = null;
      addTurn("lexi", card.outcome === "held"
        ? "Held. Nothing sent." : "Approved.");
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
        cardEl.appendChild(sp);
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
      expand(true);

    } else if (card.type === "next_steps") {
      drawNextSteps(card);
      expand(true);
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
            if (!r.ok && item.route) window.location.href = item.route;
          }).catch(function () {
            if (item.route) window.location.href = item.route; });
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
      expand(true);
    } else if (card.type === "summary_open") {
      var route = card.item && card.item.intent && card.item.intent.route;
      if (route) window.location.href = route;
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
        expand(true);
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
            else if (offer.route) window.location.href = offer.route;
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
            window.location.href = route2; }
    } else if (card.type === "mode_choice") {
      expand(true);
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
                      b.textContent = "Clear"; }
    b.addEventListener("click", function () {
      if (b.dataset.armed) { rest(); clearTranscript(); return; }
      b.dataset.armed = "1"; b.textContent = "Tap again to clear";
      timer = setTimeout(rest, 4000);
    });
  }
  function resolveCard(path) {
    if (!pendingCard) return;
    apiRepair(path, { surface_id: surfaceId,
                action_id: pendingCard.action_id,
                approval_token: pendingCard.approval_token,
                method: "tap" }).then(function (r) {
      if (r.snapshot) applySnapshot(r.snapshot);
      (r.events || []).forEach(function (ev) { handleEvent(ev, true); });
      if (!r.ok) showNotice("That card could not be resolved. " +
                            "Nothing was sent. Please try again.");
      else renderCard(null);
    });
  }
  /* An app opens on the device where it was asked, nowhere else (David, 2026-12-23), see the panel. */
  function opensElsewhere(card, own) {
    if (!card || (card.type !== "navigation" && card.type !== "summary_open")) return false;
    var i = card.intent || (card.item && card.item.intent) || {};
    return !own && i.surface_id !== surfaceId;
  }
  function handleEvent(ev, own) {
    if (ev.seq) {
      /* Dedupe: same event can arrive via message response AND one or
         more overlapping polls; render each seq exactly once. */
      if (seenSeq[ev.seq]) return;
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
        if (targetedOther) {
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
    } else if (ev.type === "cleared") {
      wipeTranscript();
    } else if (ev.type === "card" || ev.type === "confirmation_request") {
      if (opensElsewhere(ev.card, own)) return;
      if (!catchUp || own) renderCard(ev.card);   /* one still waiting comes with the snapshot */
    } else if (ev.type === "state" && ev.settings) {
      /* A setting changed in another Lexi window: follow it here too. */
      if (ev.surface_id !== surfaceId && ev.settings_for === deviceClass())
        applySettings(ev.settings);
    } else if (ev.type === "state" && ev.mode !== undefined && settings) {
      settings.mode = ev.mode; applySettings(settings);
    }
  }
  function applySnapshot(snap) {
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
  /* "Show me" (David, 2026-12-23): scroll to the step's own button on this page and light it up. False when it isn't
     on the page, so the step's page is opened instead. */
  function showOnPage(id) {
    var el = id && document.getElementById(id);
    if (!el || root.contains(el)) return false;
    for (var d = el.closest("details"); d; d = d.parentElement && d.parentElement.closest("details")) d.open = true;
    if (!el.getClientRects().length) return false;
    if (window.innerWidth < 700) expand(false);          /* on a phone the panel would cover it */
    var calm = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
    el.scrollIntoView({ block: "center", behavior: calm ? "auto" : "smooth" });
    el.style.outline = "4px solid #e08a00";
    el.style.outlineOffset = "4px";
    if (!calm && el.animate) el.animate([{ outlineColor: "#e08a00" }, { outlineColor: "transparent" }, { outlineColor: "#e08a00" }],
      { duration: 900, iterations: 5 });
    clearTimeout(el.lexiShown);
    el.lexiShown = setTimeout(function () { el.style.outline = ""; el.style.outlineOffset = ""; }, 6000);
    return true;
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
      if (s.route) {
        var b = document.createElement("button");
        b.type = "button";
        var show = s.here && s.target && APP === "estimator";
        b.textContent = show ? "\uD83D\uDC49 Show me" : "Open " + (s.where || "it");
        if (!i) b.className = "lx-primary";
        b.setAttribute("aria-label", b.textContent + ": " + s.text);
        b.addEventListener("click", function () {
          if (show && showOnPage(s.target)) return;
          /* the step's own page: the Estimator opens it and lights up the same button as its Director does */
          var hash = s.route.indexOf("/estimator/#") === 0 ? s.route.slice(11) : "";
          if (APP === "estimator" && hash && s.target && hash.indexOf("?") < 0 && typeof window.estimatorShow === "function")
            window.estimatorShow(hash, s.target);
          else window.location.href = s.route; });
        row.appendChild(b);
      }
      cardEl.appendChild(row);
    });
    (card.projects || []).forEach(function (p) {
      var b = document.createElement("button");
      b.type = "button"; b.textContent = "Open " + p.title;
      b.addEventListener("click", function () { window.location.href = p.route; });
      cardEl.appendChild(b);
    });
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
      surface_id: surfaceId, text: text,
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
  function toggleTalk() {
    if (!voiceMode()) return;
    if (recording) { stopRecording(); return; }
    if (recordStarting) return;
    clearPendingSpeech();  /* talking supersedes queued speech */
    recordStarting = true;
    setState("Listening", "Listening -- press Stop when you're done.");
    startElapsed("Listening");
    talkBtn.textContent = "● Listening...";
    heartbeat(true);
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      recordStarting = false; stopElapsed();
      talkBtn.textContent = "🎤 Talk";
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
        talkBtn.textContent = "🎤 Talk";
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
      talkBtn.textContent = "■ Stop";
      setState("Listening");
    }).catch(function (err) {
      recordStarting = false; stopElapsed();
      talkBtn.textContent = "🎤 Talk";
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
    return { x: document.documentElement.clientWidth - (root.offsetWidth || 72) - 8, y: 60 + safe };
  }
  /* With room, the transcript sits BESIDE the Talk / typing controls (David,
     2026-12-22). The panel is kept inside the window wherever she is dragged. */
  function layoutPanel() {
    if (!panel) return;
    var vw = window.innerWidth, gap = sizePx() + 8;
    var w = vw >= 720 ? 660 : Math.min(330, vw - 16);
    var r = root.getBoundingClientRect(), vh = window.innerHeight, below = r.top + r.height / 2 < vh / 2;
    var room = (below ? vh - r.top : r.bottom) - gap - 8, left = r.left - 16, right = vw - r.right - 16;
    /* a large Lexi can leave too little room under or over her: then it opens beside her */
    var beside = size > 1 && room < 440 && Math.max(left, right) >= 300;
    if (beside) { w = Math.min(w, Math.max(left, right)); if (w < 560) w = Math.min(w, 330); }
    panel.classList.toggle("lx-wide", w >= 560);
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
  function expandedKey() {
    return "lexi_widget_expanded_" + APP + "_" + (userName || "me");
  }
  function expand(open, save) {
    expanded = open;
    panel.classList.toggle("lx-hidden", !open);
    bubble.setAttribute("aria-expanded", open ? "true" : "false");
    bubble.setAttribute("aria-label",
      "Lexi — tap to " + (open ? "minimize" : "open") + ", drag to move");
    if (save !== false) {
      try { localStorage.setItem(expandedKey(), open ? "1" : "0"); }
      catch (e) {}
    }
    /* Keep the whole widget inside the window when it grows. */
    var r = root.getBoundingClientRect();
    place(r.left, r.top, false);
    if (open && minBtn) minBtn.focus({ preventScroll: true });
    if (open) greetOnOpen();
  }
  function minimize() { expand(false); bubble.focus({ preventScroll: true }); }
  function restoreExpanded() {
    var v = null;
    try { v = localStorage.getItem(expandedKey()); } catch (e) {}
    expand(v === "1", false);   /* default: minimized bubble */
  }

  function build() {
    var css =
      "#lexiWidget{position:fixed;z-index:2147483647;font-family:system-ui," +
      "-apple-system,'Segoe UI',sans-serif;color:#16262c}" +
      "#lexiWidget .lx-hidden{display:none!important}" +
      "#lexiWidget .lx-bubble{width:64px;height:64px;border-radius:50%;" +
      "border:3px solid #0e7c86;background:#123c4a;padding:0;overflow:hidden;" +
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
      "#lexiWidget .lx-dot-live{background:#0e7c86}" +
      "#lexiWidget .lx-dot-needs{background:#b3261e}" +
      "#lexiWidget .lx-head{display:flex;align-items:center;gap:8px;" +
      "margin-bottom:4px}" +
      "#lexiWidget .lx-head .lx-title{font-weight:700;font-size:15px;flex:1}" +
      "#lexiWidget .lx-minimize{min-width:48px;min-height:48px;" +
      "font-size:22px;line-height:1;border-radius:12px;background:#e2f0f2;" +
      "font-weight:700}" +
      "#lexiWidget .lx-panel{box-sizing:border-box;position:absolute;bottom:72px;right:0;width:" +
      "min(330px,calc(100vw - 16px));max-height:min(520px,calc(100vh - 96px));" +
      "overflow:auto;background:#fff;border:1px solid #d7e2e6;" +
      "border-radius:14px;padding:12px;box-shadow:0 8px 28px rgba(0,0,0,.3)}" +
      "#lexiWidget .lx-state{font-weight:700;font-size:13px;color:#0e7c86}" +
      "#lexiWidget .lx-caption{font-size:15px;line-height:1.4;margin:6px 0;" +
        "display:-webkit-box;-webkit-line-clamp:3;" +
        "-webkit-box-orient:vertical;overflow:hidden}" +
      "#lexiWidget .lx-turns{display:flex;flex-direction:column;gap:6px;" +
      "max-height:180px;overflow:auto;margin:8px 0}" +
      "#lexiWidget .lx-body{display:flex;flex-direction:column}" +
      "#lexiWidget .lx-main{display:contents}" +
      "#lexiWidget .lx-side{order:1}" +
      "#lexiWidget .lx-main>.lx-below{order:2}" +
      "#lexiWidget .lx-sidehead{display:flex;align-items:center;" +
      "justify-content:space-between;font-weight:700;font-size:13px;color:#5a6d74}" +
      "#lexiWidget button.lx-clear{min-height:36px;padding:4px 10px;font-size:13px}" +
      "#lexiWidget button.lx-clear[data-armed]{background:#b3261e;border-color:#b3261e;color:#fff}" +
      "#lexiWidget .lx-wide .lx-body{display:grid;grid-template-columns:270px minmax(0,1fr);gap:14px}" +
      "#lexiWidget .lx-wide .lx-main{display:block}" +
      "#lexiWidget .lx-wide .lx-side{display:flex;flex-direction:column;" +
      "height:min(400px,calc(100vh - 190px));border-left:1px solid #d7e2e6;padding-left:14px}" +
      "#lexiWidget .lx-wide .lx-turns{flex:1 1 auto;min-height:80px;max-height:none}" +
      "#lexiWidget .lx-wide .lx-card{flex:0 1 auto;max-height:55%;overflow:auto}" +
      "#lexiWidget .lx-wide input[type=text]{flex-basis:100%}" +
      "#lexiWidget .lx-turn{padding:7px 10px;border-radius:10px;font-size:14px;" +
      "white-space:pre-wrap;line-height:1.4}" +
      "#lexiWidget .lx-user{background:#e2f0f2;align-self:flex-end}" +
      "#lexiWidget .lx-lexi{background:#eef3f4;align-self:flex-start}" +
      "#lexiWidget button:focus-visible,#lexiWidget input:focus-visible{outline:3px solid #0e7c86;outline-offset:2px}#lexiWidget button{min-height:44px;border-radius:9px;border:1px solid" +
      " #0e7c86;background:#fff;color:#123c4a;padding:7px 11px;font-size:14px;" +
      "cursor:pointer;margin:2px}" +
      "#lexiWidget button.lx-primary{background:#0e7c86;color:#fff}" +
      "#lexiWidget button[aria-pressed='true']{background:#0e7c86;color:#fff}" +
      "#lexiWidget .lx-row{display:flex;gap:6px;flex-wrap:wrap;align-items:center}" +
      "#lexiWidget input[type=text]{flex:1;min-height:44px;border:1px solid" +
      " #d7e2e6;border-radius:9px;padding:8px;font-size:15px;min-width:110px}" +
      "#lexiWidget .lx-sizes{gap:2px;flex-wrap:nowrap}" +
      "#lexiWidget .lx-sizes span{font-size:14px;margin-right:4px}" +
      "#lexiWidget .lx-sizes button{min-width:44px;padding:7px 4px}" +
      "#lexiWidget .lx-card-title{font-weight:700;color:#b3261e}" +
      "#lexiWidget .lx-next-title{color:#0b5d66}" +
      "#lexiWidget .lx-next{border-left:3px solid #d7e2e6;padding:2px 0 4px 9px;margin:8px 0;font-size:14px;line-height:1.4}" +
      "#lexiWidget .lx-next-here{border-left-color:#e08a00}" +
      "#lexiWidget .lx-next p{margin:0 0 4px}" +
      "#lexiWidget .lx-muted{color:#5a6d74;font-size:12px;line-height:1.4}" +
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
      '<span class="lx-state">Idle</span>' +
      '<button class="lx-minimize" aria-label="Minimize Lexi" ' +
      'title="Minimize Lexi">\u2013</button></div>' +
      '<div class="lx-body"><div class="lx-main">' +
      '<p class="lx-caption" aria-live="polite"></p>' +
      '<button class="lx-hear lx-primary lx-hidden" ' +
      'aria-label="Hear Lexi speak">🔊 Hear Lexi</button>' +
      '<p class="lx-muted lx-hear-hint lx-hidden">Sound is blocked ' +
      'until you interact with this panel — tap anywhere in it, ' +
      'or press Hear Lexi.</p>' +
      '<div class="lx-row lx-modes lx-below" role="group" aria-label="Mode">' +
      '<button data-mode="printed">Printed</button>' +
      '<button data-mode="voice">Voice</button>' +
      '<button data-mode="both">Text + Voice</button></div>' +
      '<div class="lx-row lx-below"><input type="text" placeholder="Type to Lexi…" ' +
      'aria-label="Type to Lexi"><button class="lx-talk lx-hidden">🎤 Talk' +
      '</button><button class="lx-send lx-primary">Send</button>' +
      '<button class="lx-stop">Stop</button></div>' +
      (APP === "estimator" ? '<div class="lx-row lx-below"><button type="button" class="lx-whatnext" ' +
        'title="The Director\u2019s next steps for this page">\uD83E\uDDED What do I do next?</button></div>' : "") +
      '<div class="lx-mic lx-row lx-below lx-hidden" role="group" aria-label="Microphone">' +
      '<span class="lx-mic-state" aria-live="polite">Microphone</span>' +
      '<button type="button" class="lx-mic-allow">Allow microphone</button>' +
      '<p class="lx-muted lx-mic-help" aria-live="polite"></p></div>' +
      '<div class="lx-row lx-sizes lx-below" role="group" aria-label="Lexi\u2019s size"><span>My size</span>' +
      [1, 2, 3, 4].map(function (n) {
        return '<button type="button" data-size="' + n + '" title="' + (n === 1 ? "Normal size" : n + " times as large") + '">' + n + 'X</button>';
      }).join("") + '</div>' +
      '<p class="lx-muted lx-below">Same Lexi as the panel and phone — drag me ' +
      'anywhere in this window. <a href="/lexi/" target="_blank" ' +
      'rel="noopener">Open full Lexi</a></p></div>' +
      '<div class="lx-side"><div class="lx-sidehead"><span>Conversation</span>' +
      '<button type="button" class="lx-clear">Clear</button></div>' +
      '<div class="lx-turns" aria-label="Transcript"></div>' +
      '<div class="lx-card"></div></div></div>' +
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
    inputEl = root.querySelector("input[type=text]");
    talkBtn = root.querySelector(".lx-talk");
    modeRow = root.querySelector(".lx-modes");
    dotEl = root.querySelector(".lx-dot");
    minBtn = root.querySelector(".lx-minimize");
    minBtn.addEventListener("click", minimize);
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
           completed tap (click below) starts sound instead. */
        if (e.pointerType === "touch" && isIOS()) return;
        tapUnlock(e);
      }, true);
      root.addEventListener("click", function (e) {
        if (isIOS() && !(e.target && e.target.closest &&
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
    bubble.addEventListener("pointermove", function (e) {
      if (!drag) return;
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
    window.addEventListener("resize", function () {
      drawSize();
      if (!dragged) { goHome(); return; }
      var r = root.getBoundingClientRect();
      place(r.left, r.top, false);   /* clamp at window edges on resize */
    });

    function send() {
      var text = inputEl.value; inputEl.value = "";
      sendMessage(text);
    }
    root.querySelector(".lx-send").addEventListener("click", send);
    inputEl.addEventListener("keydown", function (e) {
      if (e.key === "Enter") send();
    });
    talkBtn.addEventListener("click", toggleTalk);
    var nextBtn = root.querySelector(".lx-whatnext");
    if (nextBtn) nextBtn.addEventListener("click", function () {
      sendMessage("What do I do next on this page?"); });
    root.querySelector(".lx-stop").addEventListener("click", function () {
      stopSpeaking(); stopRecording(); setState("Idle");
    });
    modeRow.querySelectorAll("button").forEach(function (b) {
      b.addEventListener("click", function () {
        api("/lexi-api/settings", { device_class: deviceClass(),
          surface_id: surfaceId,
          patch: { mode: b.dataset.mode, enabled: true } })
          .then(function (r) { if (r.ok) applySettings(r.settings); });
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
  function register(repair) {
    return api("/lexi-api/surface", { action: "register", kind: "widget",
      app: APP, device_class: deviceClass(),
      client_surface_id: clientSurfaceId(),
      location: currentLocation(),
      visible: document.visibilityState === "visible",
      focused: document.hasFocus() }).then(function (r) {
      if (!r.ok) return false;
      surfaceId = r.surface_id;
      if (r.voice_pack) voicePack = r.voice_pack;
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
  function heartbeat(interaction, focusChanged) {
    if (!surfaceId) return;
    api("/lexi-api/surface", { action: "heartbeat",
      surface_id: surfaceId, busy: !!(recording || busy),
      visible: document.visibilityState === "visible",
      focused: document.hasFocus(), interaction: !!interaction,
      focus_changed: !!focusChanged,
      location: currentLocation() }).then(function (r) {
      if (r.ok && r.snapshot) applySnapshot(r.snapshot);
      else if (!r.ok) register(true);
    }).catch(function () {});
  }
  function poll() {
    if (!surfaceId || pollInFlight ||
        document.visibilityState !== "visible") return;
    pollInFlight = true;
    apiRepair("/lexi-api/events", { surface_id: surfaceId, since: lastSeq })
      .then(function (r) {
        pollInFlight = false;
        if (!r.ok) return;
        /* Snapshot first: lease state current before events speak. */
        if (r.snapshot) applySnapshot(r.snapshot);
        handleEvents(r.events, false);
        catchUp = document.visibilityState !== "visible";
      }).catch(function () { pollInFlight = false; });
  }

  /* Explicit location API for host apps (spec 9.6). Apps call this when
     their route/record changes; Lexi never scrapes the page. */
  window.LexiWidget = {
    app: APP,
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
  window.addEventListener("popstate", function () { heartbeat(false); });
  window.addEventListener("focus", function () { heartbeat(false, true); });
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState !== "visible") { catchUp = true; nowPlaying().clear(); }
    else poll();
    heartbeat(false, document.visibilityState === "visible");
  });

  function start() {
    token = authToken();
    if (!token) return;   /* not signed in to this app: stay out of the way */
    if (!document.body) {
      document.addEventListener("DOMContentLoaded", start);
      return;
    }
    build();
    register().then(function (ok) {
      if (!ok) { root.style.display = "none"; return; }
      if (expanded) greetOnOpen();
      setInterval(function () { heartbeat(false); }, 5000);
      setInterval(poll, 1500);
    });
  }
  /* Apps sign in after load; watch briefly for a token to appear. */
  var tries = 0;
  (function waitForSignIn() {
    if (authToken() || tries++ > 60) { start(); return; }
    setTimeout(waitForSignIn, 1000);
  })();
})();
