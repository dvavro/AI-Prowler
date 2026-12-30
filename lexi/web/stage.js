/* Lexi stage + viseme rig (Sprint 1.6, spec 10.5/10.6, LEX-044/045).
 *
 * ONE shared asset for the /lexi/ panel and the floating widget in the
 * seven apps: one continuous greeting-look stage (540x960, lip centre
 * x0.522/y0.644) with a CANONICAL HOME POSE hub (David 2026-12-19):
 * every scene change morphs current -> home pose -> next scene, so
 * Lexi always branches from one standard identical pose and never
 * flickers or hard-switches. Alive idle/listening/thinking loops are
 * built from that home pose (natural gentle smile, blink, slow drift,
 * mouth connected); canned clips morph in from home and back to home;
 * a browser viseme rig lip-syncs dynamic lines over the home base.
 * 2026-12-19 warp rig: David rejected the square sprite patch as
 * fake/unnatural (measured: even the sil tile differed from the home
 * pose by MAD 28.0, feather-ring MAD 33.8, ring colour offset up to
 * +15/+13/+17 RGB, so the patch edge showed). The rig now WARPS the
 * home pose itself (lower-face blendshape-like displacement, jaw,
 * cheeks, chin, lip corners) under a wide elliptical feather whose
 * displacement falls to zero at the boundary, with a drawn oral
 * cavity/teeth revealed through a feathered lip slit. Same pixels =
 * colour-matched by construction; no sprite tile is composited.
 * 2026-12-19 v2: David deployed the warp rig and judged it WORSE -
 * the drawn cavity was a thin dark horizontal slit at panel size
 * (mouthGeom ry ~7 stage px for typical shapes = ~3 display px at
 * the 130px panel stage, rx ~70 = a wide dark line, no photographic
 * lips/teeth). The rig now blends PHOTOGRAPHIC keyshapes: Lexi's
 * own lower face (lips/teeth/tongue/jaw/cheeks) extracted per
 * viseme from greeting/onboarding footage, upper-face template +
 * lip-centroid aligned to the home pose, ring colour-matched, in
 * media/lexi-keyshapes.jpg (5x3 tiles of the 360x338 rig region).
 * Continuous blendshape shape -> inverse-distance weights over the
 * 15 keyshapes (top 3), weighted-average composite under the same
 * wide elliptical feather (alpha -> 0 at the boundary, so no box).
 * No drawn cavity, no slit, lip thickness photographic. If the
 * atlas has not loaded, the warp fallback runs WITHOUT the slit.
 * 2026-12-19 v3 stabilized Tier-1: David deployed v2 - mouth
 * better, but lower chin and nose wiggle/twitch while talking.
 * Measured: keyshape tiles carry nose dy -19..+10px, chin dy
 * 0..+15px, jaw dx 0..+15px vs the home pose, and the v2 mask
 * ellipse covered nose/chin/jaw at alpha=1, so blending moved
 * the whole lower face. V3 atlas (lexi-keyshapes-v3.jpg) is
 * TPS-warped anchoring nose/jaw/chin toward home geometry
 * (lexi/build_keyshapes_v3.py), and the runtime mask is now
 * mouth-only (superellipse + nose/chin/jaw guards, alpha=0 at
 * nose tip/base, chin and jaw), with a 35ms low-pass on blend
 * weights and amplitude caps. Proof frame-diff (30fps speech
 * sim): nose 4.73 -> 0.11, chin 5.21 -> 0.07 mean abs diff;
 * mouth interior height max 59 -> 48px (openness mostly
 * preserved, jaw-drop squeeze is the trade). Zero credits.
 *
 * Dynamic lip-sync timing honesty: OS speechSynthesis exposes no
 * phoneme timing and no audio stream. The rig therefore PREDICTS a
 * viseme track from text (grapheme->phoneme rules + duration model)
 * and RE-ANCHORS it to word-boundary events where the browser fires
 * them; where it does not, the predicted track runs from utterance
 * start and is scaled to the utterance end. The same rig accepts an
 * external viseme track (setExternalTrack) so a future generated-
 * audio alignment (e.g. a local voice clone) can drive it with true
 * phoneme timing without redoing the avatar. Captions stay exact.
 * Animation consumes zero AI credits at runtime; no model download.
 * 2026-12-20 pause gating (David: lips moved during pauses): explicit
 * sil pause segments per punctuation, no coarticulation/smoothing
 * across a pause, amplitude decay into it, and the track clock is
 * HELD inside the pause until the TTS word-boundary for the next
 * word (bounded grace if boundaries never fire), so predicted time
 * can never run ahead into the next words while TTS is still paused.
 */
(function (global) {
  "use strict";

  var STAGE = { width: 540, height: 960, lipX: 0.522, lipY: 0.644,
                mouthBox: { x: 172, y: 548, w: 220, h: 140 } };
  var CLIPS = {
    greeting: "/lexi/media/lexi-greeting.mp4",
    morning_briefing: "/lexi/media/lexi-morning-briefing.mp4",
    onboarding_opener: "/lexi/media/lexi-onboarding-opener.mp4",
    done: "/lexi/media/lexi-done-sent.mp4",
    held: "/lexi/media/lexi-held-nothing-sent.mp4",
    offline: "/lexi/media/lexi-offline-line.mp4"
    /* confirmation clip intentionally absent: viseme retake pending */
  };
  var LOOPS = {
    idle: "/lexi/media/lexi-idle-loop.mp4?v=idle2",
    listening: "/lexi/media/lexi-listening-loop.mp4",
    thinking: "/lexi/media/lexi-thinking-loop.mp4"
  };
  var BASE_IMG = "/lexi/media/lexi-stage-base.jpg";
  /* Canonical home pose: the one standard pose every transition
     routes through (greeting frame 204, t=8.50s; see manifest). */
  var HOME_POSE = "/lexi/media/lexi-home-pose.jpg";
  var TRANSITION_MS = 600;
  /* Canned clips have different backgrounds/poses in the source
     footage, so branching out of home into a clip morphs longer
     (950ms) to mask the background change (David 2026-12-19: still
     saw screen switches with a 600ms clip reveal). */
  var CLIP_TRANSITION_MS = 950;
  /* Pure transition plan (unit-tested): any scene change branches
     through the home pose; staying in the same scene is a no-op. */
  function transitionPlan(from, to) {
    if (from === to) return [to];
    return [from, "home", to];
  }
  var SPRITE = "/lexi/media/lexi-viseme-sprite.jpg";
  /* Photographic keyshape atlas (v3 stabilized): 5x3 tiles, each
     the full 360x338 rig region, TPS-warped at build time so
     nose/jaw/chin anchor to the canonical home geometry
     (lexi/build_keyshapes_v3.py). V2 atlas kept on disk for
     rollback; only the mouth region is ever composited (mask
     below), so nose/chin/jaw in the composite are home pixels. */
  var KEYSHAPES = "/lexi/media/lexi-keyshapes-v3.jpg";
  var KEY_TILE = { w: 360, h: 338, cols: 5 };
  /* Sprite tiles (5x3, 220x140 each), extracted from greeting-look
     footage; see lexi/media_manifest.json for source clip/time and
     measured mouth metrics per shape. */
  var VISEMES = ["sil", "PP", "FF", "TH", "DD", "kk", "CH", "SS",
                 "nn", "RR", "aa", "E", "I", "O", "U"];
  var OPENNESS = { sil: 0, PP: 0, FF: 0.15, TH: 0.3, DD: 0.35, kk: 0.45,
                   CH: 0.4, SS: 0.2, nn: 0.05, RR: 0.4, aa: 1, E: 0.45,
                   I: 0.3, O: 0.8, U: 0.55 };

  /* Blendshape-like targets per viseme (pure, unit-tested).
     open=lip separation, wide=corner stretch (+smile / -pucker),
     round=lip rounding, press=bilabial closure, teeth=teeth show,
     jaw=jaw drop, cheek=cheek raise. The renderer interpolates
     these CONTINUOUSLY (coarticulation), never crossfades pictures,
     so there is no double-mouth ghosting. */
  var SHAPES = {
    sil: { open: 0,    wide: 0.15, round: 0,    press: 0.1, teeth: 0,    jaw: 0,    cheek: 0.1 },
    PP:  { open: 0,    wide: 0,    round: 0.1,  press: 1,   teeth: 0,    jaw: 0,    cheek: 0 },
    FF:  { open: 0.12, wide: 0.25, round: 0,    press: 0.3, teeth: 0.9,  jaw: 0.08, cheek: 0.1 },
    TH:  { open: 0.22, wide: 0.3,  round: 0,    press: 0,   teeth: 0.7,  jaw: 0.15, cheek: 0.1 },
    DD:  { open: 0.28, wide: 0.35, round: 0,    press: 0,   teeth: 0.55, jaw: 0.22, cheek: 0.15 },
    kk:  { open: 0.38, wide: 0.2,  round: 0,    press: 0,   teeth: 0.25, jaw: 0.35, cheek: 0.1 },
    CH:  { open: 0.3,  wide: -0.1, round: 0.45, press: 0,   teeth: 0.35, jaw: 0.25, cheek: 0.15 },
    SS:  { open: 0.14, wide: 0.55, round: 0,    press: 0,   teeth: 0.95, jaw: 0.08, cheek: 0.25 },
    nn:  { open: 0.08, wide: 0.3,  round: 0,    press: 0.1, teeth: 0.4,  jaw: 0.05, cheek: 0.1 },
    RR:  { open: 0.32, wide: 0,    round: 0.4,  press: 0,   teeth: 0.3,  jaw: 0.28, cheek: 0.1 },
    aa:  { open: 1,    wide: 0.25, round: 0,    press: 0,   teeth: 0.35, jaw: 1,    cheek: 0.15 },
    E:   { open: 0.42, wide: 0.75, round: 0,    press: 0,   teeth: 0.8,  jaw: 0.38, cheek: 0.45 },
    I:   { open: 0.3,  wide: 0.9,  round: 0,    press: 0,   teeth: 0.85, jaw: 0.25, cheek: 0.6 },
    O:   { open: 0.78, wide: -0.35, round: 0.9, press: 0,   teeth: 0.2,  jaw: 0.72, cheek: 0.05 },
    U:   { open: 0.48, wide: -0.55, round: 1,   press: 0,   teeth: 0.15, jaw: 0.4,  cheek: 0 }
  };
  var SHAPE_KEYS = ["open", "wide", "round", "press", "teeth", "jaw", "cheek"];
  /* Speaking-neutral: where the mouth rests BETWEEN words. A short
     inter-word sil must not slam the mouth shut every word (the old
     rig closed fully for 45ms between words = chattering). */
  var NEUTRAL = { open: 0.16, wide: 0.3, round: 0, press: 0,
                  teeth: 0.3, jaw: 0.12, cheek: 0.15 };
  /* Warp region + anchors on the 540x960 stage (lip centre
     282,618; smile width measured 164px; eye centroids measured
     from the home pose). Displacement and mask alpha both fall to
     zero at the elliptical boundary: no edge, no box. */
  var RIG = { x: 102, y: 470, w: 360, h: 338, cx: 282, cy: 640,
              rx: 178, ry: 168, lipY: 618, mouthHalf: 82,
              featherInner: 0.52,
              eyes: [{ x: 234, y: 368, rx: 40, ry: 22 },
                     { x: 349, y: 372, rx: 40, ry: 22 }] };
  function clamp01(v) { return Math.max(0, Math.min(1, v)); }
  function smoothstep(a, b, v) {
    var t = clamp01((v - a) / (b - a)); return t * t * (3 - 2 * t);
  }
  function gauss(v, sigma) { var q = v / sigma; return Math.exp(-q * q); }
  function mixShape(a, b, t) {
    var out = {};
    SHAPE_KEYS.forEach(function (k) { out[k] = a[k] + (b[k] - a[k]) * t; });
    return out;
  }
  /* Target shape at time t with coarticulation: anticipates the
     next viseme in the last 45ms, keeps inter-word sil near
     speaking-neutral, scales amplitude by amp (rate/energy). */
  function shapeAt(track, t, amp) {
    amp = amp == null ? 1 : Math.max(0.4, Math.min(1.3, amp));
    if (!track || !track.length) return mixShape(SHAPES.sil, SHAPES.sil, 0);
    var idx = -1;
    for (var i = 0; i < track.length; i++)
      if (t >= track[i].start && t < track[i].end) { idx = i; break; }
    if (idx < 0) return mixShape(SHAPES.sil, SHAPES.sil, 0);
    var e = track[idx], target = SHAPES[e.viseme] || SHAPES.sil;
    var remain = e.end - t, next = track[idx + 1];
    if (e.viseme === "sil" && e.pause) {
      /* Real punctuation pause: mouth fully closed (sil), held.
         No anticipation of the next word across the pause --
         that 45ms lookahead was lips opening while TTS paused. */
      target = mixShape(SHAPES.sil, SHAPES.sil, 0);
    } else if (e.viseme === "sil") {
      var dur = e.end - e.start;
      /* Only a real pause (>180ms) fully closes the mouth. */
      target = mixShape(NEUTRAL, SHAPES.sil, smoothstep(0.06, 0.18, dur));
    } else if (next && next.pause && remain < 0.08) {
      /* Amplitude decay into the pause: last 80ms ramp to sil so
         the mouth settles shut instead of freezing mid-shape. */
      target = mixShape(target, SHAPES.sil,
                        (1 - remain / 0.08) * 0.9);
    } else if (next && remain < 0.045) {
      var nt = SHAPES[next.viseme] || SHAPES.sil;
      if (next.viseme === "sil" && next.end - next.start < 0.18) nt = NEUTRAL;
      target = mixShape(target, nt, (1 - remain / 0.045) * 0.35);
    }
    /* Reopen ramp: first 60ms after a pause opens gradually. */
    var prev = track[idx - 1];
    var reopen = (prev && prev.pause && e.viseme !== "sil")
      ? 0.3 + 0.7 * smoothstep(0, 0.06, t - e.start) : 1;
    /* Amplitude: faster speech = smaller excursions; stressed
       (longer) vowels open wider. Press (closure) never scales
       down or bilabials stop landing. */
    var stress = e.viseme === "aa" || e.viseme === "O"
      ? 0.85 + 0.3 * clamp01((e.end - e.start) / 0.14) : 1;
    var out = mixShape(target, target, 0);
    out.open *= amp * stress * reopen; out.jaw *= amp * stress * reopen;
    out.wide = NEUTRAL.wide + (out.wide - NEUTRAL.wide) * amp;
    out.cheek *= amp;
    return out;
  }
  /* Critically-damped-ish exponential smoothing. Press lands fast
     (tau 28ms) so PP closure is visible; jaw is slower (tau 70ms)
     so it does not jitter per phoneme. */
  var SHAPE_TAU = { open: 0.045, wide: 0.055, round: 0.055, press: 0.028,
                    teeth: 0.05, jaw: 0.07, cheek: 0.08 };
  function smoothShape(prev, target, dt, opts) {
    /* Segment-aware: closing into a pause is faster (tau x0.5)
       so smoothing never smears speech shape across the pause. */
    var tauScale = (opts && opts.pause) ? 0.32 : 1;
    var out = {};
    SHAPE_KEYS.forEach(function (k) {
      var a = 1 - Math.exp(-Math.max(0, dt) / (SHAPE_TAU[k] * tauScale));
      out[k] = prev[k] + (target[k] - prev[k]) * a;
    });
    return out;
  }
  /* Blendshape shape -> photographic keyshape weights (pure,
     unit-tested): inverse-distance over the 15 viseme targets in
     weighted parameter space, top 3, normalised. Coarticulation
     falls out of shapeAt/smoothShape continuity: weights move
     smoothly, never snap or crossfade on a timer. */
  var KEY_W = { open: 1.7, wide: 0.8, round: 1.0, press: 1.3,
                teeth: 0.7, jaw: 1.0, cheek: 0.4 };
  function keyWeights(s) {
    var scored = VISEMES.map(function (v) {
      var t = SHAPES[v], d2 = 0;
      SHAPE_KEYS.forEach(function (k) {
        var d = (s[k] - t[k]) * KEY_W[k]; d2 += d * d;
      });
      return { viseme: v, w: Math.exp(-d2 / 0.07) };
    }).sort(function (a, b) { return b.w - a.w; }).slice(0, 3);
    var sum = scored.reduce(function (a, e) { return a + e.w; }, 0) || 1;
    return scored.map(function (e) {
      return { viseme: e.viseme, weight: e.w / sum };
    });
  }
  /* V3 amplitude cap (pure, unit-tested): extreme excursions are
     what dragged displaced v2 tiles (U nose -19px) across the
     face. Open/jaw/wide/round are capped; press/teeth untouched
     so bilabial closure and teeth show still land. */
  function capShape(s) {
    var out = mixShape(s, s, 0);
    out.open = Math.min(out.open, 0.98);
    out.jaw = Math.min(out.jaw, 0.9);
    out.wide = Math.max(-0.5, Math.min(0.85, out.wide));
    out.round = Math.min(out.round, 0.92);
    return out;
  }
  /* Cap any single keyshape's weight; the excess goes to sil
     (the home pose itself), never to another displaced tile. */
  var KEY_WEIGHT_CAP = 0.92;
  function capWeights(list) {
    var out = list.map(function (e) {
      return { viseme: e.viseme, weight: e.weight }; });
    var top = null;
    out.forEach(function (e) {
      if (!top || e.weight > top.weight) top = e; });
    if (top && top.weight > KEY_WEIGHT_CAP) {
      var excess = top.weight - KEY_WEIGHT_CAP;
      top.weight = KEY_WEIGHT_CAP;
      var sil = null;
      out.forEach(function (e) { if (e.viseme === "sil") sil = e; });
      if (sil) sil.weight += excess;
      else out.push({ viseme: "sil", weight: excess });
    }
    var sum = out.reduce(function (a, e) { return a + e.weight; }, 0) || 1;
    out.forEach(function (e) { e.weight /= sum; });
    return out;
  }
  /* Temporal low-pass on blend weights (tau 35ms, pure): the
     shape smoothing alone still let weight share jump between
     tiles frame to frame (the visible twitch). Returns a
     VISEMES-aligned array, normalised. Coarticulation is
     retained: shapeAt anticipation + this filter only lag the
     share shift by ~1 frame at 30fps. */
  var KEY_WEIGHT_TAU = 0.035;
  function smoothWeights(prev, targetList, dt, opts) {
    var target = VISEMES.map(function () { return 0; });
    targetList.forEach(function (e) {
      var i = VISEMES.indexOf(e.viseme);
      if (i >= 0) target[i] += e.weight;
    });
    if (!prev) return target;
    var tau = (opts && opts.pause) ? KEY_WEIGHT_TAU * 0.4
                                   : KEY_WEIGHT_TAU;
    var a = 1 - Math.exp(-Math.max(0, dt) / tau);
    var out = prev.map(function (w, i) {
      return w + (target[i] - w) * a; });
    var sum = out.reduce(function (x, y) { return x + y; }, 0) || 1;
    return out.map(function (w) { return w / sum; });
  }
  /* V3 mouth-only mask (pure, unit-tested): superellipse over
     the lips/teeth/tongue only. Alpha is 0 at the nose tip
     (282,552), nose base (282,562), chin (282,672) and ~0.06
     at the jaw outline (212/352,642); ~1 at lip centre and
     lower lip, ~0.81 at the lip corners. The v2 ellipse gave
     alpha=1 at all of those - that was the wiggle. */
  var MOUTH_MASK = { cx: 282, cy: 614, rx: 112, ry: 52,
                     featherInner: 0.62 };
  function maskAlphaAt(x, y) {
    var nx = (x - MOUTH_MASK.cx) / MOUTH_MASK.rx;
    var ny = (y - MOUTH_MASK.cy) / MOUTH_MASK.ry;
    var r = Math.pow(Math.pow(Math.abs(nx), 3) +
                     Math.pow(Math.abs(ny), 3), 1 / 3);
    var a = (1 - smoothstep(MOUTH_MASK.featherInner, 1.0, r)) *
            smoothstep(556, 576, y) *      /* nose guard */
            (1 - smoothstep(648, 670, y)); /* chin guard */
    [[212, 642], [352, 642]].forEach(function (j) {
      var dx = x - j[0], dy = y - j[1];
      a *= 1 - 0.92 * Math.exp(-(dx * dx + dy * dy) / 900);
    });                                    /* jaw guard */
    return a;
  }
  /* Lower-face displacement field (stage px). Zero at the mask
     boundary by construction (fall factor), so the warped layer
     meets the untouched home pose with no discontinuity. */
  function displacementAt(x, y, s) {
    var nx = (x - RIG.cx) / RIG.rx, ny = (y - RIG.cy) / RIG.ry;
    var r = Math.sqrt(nx * nx + ny * ny);
    var fall = 1 - smoothstep(0.55, 1.0, r);
    if (fall <= 0) return { dx: 0, dy: 0 };
    var side = x >= RIG.cx ? 1 : -1, ax = Math.abs(x - RIG.cx);
    var dx = 0, dy = 0;
    /* Jaw drop: everything below the lip line travels down,
       most at the chin, easing out into the neck. */
    var below = smoothstep(RIG.lipY - 8, RIG.lipY + 58, y) *
                (1 - 0.72 * smoothstep(724, 806, y));
    dy += s.jaw * 13.5 * below * gauss(x - RIG.cx, 128);
    dy += s.jaw * 4 * gauss(y - 706, 42) * gauss(x - RIG.cx, 72); /* chin */
    /* Lip parting + bilabial press. */
    dy -= s.open * 4.5 * gauss(y - (RIG.lipY - 15), 17) * gauss(x - RIG.cx, 84);
    dy += s.open * 7 * gauss(y - (RIG.lipY + 17), 19) * gauss(x - RIG.cx, 84);
    dy += s.press * 3.2 * gauss(y - (RIG.lipY - 13), 13) * gauss(x - RIG.cx, 76);
    dy -= s.press * 3.2 * gauss(y - (RIG.lipY + 15), 13) * gauss(x - RIG.cx, 76);
    /* Mouth corners: stretch wide or pull in to round/pucker. */
    dx += side * (s.wide * 10 - s.round * 13) *
          gauss(ax - 78, 36) * gauss(y - RIG.lipY, 32);
    dy -= s.wide * 2.5 * gauss(ax - 80, 34) * gauss(y - RIG.lipY, 30);
    /* Cheeks rise with smile vowels; slight outward fullness. */
    dy -= s.cheek * 5 * gauss(ax - 96, 48) * gauss(y - 558, 48);
    dx += side * s.cheek * 2 * gauss(ax - 100, 50) * gauss(y - 575, 55);
    /* Nasolabial softening with jaw opening. */
    dy += s.jaw * 2 * gauss(ax - 62, 30) * gauss(y - 585, 40);
    return { dx: dx * fall, dy: dy * fall };
  }
  /* Deterministic blink schedule: 180ms blink every ~3.4s, phase
     offset per stage so surfaces do not blink in lockstep. */
  function blinkAt(elapsed, phase) {
    var period = 3.4, t = (elapsed + (phase || 0)) % period;
    if (t > 0.18) return 0;
    return Math.sin(Math.PI * t / 0.18);
  }

  /* ---------- grapheme -> viseme track (pure, unit-tested) ---------- */
  var DIGITS = ["zero", "one", "two", "three", "four", "five", "six",
                "seven", "eight", "nine"];
  function expandNumbers(text) {
    return String(text).replace(/\d/g, function (d) {
      return " " + DIGITS[+d] + " ";
    });
  }
  /* Small exception dictionary for words the rules mangle; values are
     viseme sequences. Everything else goes through the rules below. */
  var LEXICON = {
    "the": ["TH", "aa"], "a": ["aa"], "i": ["aa", "I"],
    "you": ["I", "U"], "your": ["I", "O", "RR"], "are": ["aa", "RR"],
    "to": ["DD", "U"], "two": ["DD", "U"], "one": ["U", "nn"],
    "of": ["aa", "FF"], "have": ["aa", "FF"], "said": ["SS", "E", "DD"],
    "says": ["SS", "E", "SS"], "busy": ["PP", "I", "SS", "I"],
    "business": ["PP", "I", "SS", "nn", "E", "SS"],
    "morning": ["nn", "O", "RR", "nn", "I", "kk"],
    "tomorrow": ["DD", "U", "nn", "aa", "RR", "O"],
    "customer": ["kk", "aa", "SS", "DD", "U", "nn", "RR"],
    "customers": ["kk", "aa", "SS", "DD", "U", "nn", "RR", "SS"],
    "invoice": ["I", "nn", "FF", "O", "I", "SS"],
    "schedule": ["SS", "kk", "E", "CH", "U", "DD"],
    "ai": ["E", "I"], "prowler": ["PP", "RR", "aa", "U", "DD", "RR"],
    "lexi": ["DD", "E", "kk", "SS", "I"],
    "hi": ["aa", "I"], "she": ["CH", "I"], "he": ["I"],
    "we": ["U", "I"], "me": ["PP", "I"], "be": ["PP", "I"],
    "found": ["FF", "aa", "U", "nn", "DD"], "three": ["TH", "RR", "I"]
  };
  function wordVisemes(word) {
    var w = word.toLowerCase().replace(/[^a-z]/g, "");
    if (!w) return [];
    if (LEXICON[w]) return LEXICON[w].slice();
    var out = [], i = 0;
    function push(v) { if (out[out.length - 1] !== v) out.push(v); }
    while (i < w.length) {
      var two = w.substr(i, 2), three = w.substr(i, 3), c = w[i];
      if (three === "tch") { push("CH"); i += 3; continue; }
      if (two === "sh" || two === "ch" || two === "zh") { push("CH"); i += 2; continue; }
      if (two === "th") { push("TH"); i += 2; continue; }
      if (two === "ph") { push("FF"); i += 2; continue; }
      if (two === "wh") { push("U"); i += 2; continue; }
      if (two === "ck") { push("kk"); i += 2; continue; }
      if (two === "ng") { push("kk"); i += 2; continue; }
      if (two === "qu") { push("kk"); push("U"); i += 2; continue; }
      if (two === "ee" || two === "ea" || two === "ie") { push("I"); i += 2; continue; }
      if (two === "ai" || two === "ay" || two === "ei") { push("E"); push("I"); i += 2; continue; }
      if (two === "oa" || two === "ow" && i === w.length - 2) { push("O"); i += 2; continue; }
      if (two === "oo") { push("U"); i += 2; continue; }
      if (two === "ou" || two === "ow") { push("aa"); push("U"); i += 2; continue; }
      if (two === "au" || two === "aw") { push("O"); i += 2; continue; }
      if (two === "oi" || two === "oy") { push("O"); push("I"); i += 2; continue; }
      if (two === "er" || two === "ir" || two === "ur") { push("RR"); i += 2; continue; }
      if (two === "ar") { push("aa"); push("RR"); i += 2; continue; }
      if (two === "or") { push("O"); push("RR"); i += 2; continue; }
      if (c === "e" && i === w.length - 1 && w.length > 2) { i += 1; continue; }
      if ("pbm".indexOf(c) >= 0) push("PP");
      else if ("fv".indexOf(c) >= 0) push("FF");
      else if ("td".indexOf(c) >= 0) push("DD");
      else if (c === "n" || c === "l") push("nn");
      else if ("kgcqx".indexOf(c) >= 0) { push("kk"); if (c === "x") push("SS"); }
      else if (c === "j") push("CH");
      else if ("sz".indexOf(c) >= 0) push("SS");
      else if (c === "r") push("RR");
      else if (c === "w") push("U");
      else if (c === "y") push("I");
      else if (c === "h") { /* breath: no mouth shape of its own */ }
      else if (c === "a") push("aa");
      else if (c === "e") push("E");
      else if (c === "i") push("I");
      else if (c === "o") push("O");
      else if (c === "u") push("U");
      i += 1;
    }
    return out.length ? out : ["aa"];
  }
  var DUR = { PP: 0.075, DD: 0.07, kk: 0.075, CH: 0.095, FF: 0.09,
              TH: 0.09, SS: 0.1, nn: 0.08, RR: 0.09, aa: 0.12, E: 0.11,
              I: 0.1, O: 0.12, U: 0.11, sil: 0.045 };
  /* Explicit pause segments (seconds at rate 1, divided by rate).
     These are the TOTAL sil segment: the 45ms inter-word sil is
     merged into the pause, never stacked in front of it (the old
     track had word-sil NEUTRAL then a 160/300ms sil, so the mouth
     stayed speaking-open through the first part of every pause,
     and newlines/ellipsis were not pauses at all). */
  var PAUSE_DUR = { comma: 0.23, semicolon: 0.26, colon: 0.26,
                    period: 0.42, bang: 0.42, question: 0.42,
                    ellipsis: 0.6, newline: 0.6, paragraph: 0.75 };
  function pauseKind(tok) {
    if (tok === ",") return "comma";
    if (tok === ";") return "semicolon";
    if (tok === ":") return "colon";
    if (tok === ".") return "period";
    if (tok === "!") return "bang";
    if (tok === "?") return "question";
    if (tok === "..." || tok === "\u2026") return "ellipsis";
    if (/\n\s*\n/.test(tok)) return "paragraph";
    if (tok.indexOf("\n") >= 0) return "newline";
    return null;
  }
  /* Build a timed track. opts.rate = speechSynthesis rate (1 = normal).
     Entries: {viseme,start,end,word,wordIndex,charIndex,pause?} sec.
     charIndex is into the ORIGINAL text (digits are one token, not
     expanded in place) so TTS boundary charIndex maps exactly. */
  function visemesForText(text, opts) {
    opts = opts || {};
    var rate = opts.rate && opts.rate > 0 ? opts.rate : 1;
    var clean = String(text || "");
    var words = [], m,
        re = /\.\.\.|\u2026|\n[ \t]*\n|\n|\d|[A-Za-z']+|[,.;:!?]/g;
    while ((m = re.exec(clean)) !== null)
      words.push({ text: m[0], charIndex: m.index });
    var track = [], t = 0, wi = -1;
    function addPause(kind, w) {
      if (wi < 0) return;  /* leading punctuation: already closed */
      var want = PAUSE_DUR[kind] / rate;
      var last = track[track.length - 1];
      if (last && last.viseme === "sil") {
        /* Merge into the inter-word sil: total = want (or longer
           if a previous stronger pause already set it). */
        var total = Math.max(last.end - last.start, want);
        t += total - (last.end - last.start);
        last.end = last.start + total;
        last.pause = true; last.pauseKind = kind;
        return;
      }
      track.push({ viseme: "sil", start: t, end: t + want,
                   word: w.text, wordIndex: wi,
                   charIndex: w.charIndex, pause: true,
                   pauseKind: kind });
      t += want;
    }
    words.forEach(function (w) {
      var kind = pauseKind(w.text);
      if (kind) { addPause(kind, w); return; }
      wi += 1;
      var vs = /^\d$/.test(w.text) ? wordVisemes(DIGITS[+w.text])
                                   : wordVisemes(w.text);
      vs.forEach(function (v) {
        var d = (DUR[v] || 0.1) / rate;
        track.push({ viseme: v, start: t, end: t + d, word: w.text,
                     wordIndex: wi, charIndex: w.charIndex });
        t += d;
      });
      track.push({ viseme: "sil", start: t, end: t + DUR.sil / rate,
                   word: w.text, wordIndex: wi, charIndex: w.charIndex });
      t += DUR.sil / rate;
    });
    return { track: track, duration: t, words: wi + 1 };
  }
  /* Pause gate (pure): the track clock may not advance past the end
     of a punctuation pause until the TTS boundary for the next word
     confirms it started (confirmedWord >= that word). Bounded grace
     after the predicted pause end releases the gate when boundary
     events never fire (1.0s if boundaries have fired before, else
     0.45s), so the mouth can neither run ahead during a real TTS
     pause nor stick shut for the rest of the line. */
  function gateTrackTime(track, elapsed, confirmedWord, boundarySeen) {
    if (!track || !track.length) return elapsed;
    var grace = boundarySeen ? 1.0 : 0.45;
    for (var i = 0; i < track.length; i++) {
      var e = track[i];
      if (!e.pause) continue;
      var nextWord = -1;
      for (var j = i + 1; j < track.length; j++)
        if (track[j].viseme !== "sil") {
          nextWord = track[j].wordIndex; break; }
      if (nextWord < 0) continue;  /* trailing pause: nothing ahead */
      if (confirmedWord != null && confirmedWord >= nextWord) continue;
      if (elapsed >= e.end && elapsed < e.end + grace)
        return Math.max(e.start, e.end - 0.001);
      if (elapsed >= e.end + grace) continue;
    }
    return elapsed;
  }
  function entryAt(track, t) {
    if (!track) return null;
    for (var i = 0; i < track.length; i++)
      if (t >= track[i].start && t < track[i].end) return track[i];
    return null;
  }
  /* Re-anchor: word `wordIndex` actually started at `elapsed` sec.
     Shift that word and everything after it; optionally rescale the
     remaining durations by the observed/predicted pace (clamped). */
  function reanchorTrack(track, wordIndex, elapsed) {
    if (!track || !track.length) return track;
    var idx = -1;
    for (var i = 0; i < track.length; i++)
      if (track[i].wordIndex === wordIndex) { idx = i; break; }
    if (idx < 0) return track;
    var delta = elapsed - track[idx].start;
    if (Math.abs(delta) < 0.01) return track;
    /* Pace correction: if speech is running faster/slower than the
       prediction, stretch/compress what remains (0.7x..1.4x). */
    var predicted = track[idx].start, scale = 1;
    if (predicted > 0.4 && elapsed > 0.1)
      scale = Math.max(0.7, Math.min(1.4, elapsed / predicted));
    var out = track.slice(0, idx), t = elapsed;
    for (var j = idx; j < track.length; j++) {
      var e = track[j];
      /* Phase-lock snap to the boundary word; pace rescale applies
         to speech only -- pause durations stay absolute, or a slow
         start would stretch every later pause (and vice versa). */
      var d = (e.end - e.start) * (e.pause ? 1 : scale);
      out.push({ viseme: e.viseme, start: t, end: t + d, word: e.word,
                 wordIndex: e.wordIndex, charIndex: e.charIndex,
                 pause: !!e.pause, pauseKind: e.pauseKind });
      t += d;
    }
    return out;
  }
  function scaleTrackToDuration(track, total) {
    if (!track || !track.length || !(total > 0)) return track;
    var cur = track[track.length - 1].end;
    if (!(cur > 0)) return track;
    var s = total / cur;
    return track.map(function (e) {
      return { viseme: e.viseme, start: e.start * s, end: e.end * s,
               word: e.word, wordIndex: e.wordIndex,
               charIndex: e.charIndex, pause: !!e.pause,
               pauseKind: e.pauseKind };
    });
  }
  /* Validate/normalize an external (generated-audio alignment) track:
     [{viseme,start,end}] in seconds. Unknown visemes become sil. */
  function normalizeExternalTrack(entries) {
    if (!Array.isArray(entries)) return [];
    return entries.filter(function (e) {
      return e && isFinite(e.start) && isFinite(e.end) && e.end > e.start;
    }).map(function (e, i) {
      return { viseme: VISEMES.indexOf(e.viseme) >= 0 ? e.viseme : "sil",
               start: +e.start, end: +e.end, word: e.word || "",
               wordIndex: (e.wordIndex != null ? e.wordIndex : i),
               charIndex: e.charIndex || 0, pause: !!e.pause,
               pauseKind: e.pauseKind };
    }).sort(function (a, b) { return a.start - b.start; });
  }
  /* Lexi voice pack (2026-12-21): fit the text-predicted track onto the
     REAL word times heard in her generated audio ([[word,start,end]]).
     Each spoken word's visemes are squeezed into that word's real span;
     the mouth is closed (sil, pause) wherever she is silent. Words the
     recognizer heard differently are placed between their matched
     neighbours. Returns null when too little matches (caller then uses
     the old stretched guess). Pure; unit-tested. */
  function alignTrackToWords(track, words, total) {
    if (!track || !track.length || !Array.isArray(words) || !words.length)
      return null;
    function norm(s) {
      return String(s || "").toLowerCase().replace(/[^a-z0-9']/g, "")
        .replace(/^'+|'+$/g, "");
    }
    /* text words, in order */
    var groups = [], byWi = {};
    track.forEach(function (e) {
      if (e.viseme === "sil") return;
      var g = byWi[e.wordIndex];
      if (!g) {
        g = byWi[e.wordIndex] = { wi: e.wordIndex, text: e.word,
                                  charIndex: e.charIndex, entries: [],
                                  pred: 0, s: null, e: null };
        groups.push(g);
      }
      g.entries.push(e);
      g.pred += e.end - e.start;
    });
    if (!groups.length) return null;
    /* heard words, split like the text ("AI-Prowler" -> ai, prowler;
       "42" -> 4, 2), time shared by length */
    var heard = [];
    words.forEach(function (w) {
      var s = +w[1], e = +w[2];
      if (!(isFinite(s) && isFinite(e)) || e < s) return;
      var parts = String(w[0] || "").toLowerCase().match(/\d|[a-z']+/g) || [];
      parts = parts.map(norm).filter(Boolean);
      if (!parts.length) return;
      var len = parts.reduce(function (a, p) { return a + p.length; }, 0);
      var t = s;
      parts.forEach(function (p) {
        var d = (e - s) * p.length / len;
        heard.push({ text: p, s: t, e: t + d });
        t += d;
      });
    });
    if (!heard.length) return null;
    var DIG = ["zero","one","two","three","four","five","six","seven",
               "eight","nine"];
    function same(a, b) {
      if (a === b) return true;
      if (/^\d$/.test(a) && DIG[+a] === b) return true;
      if (/^\d$/.test(b) && DIG[+b] === a) return true;
      return a.length >= 4 && b.length >= 4 &&
             (a.indexOf(b) === 0 || b.indexOf(a) === 0);
    }
    /* LCS match text words <-> heard words */
    var n = groups.length, m = heard.length, i, j;
    var L = [];
    for (i = 0; i <= n; i++) { L.push(new Array(m + 1).fill(0)); }
    for (i = n - 1; i >= 0; i--)
      for (j = m - 1; j >= 0; j--)
        L[i][j] = same(norm(groups[i].text), heard[j].text)
          ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
    var matched = 0;
    i = 0; j = 0;
    while (i < n && j < m) {
      if (same(norm(groups[i].text), heard[j].text)) {
        groups[i].s = heard[j].s; groups[i].e = heard[j].e;
        matched++; i++; j++;
      } else if (L[i + 1][j] >= L[i][j + 1]) i++;
      else j++;
    }
    if (matched < Math.max(1, Math.ceil(n * 0.3))) return null;
    total = total > 0 ? total : heard[heard.length - 1].e;
    /* place unmatched runs between matched neighbours */
    i = 0;
    while (i < n) {
      if (groups[i].s != null) { i++; continue; }
      var k = i;
      while (k < n && groups[k].s == null) k++;
      var lo = i > 0 ? groups[i - 1].e : 0;
      var hi = k < n ? groups[k].s : total;
      var need = 0;
      for (j = i; j < k; j++) need += groups[j].pred;
      if (i === 0 && k < n) lo = Math.max(0, hi - need);
      if (k === n && i > 0) hi = Math.min(total, lo + need);
      var span = Math.max(0, hi - lo), t = lo;
      for (j = i; j < k; j++) {
        var d = need > 0 ? span * groups[j].pred / need : 0;
        groups[j].s = t; groups[j].e = t + d; t += d;
      }
      i = k;
    }
    /* build: words at their real times, sil (closed) between them */
    var out = [], prevEnd = 0;
    groups.forEach(function (g) {
      var s = Math.max(g.s, prevEnd), e = Math.max(g.e, s + 0.04);
      if (s - prevEnd > 0.001)
        out.push({ viseme: "sil", start: prevEnd, end: s, word: g.text,
                   wordIndex: g.wi, charIndex: g.charIndex,
                   pause: s - prevEnd >= 0.12 });
      var t = s, scale = (e - s) / (g.pred || 1);
      g.entries.forEach(function (x) {
        var d = (x.end - x.start) * scale;
        out.push({ viseme: x.viseme, start: t, end: t + d, word: g.text,
                   wordIndex: g.wi, charIndex: g.charIndex });
        t += d;
      });
      prevEnd = e;
    });
    if (total > prevEnd)
      out.push({ viseme: "sil", start: prevEnd, end: total, word: "",
                 wordIndex: groups[n - 1].wi, charIndex: 0, pause: true });
    return out;
  }
  function visemeAt(track, t) {
    if (!track || !track.length) return "sil";
    for (var i = 0; i < track.length; i++)
      if (t >= track[i].start && t < track[i].end) return track[i].viseme;
    return t < track[0].start ? "sil" : "sil";
  }
  /* State -> stage media mapping (one stage for every state). */
  function stateMedia(state) {
    switch (state) {
      case "Listening": return { kind: "loop", src: LOOPS.listening };
      case "Thinking": return { kind: "loop", src: LOOPS.thinking };
      case "Speaking": return { kind: "rig", src: LOOPS.idle };
      case "Text only": return { kind: "still", src: HOME_POSE };
      /* Offline: home-pose picture, never the idle-loop video --
         offline the video cannot load and an unloaded <video>
         paints opaque black over the picture (2026-12-20). */
      case "Offline": return { kind: "still", src: HOME_POSE };
      default: return { kind: "loop", src: LOOPS.idle }; /* Idle, Needs you */
    }
  }

  /* ---------- stage renderer (browser only) ---------- */
  function createStage(container, opts) {
    opts = opts || {};
    var doc = container.ownerDocument;
    /* Do NOT force position:relative: the widget stage is an
       absolutely-positioned span filling the bubble; forcing
       relative collapsed it to zero height and Lexi's picture was
       blank in the apps (CRM report 2026-12-19). Only establish a
       positioning context when the host left it static. */
    var pos = "";
    try { pos = getComputedStyle(container).position; } catch (e) {}
    if (!pos || pos === "static") container.style.position = "relative";
    container.style.display = "block";
    if (!container.clientWidth || !container.clientHeight) {
      container.style.width = "100%"; container.style.height = "100%";
    }
    container.style.overflow = "hidden";
    if (!container.style.background) container.style.background = "#dfe9ec";
    function layer(tag) {
      var el = doc.createElement(tag);
      el.style.cssText = "position:absolute;inset:0;width:100%;height:100%;" +
        "object-fit:cover;object-position:center;display:block;" +
        "opacity:0;transition:opacity " + TRANSITION_MS + "ms " +
          "cubic-bezier(.4,0,.2,1),transform " + TRANSITION_MS + "ms " +
          "cubic-bezier(.4,0,.2,1);pointer-events:none";
      container.appendChild(el); return el;
    }
    /* Home-pose picture is rendered FIRST and stays under every
       layer: if video/rig/media ever fails, Lexi's picture remains
       (never a blank box). */
    var img = layer("img"); img.alt = "Lexi";
    img.style.opacity = "1"; img.style.zIndex = "0";
    /* Fallback chain + retry: offline/tunnel hiccup must still
       show Lexi's picture (home pose -> stage base -> portrait ->
       icon, all SW-cached), never a dark rectangle. On 'online'
       a broken picture retries from the top of the chain. */
    var HOME_CHAIN = [HOME_POSE, BASE_IMG, "/lexi/portrait.png",
                      "/lexi/icon-512.png"];
    function loadHome(el) {
      var i = 0;
      el.onerror = function () {
        i += 1;
        if (i < HOME_CHAIN.length) el.src = HOME_CHAIN[i];
      };
      el.src = HOME_CHAIN[0];
    }
    loadHome(img);
    var vidA = layer("video"), vidB = layer("video");
    [vidA, vidB].forEach(function (v) {
      v.muted = true; v.loop = true; v.playsInline = true;
      v.setAttribute("playsinline", ""); v.preload = "auto";
    });
    var canvas = layer("canvas"); canvas.width = STAGE.width;
    canvas.height = STAGE.height;
    var rigVideo = doc.createElement("video");
    rigVideo.muted = true; rigVideo.loop = true; rigVideo.playsInline = true;
    rigVideo.src = LOOPS.idle; rigVideo.preload = "auto";
    /* Home-pose hub layer: always present, never blank. Morphs fade
       it in over the current scene, swap underneath, fade it out. */
    var home = layer("img"); home.alt = "";
    home.style.zIndex = "3"; home.style.opacity = "1";
    home.style.transform = "scale(1)";
    loadHome(home);
    try {
      window.addEventListener("online", function () {
        [img, home].forEach(function (el) {
          if (!el.naturalWidth) loadHome(el);
        });
        if (!baseImg.naturalWidth) baseImg.src = HOME_POSE;
      });
    } catch (e) {}
    [vidA, vidB].forEach(function (e) { e.style.zIndex = "1"; });
    canvas.style.zIndex = "2";
    /* Preload branch media so a morph never waits on the network. Her
       greeting comes FIRST and alone (David, 2026-12-22): asking for every
       clip at once made the greeting itself arrive too late. */
    function preload(src, then) {
      var pv = doc.createElement("video"), went = false;
      function go() { if (went) return; went = true; if (then) then(); }
      pv.muted = true; pv.preload = "auto";
      if (then) {
        pv.addEventListener("canplaythrough", go);
        pv.addEventListener("error", go);
        setTimeout(go, 6000);
      }
      pv.src = src;
    }
    preload(CLIPS.greeting, function () {
      [LOOPS.listening, LOOPS.thinking, CLIPS.done, CLIPS.held,
       CLIPS.offline].forEach(function (src) { preload(src); });
    });
    var baseImg = new Image(); baseImg.src = HOME_POSE;
    var keyImg = new Image(); keyImg.src = KEYSHAPES;
    /* SPRITE is retained as a shipped asset/export for compat but
       is no longer composited: the warp rig deforms the home pose
       itself (see header). Pre-allocated warp layer + feather mask
       (the old rig allocated a canvas per mouth per frame). */
    var warpCanvas = doc.createElement("canvas");
    warpCanvas.width = RIG.w; warpCanvas.height = RIG.h;
    var maskCanvas = doc.createElement("canvas");
    maskCanvas.width = RIG.w; maskCanvas.height = RIG.h;
    (function buildMask() {
      var mctx = maskCanvas.getContext("2d");
      var img = mctx.createImageData(RIG.w, RIG.h);
      for (var py = 0; py < RIG.h; py++)
        for (var px = 0; px < RIG.w; px++) {
          var a = maskAlphaAt(RIG.x + px, RIG.y + py);
          var o = (py * RIG.w + px) * 4;
          img.data[o + 3] = Math.round(255 * a);
        }
      mctx.putImageData(img, 0, 0);
    })();
    var eyeCanvas = doc.createElement("canvas");
    eyeCanvas.width = 200; eyeCanvas.height = 64;

    var front = null, state = "Idle", reduced = !!opts.reducedMotion;
    var avatarOn = opts.avatarOn !== false;
    /* Still photo while she speaks (David, 2026-12-22): the browser mouth rig
       looked fake, so live answers show her home-pose photo, still, with no
       mouth movement. Recorded clips (greeting, briefing...) still play as
       video. The rig stays in the code but is OFF unless a page turns it on
       (opts.lipSync or window.__lexiLipSync, used by its own tests); the
       optional "Animate Lexi" pack will animate answers instead. */
    var lipSync = opts.lipSync != null ? !!opts.lipSync
                                       : !!(global && global.__lexiLipSync);
    var track = null, trackStart = 0, raf = 0, speaking = false;
    var trackStarted = false, boundarySeen = false, confirmedWord = -1;
    var startFallbackTimer = 0;
    var curViseme = "sil", prevViseme = "sil", visemeSince = 0;
    var shape = mixShape(SHAPES.sil, SHAPES.sil, 0), shapeAtTime = 0;
    var keyW = null; /* v3 low-passed blend weights (array) */
    var rigAmp = 1, jawLow = 0, blinkPhase = Math.random() * 3.4;
    var clipEnded = null, clipTimer = null, clipGen = 0, clipAudio = null;
    var morphToken = 0, morphTimer = 0, desiredKey = "";
    var face = null, faceRaf = 0, faceShown = null, faceDrawn = 0; /* Live Lexi */

    function show(el) {
      /* img (home pose) is never faded out: it is the picture
         fallback under the scene layers. */
      [vidA, vidB, canvas].forEach(function (e) {
        e.style.opacity = e === el ? "1" : "0";
        e.style.transform = e === el ? "scale(1)" : "scale(1.015)";
      });
      front = el;
    }
    /* Wait until a video can actually paint a frame before revealing
       it; revealing an unloaded video was a visible blank/switch.
       On error/timeout keep the home pose up (picture, not blank). */
    function whenReady(v, cb, maxMs) {
      if (!v || v.tagName !== "VIDEO") { cb(true); return; }
      if (v.readyState >= 2) { cb(true); return; }
      /* The file already failed (missing) before anyone listened: say so now,
         never wait out the limit. */
      if (v.error || v.networkState === 3) { cb(false); return; }
      var done = false;
      function finish(ok) {
        if (done) return; done = true;
        v.removeEventListener("loadeddata", onOk);
        v.removeEventListener("canplay", onOk);
        v.removeEventListener("error", onErr);
        cb(ok);
      }
      function onOk() { finish(true); }
      function onErr() { finish(false); }
      v.addEventListener("loadeddata", onOk);
      v.addEventListener("canplay", onOk);
      v.addEventListener("error", onErr);
      setTimeout(function () { finish(v.readyState >= 2); }, maxMs || 1500);
    }
    /* A recorded clip is her real voice and lips, so it is worth waiting for
       (David, 2026-12-22: over the tunnel the greeting video missed the old
       1.5 s limit, and she said the words over her still photo instead). A
       missing file still fails at once. */
    var CLIP_WAIT_MS = 12000;
    /* iPhone (2026-12-21): Safari loads only a clip's metadata until play()
       is called, so readyState never reaches 2 for a paused clip and
       whenReady always timed out -> "load" -> the cloned-voice fallback in
       place of her real recorded greeting. Here metadata is enough; a slow
       network still gets play() (which loads the rest); only a real load
       ERROR (missing file) fails. */
    function whenStartable(v, cb) {
      if (!v || v.tagName !== "VIDEO" || v.readyState >= 1) { cb(true); return; }
      var done = false;
      function finish(ok) {
        if (done) return; done = true;
        v.removeEventListener("loadedmetadata", onOk);
        v.removeEventListener("canplay", onOk);
        v.removeEventListener("error", onErr);
        cb(ok);
      }
      function onOk() { finish(true); }
      function onErr() { finish(false); }
      v.addEventListener("loadedmetadata", onOk);
      v.addEventListener("canplay", onOk);
      v.addEventListener("error", onErr);
      setTimeout(function () { finish(!v.error); }, 4000);
    }
    function homeIn() {
      home.style.opacity = "1"; home.style.transform = "scale(1)";
    }
    function homeOut() {
      home.style.opacity = "0"; home.style.transform = "scale(1.015)";
    }
    /* Route a scene swap through the canonical home pose:
       current -> home (600ms eased morph) -> swap -> next scene.
       Latest request wins; the home layer guarantees no blank,
       black, or portrait flash even if the next media is delayed. */
    function morphTo(key, apply) {
      if (key === desiredKey && front) return;
      desiredKey = key;
      var token = ++morphToken;
      if (reduced) { apply(); homeOut(); return; }
      homeIn();
      clearTimeout(morphTimer);
      morphTimer = setTimeout(function () {
        if (token !== morphToken) return;
        var el = apply();
        whenReady(el, function (ok) {
          if (token !== morphToken) return;
          if (!ok) { desiredKey = ""; homeIn(); return; }
          requestAnimationFrame(function () {
            requestAnimationFrame(function () {
              if (token === morphToken) homeOut();
            });
          });
        });
      }, TRANSITION_MS + 30);
    }
    /* Branch OUT of home into a scene that must start now (clip
       audio / TTS sync): scene starts underneath, home morphs away. */
    function morphFromHome(key, ms) {
      /* Branch out of home WITHOUT snapping the home layer in:
         the old code set transition:none + opacity:1, which was
         itself a hard screen switch to the home pose. If home is
         not already up, the incoming scene's first frame (rig =
         home pose; clip = started under an opaque home layer by
         playClip) is the branch point, so just fade home away. */
      desiredKey = key;
      ++morphToken; clearTimeout(morphTimer);
      if (ms) {
        home.style.transitionDuration = ms + "ms";
        setTimeout(function () { home.style.transitionDuration = ""; },
                   ms + 60);
      }
      homeOut();
    }
    function playVideo(v, src, muted, loop) {
      if (v.getAttribute("src") !== src) v.setAttribute("src", src);
      v.muted = !!muted; v.loop = !!loop;
      var p = v.play(); if (p && p.catch) p.catch(function () {});
    }
    function crossfadeTo(src, muted, loop, autoplay) {
      var next = front === vidA ? vidB : vidA;
      var old = front;
      if (autoplay === false) {
        if (next.getAttribute("src") !== src) next.setAttribute("src", src);
        next.muted = !!muted; next.loop = !!loop; next.load();
      } else playVideo(next, src, muted, loop);
      /* An unloaded <video> paints opaque BLACK. Only reveal it
         once it can paint a frame; until then the home-pose
         picture (z0/z3) stays what the user sees. */
      if (next.readyState >= 2) show(next);
      else {
        next.style.opacity = "0";
        var reveal = function () {
          next.removeEventListener("canplay", reveal);
          next.removeEventListener("loadeddata", reveal);
          if (front === next || desiredKey) show(next);
        };
        next.addEventListener("canplay", reveal);
        next.addEventListener("loadeddata", reveal);
        front = next;
      }
      if (old && old !== next && old.tagName === "VIDEO") {
        /* Mute NOW, pause after the fade: an unmuted clip left
           playing under the crossfade talked over the next line
           for 400ms (2026-12-19 overlap). */
        old.muted = true;
        setTimeout(function () { if (front !== old) old.pause(); }, 400);
      }
      return next;
    }
    function still() {
      /* Still IS the home pose: morph home in and stay there. */
      ++morphToken; clearTimeout(morphTimer); desiredKey = "still";
      homeIn();
      setTimeout(function () {
        [vidA, vidB].forEach(function (v) { v.pause(); });
      }, TRANSITION_MS);
    }

    function setState(next) {
      state = next;
      if (!avatarOn) { container.style.display = "none"; return; }
      container.style.display = "";
      if (reduced) { stopRig(); still(); return; }
      var media = stateMedia(next);
      if (media.kind === "still") { stopRig(); still(); return; }
      if (media.kind === "rig") return; /* speakDynamic owns the stage */
      stopRig();
      var src = media.src;
      morphTo("loop:" + src, function () { crossfadeTo(src, true, true); });
    }
    /* Canned clip on the same stage; crossfades back to alive idle. */
    function playClip(src, onEnded, onBlocked, opts) {
      if (!avatarOn || reduced) { if (onEnded) onEnded(); return null; }
      stopRig(); state = "Speaking";
      /* iPhone (2026-12-21): opts.audio is an <audio> element the page
         started during a tap. iOS refuses an unmuted video started later
         (after the morph + load wait), so the video plays MUTED for her
         lips and the same clip's sound plays on that audio element. */
      var aud = opts && opts.audio ? opts.audio : null;
      if (clipAudio && clipAudio !== aud) { try { clipAudio.pause(); } catch (e) {} }
      clipAudio = aud;
      clipEnded = onEnded || null;
      /* Morph current scene -> home pose FIRST (clip preloads
         paused underneath), then start the clip and morph home
         away over CLIP_TRANSITION_MS. The old order revealed the
         clip, then snapped home over it: two screen switches. */
      var token = ++morphToken; clearTimeout(morphTimer);
      /* Clip generation, separate from morphToken: morphFromHome()
         below increments morphToken, which used to make the play()
         rejection handler see a token mismatch and swallow a blocked
         (autoplay-refused) clip - stuck Speaking, no Tap button
         (2026-12-19). Only a newer clip or stopClip supersedes. */
      var myGen = ++clipGen;
      desiredKey = "clip:" + src;
      homeIn();
      var v = crossfadeTo(src, !!aud, false, false);
      var finished = false;
      function finish() {
        /* Generation guard: a stale clip's ended/timer must never
           resolve (or idle) the clip that replaced it. */
        if (finished || myGen !== clipGen) return; finished = true;
        clearTimeout(clipTimer); clipTimer = null;
        if (clipEnded === onEnded) clipEnded = null;
        if (aud && clipAudio === aud) { aud.onended = null; clipAudio = null; }
        setState("Idle"); if (onEnded) onEnded();
      }
      v.onended = finish;
      if (aud) {
        /* her voice is the audio: it decides when the clip is over */
        aud.onended = finish; aud.onerror = null;
        aud.src = src; try { aud.load(); } catch (e) {}
        /* a recorded clip always plays at its own speed (the video is 1x);
           her generated lines may use the speech-speed setting */
        try { aud.defaultPlaybackRate = 1; aud.playbackRate = 1; } catch (e) {}
      }
      setTimeout(function () {
        if (myGen !== clipGen) return;
        (aud ? whenStartable : whenReady)(v, function (ok) {
          if (myGen !== clipGen) return;
          if (!ok) { finished = true;
                     if (clipEnded === onEnded) clipEnded = null;
                     if (aud) { aud.onended = null; try { aud.pause(); } catch (e) {} }
                     homeIn(); setState("Idle");
                     if (onBlocked) onBlocked("load"); return; }
          var p;
          if (aud) {
            v.muted = true;
            var vp = v.play(); if (vp && vp.catch) vp.catch(function () {});
            p = aud.play();
          } else p = v.play();
          if (p && p.then) p.then(function () {
            /* Safety: if onended is ever missed, return to Idle
               instead of claiming Speaking forever. */
            var timing = aud || v;
            var remain = (isFinite(timing.duration) ? timing.duration :
                          (isFinite(v.duration) ? v.duration : 15)) -
                         (timing.currentTime || 0);
            clearTimeout(clipTimer);
            clipTimer = setTimeout(finish,
                                   Math.max(1, remain + 3) * 1000);
          }).catch(function (err) {
            /* Autoplay policy: unmuted clip on a fresh tab with no
               user gesture is rejected (NotAllowedError). Report it
               so the caller can offer Tap to hear Lexi; never
               swallow it and sit silently in Speaking. */
            if (myGen !== clipGen || finished) return;
            finished = true; clipEnded = null;
            if (aud) { aud.onended = null; try { v.pause(); } catch (e) {} }
            homeIn(); setState("Idle");
            if (onBlocked) onBlocked(err);
          });
          morphFromHome("clip:" + src, CLIP_TRANSITION_MS);
        }, CLIP_WAIT_MS);
      }, TRANSITION_MS + 30);
      return v;
    }
    function stopClip() {
      ++morphToken; ++clipGen; clearTimeout(morphTimer);
      clearTimeout(clipTimer); clipTimer = null;
      if (clipAudio) { clipAudio.onended = null; try { clipAudio.pause(); } catch (e) {}
                       clipAudio = null; }
      [vidA, vidB].forEach(function (v) { v.onended = null; v.pause(); v.muted = true; });
      clipEnded = null;
    }
    /* Dynamic line: rig over the alive idle loop. Caller owns the
       utterance and forwards boundary/end events. */
    function startVisemes(newTrack) {
      dropFace();
      track = newTrack; trackStart = performance.now() / 1000;
      /* Hold at sil until the utterance actually starts (onstart /
         first boundary): speakText is called before speak(), and
         TTS start latency used to put the lips ahead of the voice
         from the first word. 600ms fallback if neither fires. */
      trackStarted = false; boundarySeen = false; confirmedWord = -1;
      clearTimeout(startFallbackTimer);
      startFallbackTimer = setTimeout(function () {
        if (speaking && !trackStarted) {
          trackStarted = true;
          trackStart = performance.now() / 1000;
        }
      }, 600);
      curViseme = prevViseme = "sil"; visemeSince = trackStart;
      shape = mixShape(SHAPES.sil, SHAPES.sil, 0);
      shapeAtTime = trackStart; jawLow = 0; keyW = null;
      speaking = true; state = "Speaking";
      if (!avatarOn || reduced) return;
      if (!lipSync) {
        /* Still photo: one frame of the home pose, no animation loop. */
        drawStillFrame();
        show(canvas);
        morphFromHome("rig");
        return;
      }
      var p = rigVideo.play(); if (p && p.catch) p.catch(function () {});
      /* First rig frame IS the home pose (sil mouth): paint it
         synchronously, fade canvas in as the morph to home, then
         the mouth branches from that identical pose. */
      drawRigFrame();
      show(canvas);
      morphFromHome("rig");
      if (!raf) raf = requestAnimationFrame(drawRig);
    }
    function speakText(text, rate) {
      var built = visemesForText(text, { rate: rate || 1 });
      /* Amplitude by rate/energy: faster speech articulates
         smaller; exclamatory lines articulate larger. */
      /* V3 amplitude cap: total rig amplitude never exceeds
         1.05 (was 1.15 x 1.12 exclamatory = 1.29). */
      rigAmp = Math.min(1.05, Math.max(0.65, Math.min(1.15,
        1.08 - 0.35 * ((rate || 1) - 1))) *
        (/!/.test(String(text || "")) ? 1.12 : 1));
      startVisemes(built.track);
      return built;
    }
    function utteranceStarted() {
      if (!speaking || trackStarted) return;
      trackStarted = true;
      clearTimeout(startFallbackTimer);
      trackStart = performance.now() / 1000;
    }
    function wordBoundary(charIndex, elapsed) {
      if (!track) return;
      /* Map charIndex to the word STARTING at/before it (pause and
         inter-word sil entries carry the previous wordIndex and
         must not steal the boundary). */
      var wi = null, seenWord = {};
      for (var i = 0; i < track.length; i++) {
        var e = track[i];
        if (e.viseme === "sil" || seenWord[e.wordIndex]) continue;
        seenWord[e.wordIndex] = true;
        if (e.charIndex <= charIndex) wi = e.wordIndex;
      }
      if (wi == null) return;
      var now = performance.now() / 1000;
      var el = elapsed != null ? elapsed : now - trackStart;
      if (!trackStarted) {
        /* First boundary is also the start signal: phase-lock the
           clock so this word is at its boundary time. */
        trackStarted = true; clearTimeout(startFallbackTimer);
        trackStart = now - el;
      }
      boundarySeen = true;
      if (wi > confirmedWord) confirmedWord = wi;
      track = reanchorTrack(track, wi, el);
    }
    function setExternalTrack(entries) {
      rigAmp = 1;
      startVisemes(normalizeExternalTrack(entries));
    }
    /* Live Lexi (David, 2026-12-22): her face, drawn on this PC from her photo
       and this line's voice, shown over the still photo in step with the sound.
       timeSec() is the audio's own clock, so lips and voice can't drift. Call
       after setExternalTrack; the next line, Stop or the end removes it. Where the
     pictures begin late or run out, her photo and her face melt into each other. */
    function startFace(newFace, timeSec) {
      if (!speaking || !avatarOn || reduced || !newFace) return false;
      face = newFace;
      if (faceRaf) cancelAnimationFrame(faceRaf);
      var seen = 0, before = performance.now();
      (function tick() {
        faceRaf = 0;
        if (!speaking || face !== newFace) return;
        var b = newFace.frameAt(timeSec()), m = newFace.meta;
        var t = performance.now(), dt = Math.min(0.1, (t - before) / 1000), ctx = canvas.getContext("2d");
        before = t;
        if (b) {
          var was = seen;
          seen = newFace.frame < 5 ? 1 : Math.min(1, seen + dt / 0.12);      /* a line's first pictures begin on the photo by themselves */
          if (b !== faceShown || was < 1) {
            var ky = STAGE.height / m.canvasH;
            try { if (seen < 1) drawStillFrame();
                  ctx.globalAlpha = seen;
                  ctx.drawImage(b, m.x * ky, m.y * ky, m.w * ky, m.h * ky);
                  faceShown = b; faceDrawn += 1; } catch (e) {}
            ctx.globalAlpha = 1;
          }
        } else if (seen > 0) {
          seen = Math.max(0, seen - dt / 0.2); faceShown = null;
          if (!seen) drawStillFrame();
          else if (baseImg.complete && baseImg.naturalWidth) {
            ctx.globalAlpha = 0.3;
            try { ctx.drawImage(baseImg, 0, 0, STAGE.width, STAGE.height); } catch (e) {}
            ctx.globalAlpha = 1;
          }
        }
        faceRaf = requestAnimationFrame(tick);
      })();
      return true;
    }
    function dropFace() {
      if (faceRaf) { cancelAnimationFrame(faceRaf); faceRaf = 0; }
      if (face) face.abort();
      face = null; faceShown = null;
    }
    function endVisemes(actualDuration) {
      /* Utterance over: mouth closes (sil), rig stops, and the stage
         morphs back through the home pose into alive idle. Viseme
         animation must never run without words. */
      dropFace();
      speaking = false; track = null;
      clearTimeout(startFallbackTimer);
      curViseme = prevViseme = "sil";
      setState("Idle");
    }
    function stopRig() {
      dropFace();
      speaking = false; track = null;
      clearTimeout(startFallbackTimer);
      curViseme = prevViseme = "sil";
      if (raf) { cancelAnimationFrame(raf); raf = 0; }
    }
    function drawRig() {
      raf = 0;
      if (!speaking) return; /* no words, no lip-sync */
      drawRigFrame();
      if (speaking) raf = requestAnimationFrame(drawRig);
    }
    function drawStillFrame() {
      /* Her home-pose photo, exactly as the home layer shows it. */
      var ctx = canvas.getContext("2d");
      if (canvas.width !== STAGE.width) canvas.width = STAGE.width;
      /* the whole picture: her box can grow while she is talking (Talk in her app, 2026-12-25) */
      ctx.clearRect(0, 0, STAGE.width, STAGE.height);
      var base = (baseImg.complete && baseImg.naturalWidth) ? baseImg : img;
      try { ctx.drawImage(base, 0, 0, STAGE.width, STAGE.height); } catch (e) {}
      if (!(baseImg.complete && baseImg.naturalWidth))
        baseImg.onload = function () { if (speaking && !lipSync) drawStillFrame(); };
    }
    function drawRigFrame() {
      var ctx = canvas.getContext("2d");
      var cw = container.clientWidth || STAGE.width;
      var ch = container.clientHeight || STAGE.height;
      if (canvas.width !== STAGE.width) canvas.width = STAGE.width;
      var now = performance.now() / 1000;
      var rawT = track ? now - trackStart : 0;
      var t = !track ? 0 : !trackStarted ? 0
        : gateTrackTime(track, rawT, confirmedWord, boundarySeen);
      var curEntry = entryAt(track, t);
      var inPause = !!(curEntry && curEntry.pause);
      var v = visemeAt(track, t);
      if (v !== curViseme) { prevViseme = curViseme; curViseme = v; visemeSince = now; }
      /* Continuous blendshape interpolation (coarticulation). */
      var dt = Math.min(0.05, Math.max(0, now - shapeAtTime));
      shapeAtTime = now;
      shape = smoothShape(shape,
        capShape(shapeAt(track, t, rigAmp)), dt || 0.016,
        { pause: inPause });
      jawLow += (shape.jaw - jawLow) * (1 - Math.exp(-(dt || 0.016) / 0.18));
      /* Cover-crop transform: same crop as object-fit:cover videos. */
      var scale = Math.max(cw / STAGE.width, ch / STAGE.height);
      var vw = cw / scale, vh = ch / scale;
      var sx = (STAGE.width - vw) / 2, sy = (STAGE.height - vh) / 2;
      /* Head micro-motion: breathing, sway, slight roll, and a
         gentle nod riding the jaw envelope (emphasis), ramped in
         over the morph so frame 1 matches the home pose exactly. */
      var ramp = Math.min(1, Math.max(0, t) / (TRANSITION_MS / 1000));
      var breathe = 1 + ramp * 0.003 * Math.sin(now * 1.6);
      var swayX = ramp * 1.5 * Math.sin(now * 0.7),
          swayY = ramp * (1.1 * Math.sin(now * 1.1) + jawLow * 1.1);
      ctx.clearRect(0, 0, STAGE.width, STAGE.height);
      ctx.save();
      ctx.translate(STAGE.width / 2 + swayX, STAGE.height / 2 + swayY);
      ctx.rotate(ramp * 0.0022 * Math.sin(now * 0.45));
      ctx.scale(breathe, breathe);
      ctx.translate(-STAGE.width / 2, -STAGE.height / 2);
      /* Rig base is the canonical home pose itself, so speaking
         branches from the identical pose every time. */
      var base = (baseImg.complete && baseImg.naturalWidth) ? baseImg
                 : rigVideo;
      try {
        ctx.drawImage(base, sx, sy, vw, vh, sx, sy, vw, vh);
      } catch (e) { /* base not ready yet */ }
      /* Warp rig: oral cavity under a feathered lip slit in the
         warped lower face. Mouth moves only while speaking:
         drawRig stops the moment endVisemes/stopRig runs. */
      if (speaking && track) {
        if (keyImg.complete && keyImg.naturalWidth)
          drawKeyshapes(ctx, shape, dt || 0.016, inPause);
        else drawWarpedFace(ctx, base, shape); /* no slit fallback */
        var blink = blinkAt(t, blinkPhase) * ramp;
        if (blink > 0.02) drawBlink(ctx, base, blink);
      }
      ctx.restore();
    }
    /* Mouth interior geometry shared by cavity + slit so the slit
       is always slightly smaller than the cavity beneath it. */
    function mouthGeom(s) {
      var rx = Math.max(24, Math.min(90, RIG.mouthHalf *
        (0.62 + 0.3 * s.wide - 0.36 * s.round)));
      var ry = 1.2 + s.open * 17 + s.teeth * 2.2;
      return { cx: RIG.cx, cy: RIG.lipY + s.open * 5 + s.jaw * 3,
               rx: rx, ry: ry };
    }
    function drawCavity(ctx, s) {
      if (s.open < 0.04 && s.teeth < 0.45) return;
      var g = mouthGeom(s);
      ctx.save();
      ctx.beginPath();
      ctx.ellipse(g.cx, g.cy, g.rx, g.ry, 0, 0, Math.PI * 2);
      ctx.clip();
      var grad = ctx.createRadialGradient(g.cx, g.cy, 2,
                                          g.cx, g.cy, g.rx);
      grad.addColorStop(0, "#200b09");
      grad.addColorStop(0.72, "#3a1512");
      grad.addColorStop(1, "#5c2620");
      ctx.fillStyle = grad;
      ctx.fillRect(g.cx - g.rx, g.cy - g.ry, g.rx * 2, g.ry * 2);
      /* Tongue hint low in the cavity on open vowels. */
      if (s.open > 0.45) {
        ctx.fillStyle = "rgba(122,52,48,0.55)";
        ctx.beginPath();
        ctx.ellipse(g.cx, g.cy + g.ry * 0.78, g.rx * 0.55,
                    g.ry * 0.42, 0, 0, Math.PI * 2);
        ctx.fill();
      }
      /* Upper teeth: a soft arc band, height by teeth-show. The
         band follows the cavity top so FF/SS read as teeth, not
         as a white rectangle. */
      var th = g.ry * (0.3 + 0.62 * s.teeth);
      if (th > 1.2) {
        var tg = ctx.createLinearGradient(0, g.cy - g.ry, 0,
                                          g.cy - g.ry + th);
        tg.addColorStop(0, "#e8dcc8");
        tg.addColorStop(0.55, "#f6efe2");
        tg.addColorStop(1, "#d9c9ae");
        ctx.fillStyle = tg;
        ctx.beginPath();
        ctx.ellipse(g.cx, g.cy - g.ry + th * 0.32, g.rx * 0.92,
                    th * 0.72, 0, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();
      /* Lip shadow ring so the opening sits IN the face. */
      ctx.save();
      ctx.strokeStyle = "rgba(96,34,28,0.35)";
      ctx.lineWidth = 2.5;
      ctx.shadowColor = "rgba(96,34,28,0.45)";
      ctx.shadowBlur = 5;
      ctx.beginPath();
      ctx.ellipse(g.cx, g.cy, g.rx * 0.99, g.ry * 0.99, 0, 0,
                  Math.PI * 2);
      ctx.stroke();
      ctx.restore();
    }
    /* Photographic keyshape blend (v3): capped, low-passed
       weighted average of keyshape tiles for the current
       continuous shape, under the mouth-only mask. Sequential
       alpha w_i/cumulative gives the exact weighted average. */
    function drawKeyshapes(ctx, s, dt, inPause) {
      var wctx = warpCanvas.getContext("2d");
      wctx.clearRect(0, 0, RIG.w, RIG.h);
      wctx.globalCompositeOperation = "source-over";
      /* V3: capped + low-passed weights; draw every tile with
         share > 0.01 (top 5) so shares never snap on/off. */
      /* In a pause the blend goes to pure sil (home mouth), fast:
         no residual open-vowel tile share while TTS is silent. */
      keyW = smoothWeights(keyW,
        inPause ? [{ viseme: "sil", weight: 1 }]
                : capWeights(keyWeights(s)),
        dt, { pause: inPause });
      var weights = keyW.map(function (w, i) {
            return { viseme: VISEMES[i], weight: w }; })
          .filter(function (e) { return e.weight > 0.01; })
          .sort(function (a, b) { return b.weight - a.weight; })
          .slice(0, 5);
      var wsum = weights.reduce(function (a, e) {
        return a + e.weight; }, 0) || 1;
      weights.forEach(function (e) { e.weight /= wsum; });
      var cum = 0;
      try {
        weights.forEach(function (e) {
          var idx = VISEMES.indexOf(e.viseme);
          var tx = (idx % KEY_TILE.cols) * KEY_TILE.w;
          var ty = Math.floor(idx / KEY_TILE.cols) * KEY_TILE.h;
          cum += e.weight;
          wctx.globalAlpha = cum > 0 ? e.weight / cum : 1;
          wctx.drawImage(keyImg, tx, ty, KEY_TILE.w, KEY_TILE.h,
                         0, 0, RIG.w, RIG.h);
        });
      } catch (err) { wctx.globalAlpha = 1; return; }
      wctx.globalAlpha = 1;
      wctx.globalCompositeOperation = "destination-in";
      wctx.drawImage(maskCanvas, 0, 0);
      wctx.globalCompositeOperation = "source-over";
      ctx.drawImage(warpCanvas, RIG.x, RIG.y);
    }
    /* Warp the home pose's lower face on a coarse grid (cells
       overlap 2px; displacement is smooth so seams do not show),
       punch the feathered lip slit, apply the wide elliptical
       feather mask, composite. Same source pixels as the base =
       colour-matched; displacement -> 0 at the mask edge. */
    function drawWarpedFace(ctx, base, s) {
      var wctx = warpCanvas.getContext("2d");
      wctx.clearRect(0, 0, RIG.w, RIG.h);
      wctx.globalCompositeOperation = "source-over";
      var cellW = 24, cellH = 12;
      try {
        for (var y = RIG.y; y < RIG.y + RIG.h; y += cellH)
          for (var x = RIG.x; x < RIG.x + RIG.w; x += cellW) {
            var d = displacementAt(x + cellW / 2, y + cellH / 2, s);
            wctx.drawImage(base, x - d.dx, y - d.dy, cellW + 2, cellH + 2,
                           x - RIG.x, y - RIG.y, cellW + 2, cellH + 2);
          }
      } catch (e) { return; /* base not ready */ }
      /* v2: NO feathered lip slit / drawn cavity (David: thin dark
         slit, worse). Fallback warp keeps photographic lips. */
      var g = mouthGeom(s);
      if (false) {
        wctx.globalCompositeOperation = "destination-out";
        wctx.save();
        wctx.translate(g.cx - RIG.x, g.cy - RIG.y);
        wctx.scale(1, Math.max(0.06, (g.ry * 0.94) / (g.rx * 0.97)));
        var sg = wctx.createRadialGradient(0, 0, g.rx * 0.55,
                                           0, 0, g.rx * 0.97);
        sg.addColorStop(0, "rgba(0,0,0,1)");
        sg.addColorStop(0.78, "rgba(0,0,0,0.92)");
        sg.addColorStop(1, "rgba(0,0,0,0)");
        wctx.fillStyle = sg;
        wctx.beginPath();
        wctx.arc(0, 0, g.rx * 0.97, 0, Math.PI * 2);
        wctx.fill();
        wctx.restore();
      }
      wctx.globalCompositeOperation = "destination-in";
      wctx.drawImage(maskCanvas, 0, 0);
      wctx.globalCompositeOperation = "source-over";
      ctx.drawImage(warpCanvas, RIG.x, RIG.y);
    }
    /* Blink: squash each eye band toward its lash line using the
       home pose's own pixels under a feathered ellipse. */
    function drawBlink(ctx, base, amount) {
      RIG.eyes.forEach(function (eye) {
        var w = eye.rx * 2 + 16, h = eye.ry * 2 + 16;
        var x0 = eye.x - w / 2, y0 = eye.y - h / 2;
        var ectx = eyeCanvas.getContext("2d");
        ectx.clearRect(0, 0, w, h);
        ectx.globalCompositeOperation = "source-over";
        try {
          for (var y = 0; y < h; y += 3) {
            var fall = gauss(y - h / 2, eye.ry);
            var dy = amount * (h / 2 + 4 - y) * 0.72 * fall;
            ectx.drawImage(base, x0, y0 + y - dy, w, 4, 0, y, w, 4);
          }
        } catch (e) { return; }
        ectx.globalCompositeOperation = "destination-in";
        ectx.save();
        ectx.translate(w / 2, h / 2);
        ectx.scale(1, eye.ry / eye.rx);
        var eg = ectx.createRadialGradient(0, 0, eye.rx * 0.45,
                                           0, 0, eye.rx);
        eg.addColorStop(0, "rgba(0,0,0,1)");
        eg.addColorStop(1, "rgba(0,0,0,0)");
        ectx.fillStyle = eg;
        ectx.beginPath(); ectx.arc(0, 0, eye.rx, 0, Math.PI * 2);
        ectx.fill(); ectx.restore();
        ectx.globalCompositeOperation = "source-over";
        ctx.drawImage(eyeCanvas, 0, 0, w, h, x0, y0, w, h);
      });
    }
    function setOptions(o) {
      if (o.reducedMotion != null) reduced = !!o.reducedMotion;
      if (o.avatarOn != null) avatarOn = !!o.avatarOn;
      if (clipEnded && state === "Speaking" && avatarOn) {
        /* A recorded clip is her voice as well as her picture: let it finish.
           The new setting shows as soon as it ends (David, 2026-12-22). */
        container.style.display = ""; return;
      }
      setState(state);
    }
    function destroy() {
      stopRig(); stopClip(); clearTimeout(morphTimer);
      [img, vidA, vidB, canvas, home].forEach(function (e) {
        if (e.parentNode) e.parentNode.removeChild(e);
      });
    }
    if (reduced || !avatarOn) { if (avatarOn) still(); }
    else setState("Idle");
    return { setState: setState, playClip: playClip, stopClip: stopClip,
             speakText: speakText, startVisemes: startVisemes,
             setExternalTrack: setExternalTrack,
             wordBoundary: wordBoundary, endVisemes: endVisemes,
             stopRig: stopRig, setOptions: setOptions, destroy: destroy,
             utteranceStarted: utteranceStarted,
             startFace: startFace,
             faceFramesDrawn: function () { return faceDrawn; },
             setLipSync: function (on) { lipSync = !!on; },
             lipSyncOn: function () { return lipSync; },
             _debug: function () {
               var now = performance.now() / 1000;
               var rawT = track ? now - trackStart : 0;
               var t = !track ? 0 : !trackStarted ? 0
                 : gateTrackTime(track, rawT, confirmedWord,
                                 boundarySeen);
               var e = entryAt(track, t);
               return { speaking: speaking, viseme: curViseme,
                        open: shape.open, jaw: shape.jaw,
                        pause: !!(e && e.pause),
                        pauseKind: e && e.pauseKind || null,
                        trackTime: t, rawTime: rawT,
                        boundarySeen: boundarySeen,
                        confirmedWord: confirmedWord,
                        silWeight: keyW ? keyW[0] : null,
                        homeLoaded: !!(home.naturalWidth),
                        frontTag: front && front.tagName,
                        frontOpacity: front && front.style.opacity };
             },
             getState: function () { return state; },
             _front: function () { return front; } };
  }


  /* ---------- Live Lexi: one line of her moving face (2026-12-22) ----------
   * openFace(request) starts request(signal) -> fetch Response and reads the
   * frames as the PC draws them (format: lexi/face/face_server.py). ready(maxMs)
   * waits until the frames still to come, at the speed they are arriving, will
   * be there in time, but never holds the voice longer than maxMs. Not enough by
   * then? She starts talking, and her face moves for as much of the line as there
   * are pictures for: from the start until they run out, or from where they catch
   * up (faceMoves). Until 2026-12-28 the whole line showed her still photo then.
   * Pictures are decoded a few ahead and closed when passed, so a long line
   * doesn't fill the memory. */
  function faceMoves(moving, sec, got, total, fps, ratePerSec) {
    /* may the picture move at this second of the sound? To start: enough for a while. Once it does: a short hitch holds the last picture
       (they come in bursts), only a third of a second without one is the end of it */
    if (got >= total) return true;
    var ahead = got / fps - sec;
    if (moving) return ahead > -0.35;
    if (got < 6 || ahead < 0.12) return false;
    var slower = 1 - ratePerSec / fps;
    return slower <= 0 || ahead / slower >= Math.min(1.2, total / fps - sec);
  }
  function faceTooLate(sec, got, total, fps) {
    /* not moving now: could it still, for a second at least, if the rest came at the card's best pace (FACE_BEST times her talking)?
       It speeds up once her voice for the whole answer is made. If not, the next line gets the card. */
    var FACE_BEST = 1.7, behind = Math.max(0, sec - got / fps) + 0.12;
    return got < total && sec + behind / (FACE_BEST - 1) > total / fps - 1;
  }
  function facePlan(got, total, fps, ratePerSec) {
    /* seconds still to wait before starting now would never run dry */
    if (got >= total) return 0;
    if (got < 6 || !(ratePerSec > 0)) return Infinity;
    var need = (total - got) / (ratePerSec * 0.92) + 0.15;
    return Math.max(0, need - (total / fps));
  }
  function openFace(request) {
    var ctl = typeof AbortController !== "undefined" ? new AbortController() : null;
    var buf = new Uint8Array(0), blobs = [], pics = {}, asked = {}, low = 0;
    var f = { meta: null, failed: false, done: false, aborted: false, moving: false, frame: -1 };
    var t0 = 0, g0 = 0;
    function now() { return performance.now() / 1000; }
    function take(chunk) {
      var b = new Uint8Array(buf.length + chunk.length);
      b.set(buf); b.set(chunk, buf.length); buf = b;
      var at = 0, d = new DataView(buf.buffer);
      if (!f.meta) {
        if (buf.length < 18) return;
        if (String.fromCharCode(buf[0], buf[1], buf[2], buf[3]) !== "LXF1")
          throw new Error("not a face stream");
        f.meta = { fps: d.getUint16(4, true), frames: d.getUint16(6, true),
                   x: d.getUint16(8, true), y: d.getUint16(10, true),
                   w: d.getUint16(12, true), h: d.getUint16(14, true),
                   canvasH: d.getUint16(16, true) };
        at = 18;
      }
      while (buf.length - at >= 4) {
        var n = d.getUint32(at, true);
        if (buf.length - at - 4 < n) break;
        blobs.push(new Blob([buf.slice(at + 4, at + 4 + n)], { type: "image/jpeg" }));
        at += 4 + n;
        if (!t0) { t0 = now(); g0 = blobs.length; }
      }
      if (at) buf = buf.slice(at);
    }
    function decode(from) {
      for (var i = from; i < Math.min(from + 10, blobs.length); i++) (function (k) {
        if (asked[k] || !blobs[k]) return;
        asked[k] = true;
        createImageBitmap(blobs[k]).then(function (p) {
          if (f.aborted || k < low) p.close(); else pics[k] = p;
        }, function () {});
      })(i);
    }
    Promise.resolve().then(function () { return request(ctl ? ctl.signal : undefined); })
      .then(function (r) {
        var ct = (r && r.headers.get("content-type")) || "";
        if (!r || !r.ok || ct.indexOf("application/octet-stream") !== 0 || !r.body)
          throw new Error("no live face");
        var rd = r.body.getReader();
        return (function next() {
          return rd.read().then(function (x) {
            if (f.aborted) return;
            if (x.done) {
              f.done = true;
              if (!f.meta || blobs.length < f.meta.frames) f.failed = true;
              return;
            }
            take(x.value); decode(low);
            return next();
          });
        })();
      }).catch(function () { f.failed = true; });
    function speed() {                                  /* pictures a second, over all of the line so far: they come in bursts */
      var el = now() - t0;
      return t0 && el > 0.15 ? (blobs.length - g0) / el : 0;
    }
    f.ready = function (maxMs) {
      var end = now() + (maxMs || 0) / 1000;
      return new Promise(function (res) {
        (function check() {
          if (f.aborted || f.failed) { res(false); return; }
          if (f.meta) {
            var got = blobs.length;
            if (got >= f.meta.frames || facePlan(got, f.meta.frames, f.meta.fps, speed()) === 0) {
              decode(0); res(true); return; }
          }
          if (now() >= end) { decode(0); res(true); return; }          /* as far as it goes: frameAt */
          setTimeout(check, 40);
        })();
      });
    };
    f.frameAt = function (sec) {
      if (!f.meta || f.aborted) return null;
      var want = Math.max(0, Math.min(f.meta.frames - 1, Math.floor(sec * f.meta.fps)));
      var got = blobs.length, fps = f.meta.fps, rate = speed();
      f.moving = !f.failed && faceMoves(f.moving, sec, got, f.meta.frames, fps, rate);
      if (!f.moving) {
        if (f.failed || (sec > 0 && faceTooLate(sec, got, f.meta.frames, fps))) { f.abort(); return null; }
        low = Math.max(low, Math.min(want, got));
        for (var o in pics) if (+o < low) { pics[o].close(); delete pics[o]; }
        for (var q = 0; q < low; q++) blobs[q] = null;
        decode(low);
        return null;
      }
      decode(want);
      var best = -1;
      for (var k in pics) if (+k <= want && +k > best) best = +k;
      if (best < 0) return null;
      for (var j in pics) if (+j < best) { pics[j].close(); delete pics[j]; blobs[j] = null; }
      low = Math.max(low, best);
      f.frame = best;
      return pics[best];
    };
    f.abort = function () {
      if (f.aborted) return;
      f.aborted = true;
      if (ctl && !f.done) { try { ctl.abort(); } catch (e) {} }
      for (var k in pics) { try { pics[k].close(); } catch (e) {} }
      pics = {}; blobs = []; buf = new Uint8Array(0);
    };
    f.received = function () { return blobs.length; };
    return f;
  }

  /* ---------- serial speech queue (2026-12-19 overlap fix) ----------
   * ONE queue per voice-lease surface, shared by panel + widget.
   * Before this, a server batch (greeting clip + briefing, morning
   * clip + summary TTS) was spoken synchronously event by event:
   * clip+TTS overlapped, clip+clip truncated. Now exactly one line
   * (clip OR TTS) plays at a time, FIFO; the next starts only when
   * the current resolves ended/error/blocked. A blocked line
   * (autoplay refused / no voice lease yet) holds the whole queue
   * behind Tap to hear Lexi and retries in place on unlock, so
   * order is preserved and nothing speaks before the tap.
   * Priority lines (confirmation / needs-you) go to the front of
   * the queue AFTER the current line -- never interrupt, never
   * overlap. Duplicate seq never requeues. stop() drops current +
   * queue; every attempt carries a generation token so stale
   * utterance/clip callbacks after stop/supersede are ignored.
   * handlers: play(item, done) with done('ended'|'error'|'blocked'),
   * stopCurrent(item), onCurrent(item), onBlocked(item), onIdle(). */
  function createSpeechQueue(handlers) {
    handlers = handlers || {};
    var queue = [], current = null, held = false, gen = 0;
    var seenSeq = {};
    function notifyIdle() {
      if (!current && !queue.length && handlers.onIdle) handlers.onIdle();
    }
    function pump() {
      if (current || held || !queue.length) { notifyIdle(); return; }
      current = queue.shift();
      attempt();
    }
    function attempt() {
      var item = current, myGen = ++gen, resolved = false;
      if (handlers.onCurrent) handlers.onCurrent(item);
      function done(reason) {
        if (resolved || myGen !== gen || current !== item) return;
        resolved = true;
        if (reason === "blocked") {
          held = true;  /* whole queue waits behind Tap, in order */
          if (handlers.onBlocked) handlers.onBlocked(item);
          return;
        }
        current = null;
        pump();
      }
      try {
        handlers.play(item, done);
      } catch (e) { done("error"); }
    }
    return {
      enqueue: function (item) {
        if (!item || !item.text) return false;
        if (item.seq) {
          if (seenSeq[item.seq]) return false;
          seenSeq[item.seq] = true;
        }
        if (item.priority) {
          var i = 0;
          while (i < queue.length && queue[i].priority) i++;
          queue.splice(i, 0, item);
        } else queue.push(item);
        pump();
        return true;
      },
      /* Hold before the next line starts (e.g. targeted line on a
         surface without the voice lease: Tap claims + releases). */
      hold: function () { held = true; },
      unlock: function () {
        if (!held) return false;
        held = false;
        if (current) attempt();  /* retry the blocked line in place */
        else pump();
        return true;
      },
      stop: function () {
        gen++;  /* stale callbacks from the stopped line are dead */
        var was = current, had = !!was || queue.length > 0;
        current = null; queue = []; held = false;
        if (was && handlers.stopCurrent) handlers.stopCurrent(was);
        /* Only report idle if speech actually stopped: an empty
           stop (e.g. Talk pointerdown) must not stomp Listening. */
        if (had) notifyIdle();
      },
      clearSeen: function () { seenSeq = {}; },
      isBusy: function () { return !!current || queue.length > 0; },
      isBlocked: function () { return held; },
      currentItem: function () { return current; },
      pendingCount: function () { return queue.length; },
      pendingItems: function () { return queue.slice(); }
    };
  }

  /* ---- microphone: is it allowed, and asking for it again (David, 2026-12-23) ----
     Shared by the Lexi app and the floating Lexi. Every failure used to read "permission was denied",
     even on a server PC with no microphone at all. state: on | ask | blocked | none | busy |
     unsupported. A page can only bring the browser's question back while the answer isn't "blocked";
     after that the person has to change it, so the words say exactly where. */
  var micSeen = null;               // what the last real try said (it knows more than the permission alone)
  function micDevice() {
    var ua = navigator.userAgent || "";
    if (/iP(hone|ad|od)/.test(ua) || (/Macintosh/.test(ua) && (navigator.maxTouchPoints || 0) > 1)) return "ios";
    return /Android/.test(ua) ? "android" : "computer";
  }
  function micPermission() {
    try {
      return navigator.permissions.query({ name: "microphone" }).then(
        function (p) { return p; }, function () { return null; });
    } catch (e) { return Promise.resolve(null); }
  }
  function micHasDevice() {
    /* false only when the browser is sure there is none (iPhones always have one) */
    if (micDevice() === "ios" || !navigator.mediaDevices.enumerateDevices) return Promise.resolve(true);
    return navigator.mediaDevices.enumerateDevices().then(function (d) {
      return d.some(function (x) { return x.kind === "audioinput"; });
    }, function () { return true; });
  }
  function micCheck() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return Promise.resolve("unsupported");
    return Promise.all([micPermission(), micHasDevice()]).then(function (r) {
      var p = r[0] && r[0].state;
      if (!r[1]) return "none";
      if (p === "denied") return "blocked";
      if (p === "granted") return micSeen === "none" || micSeen === "busy" ? micSeen : "on";
      return micSeen || "ask";
    });
  }
  function micFailed(err) {
    var n = (err && err.name) || "";
    if (n === "NotFoundError" || n === "DevicesNotFoundError" || n === "OverconstrainedError") return Promise.resolve(micSeen = "none");
    if (n === "NotReadableError" || n === "TrackStartError" || n === "AbortError") return Promise.resolve(micSeen = "busy");
    return micPermission().then(function (p) {
      /* the question was closed without an answer: it can simply be asked again */
      return (micSeen = p && p.state === "prompt" ? "ask" : "blocked");
    });
  }
  function micRequest() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return Promise.resolve("unsupported");
    return navigator.mediaDevices.getUserMedia({ audio: true }).then(function (s) {
      s.getTracks().forEach(function (t) { t.stop(); });
      return (micSeen = "on");
    }, micFailed);
  }
  function micWords(state) {
    var d = micDevice(), w = {
      on: ["Microphone: on", "", "Check microphone"],
      ask: ["Microphone: not allowed yet", "Press the button, then choose Allow when your browser asks.", "Allow microphone"],
      blocked: ["Microphone: off (blocked)",
        d === "ios" ? "On this iPhone or iPad: open Settings > Apps > Safari > Microphone, choose Ask or Allow, then close Lexi and open her again."
        : d === "android" ? "Tap the icon left of the web address (or hold the Lexi icon > App info), then Permissions > Microphone > Allow, and open Lexi again."
        : "Click the icon left of the web address, set Microphone to Allow, then press Try again. If it still says blocked, open " +
          "Windows Settings > Privacy & security > Microphone and let your browser use it.", "Try again"],
      none: ["Microphone: none found",
        "This computer has no microphone that the browser can use. Connected to it by remote desktop? Then the microphone on " +
        "the PC in front of you isn't passed along. Open Lexi on your own PC or phone instead, or in Remote Desktop " +
        "choose Show Options > Local Resources > Remote audio > Settings > Record from this computer.", "Try again"],
      busy: ["Microphone: can't be opened", "Another program may be using it. Close it, then try again.", "Try again"],
      unsupported: ["Microphone: not available here", "This browser can't record on this page. Open Lexi at her https:// address, or type to her.", ""]
    }[state] || ["Microphone", "", "Allow microphone"];
    return { title: w[0], help: w[1], button: w[2] };
  }
  /* What Lexi says when Talk can't start. */
  function micSays(state) {
    var w = micWords(state);
    return (state === "blocked" ? "Microphone permission was denied, so I can't hear you yet. "
      : state === "ask" ? "I need your OK to use the microphone. "
      : state === "none" ? "I can't find a microphone. " : state === "busy" ? "I couldn't open the microphone. "
      : "This browser can't record here. ") + w.help + " You can type to me meanwhile.";
  }
  /* Draws the status into {title, help, button} and keeps it right when the permission changes. */
  function micPanel(els) {
    var watching = false;
    function draw(state) {
      var w = micWords(state);
      els.title.textContent = (state === "on" ? "\uD83D\uDFE2 " : state === "ask" ? "\u26AA " : "\uD83D\uDD34 ") + w.title;
      els.title.setAttribute("data-mic", state);
      els.help.textContent = w.help;
      els.button.textContent = w.button;
      els.button.style.display = w.button ? "" : "none";
      return state;
    }
    function refresh() {
      if (!watching) {
        watching = true;
        micPermission().then(function (p) {
          if (p) p.onchange = function () { micSeen = null; refresh(); };
        });
        if (navigator.mediaDevices && navigator.mediaDevices.addEventListener)
          navigator.mediaDevices.addEventListener("devicechange", function () { micSeen = null; refresh(); });
      }
      return micCheck().then(draw);
    }
    els.button.addEventListener("click", function () {
      els.button.disabled = true;
      micRequest().then(draw).then(function () { els.button.disabled = false; }, function () { els.button.disabled = false; });
    });
    return { refresh: refresh, draw: draw };
  }
  var MIC = { check: micCheck, request: micRequest, failed: micFailed, words: micWords, says: micSays, panel: micPanel,
              worked: function () { micSeen = "on"; } };

  /* ---- the phone's or browser's own voice, said reliably (David, 2026-12-23: "Test voice and select voices
     don't always work" on the server, where Lexi's own voice isn't installed) ----
     Shared by the Lexi app and the floating Lexi. On an iPhone:
     - a line given right after a stop is dropped or never reports back (WebKit bug 238189), so it waits a moment;
     - the engine can hang until it is stopped (bug 321436), so a line that never starts is tried once more;
     - "finished" can get lost, which left every later line waiting, so silence for 2 s counts as finished. */
  function createDeviceVoice(isIOS) {
    var REST_MS = 350, stoppedAt = 0;
    function synth() { return global.speechSynthesis; }
    function stop() { stoppedAt = Date.now(); try { synth().cancel(); } catch (e) {} }
    /* o: wanted() still the current line; started(); pick() a voice; silent(why) it never started; lost() it ended unseen */
    function say(u, o) {
      var ios = isIOS(), wait = ios ? Math.max(0, stoppedAt + REST_MS - Date.now()) : 0;
      function go() {
        if (!o.wanted()) return;
        try { if (synth().paused) synth().resume(); } catch (e) {}
        if (ios && !u.voice && o.pick) { var v = o.pick(); if (v) { try { u.voice = v; } catch (e) {} } }
        synth().speak(u);
        setTimeout(function () {
          if (o.wanted() && !o.started() && !synth().speaking) o.silent("never started in 1.5 s");
        }, 1500);
        if (!ios) return;
        setTimeout(function () {
          if (o.wanted() && !o.started()) o.silent("said speaking, never started in 4 s");
        }, 4000);
        var quiet = 0, watch = setInterval(function () {
          if (!o.wanted()) { clearInterval(watch); return; }
          if (!o.started() || synth().speaking || synth().pending) { quiet = 0; return; }
          if (++quiet >= 2) { clearInterval(watch); o.lost(); }
        }, 1000);
      }
      if (wait) setTimeout(go, wait); else go();      /* no wait = still inside the tap, which iPhones need the first time */
    }
    return { say: say, stop: stop };
  }

  /* ---- the iPhone's play button at the top of the screen (David, 2026-12-23) ----
     iOS puts any sound a page plays in its Now Playing card and leaves it there afterwards; tapping it can open a
     different home-screen app (Apple forum 852546). So the card says Lexi while she talks, its pause stops her, and
     it is taken away when she is done. */
  function createNowPlaying(isIOS, audio, busy, stopTalking) {
    var timer = null;
    function session() { return isIOS() && global.navigator && navigator.mediaSession || null; }
    function clear() {
      clearTimeout(timer);
      if (!isIOS() || busy()) return;
      var a = audio();
      try { if (a && a.getAttribute("src")) { a.onplay = a.onended = a.onerror = null; a.pause(); a.removeAttribute("src"); a.load(); } } catch (e) {}
      var s = session();
      if (s) { try { s.metadata = null; s.playbackState = "none"; } catch (e) {} }
    }
    return {
      talking: function () {
        clearTimeout(timer);
        var s = session();
        if (!s) return;
        try {
          if (global.MediaMetadata) s.metadata = new MediaMetadata({ title: "Lexi", artist: "AI-Prowler",
            artwork: [{ src: "/lexi/icon-192.png", sizes: "192x192", type: "image/png" }] });
          s.setActionHandler("pause", stopTalking); s.setActionHandler("stop", stopTalking);
        } catch (e) {}
      },
      done: function () { clearTimeout(timer); timer = setTimeout(clear, 1200); },   /* the next line may follow */
      clear: clear
    };
  }

  /* The voices of a device, each with a value of its own: iPhones list one name for several accents ("Eddy" in US and
     UK English), and by name alone the first of them was always the one that spoke. */
  function voiceChoices(voices) {
    var n = {}, seen = {};
    voices = voices.filter(function (v) { return /^en/i.test(v.lang || ""); });
    voices.forEach(function (v) { n[v.name] = (n[v.name] || 0) + 1; });
    return voices.map(function (v) {
      var many = n[v.name] > 1;
      return { voice: v, value: many ? v.name + "|" + v.lang : v.name, label: many ? v.name + " (" + v.lang + ")" : v.name };
    }).filter(function (c) { if (seen[c.value]) return false; seen[c.value] = true; return true; });
  }
  function chosenVoice(voices, saved) {
    if (!saved) return null;
    var c = voiceChoices(voices), i;
    for (i = 0; i < c.length; i++) if (c[i].value === saved) return c[i].voice;
    for (i = 0; i < c.length; i++) if (c[i].voice.name === saved) return c[i].voice;
    return null;
  }

  /* ---- a photo or file attached to the conversation (David, 2026-12-25), shared by the panel and the widget ----
     o: {button, list, input (the text box), token(), surface(), state(text)}. The phone's own menu offers the camera. */
  var FILE_TYPES = "image/*,.heic,.pdf,.docx,.xlsx,.xlsm,.csv,.txt,.md,.log";
  function smaller(file) {
    /* A phone photo is 3 to 12 MB. Shrunk here to 2600 dots, about 1 MB, it goes quickly on mobile data and is still good to keep with a job. */
    if (!/^image\/(jpeg|png|webp)$/.test(file.type) || file.size < 900000 || !window.createImageBitmap) return Promise.resolve(file);
    return createImageBitmap(file, { imageOrientation: "from-image" }).then(function (bmp) {
      var k = Math.min(1, 2600 / Math.max(bmp.width, bmp.height)), c = document.createElement("canvas");
      c.width = Math.round(bmp.width * k); c.height = Math.round(bmp.height * k);
      var g = c.getContext("2d");
      g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height);
      g.drawImage(bmp, 0, 0, c.width, c.height);
      return new Promise(function (done) {
        c.toBlob(function (b) { done(b && b.size < file.size ? b : file); }, "image/jpeg", 0.88); });
    }).catch(function () { return file; });
  }
  function fileTray(o) {
    var pick = document.createElement("input"), sending = 0, items = [];
    pick.type = "file"; pick.multiple = true; pick.accept = FILE_TYPES; pick.className = "lexi-pick";
    pick.style.display = "none"; pick.setAttribute("aria-hidden", "true"); pick.tabIndex = -1;
    o.button.parentNode.insertBefore(pick, o.button.nextSibling);
    /* On a phone or tablet one tap opens the camera itself; the paper clip is for a picture or file that is there already. */
    var shoot = null;
    if (window.matchMedia && matchMedia("(pointer: coarse)").matches) {
      var cam = document.createElement("button");
      shoot = document.createElement("input");
      shoot.type = "file"; shoot.accept = "image/*"; shoot.setAttribute("capture", "environment"); shoot.className = "lexi-shoot";
      shoot.style.display = "none"; shoot.setAttribute("aria-hidden", "true"); shoot.tabIndex = -1;
      cam.type = "button"; cam.className = "lexi-cam";
      cam.innerHTML = '<svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 8h3l2-3h6l2 3h3a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V9a1 1 0 0 1 1-1z"/>' +
        '<circle cx="12" cy="13" r="3.5"/></svg><span>Camera</span>';
      cam.title = "Take a picture"; cam.setAttribute("aria-label", "Take a picture");
      o.button.parentNode.insertBefore(cam, o.button); o.button.parentNode.insertBefore(shoot, o.button);
      cam.addEventListener("click", function () { shoot.value = ""; shoot.click(); });
      shoot.addEventListener("change", function () { add(shoot.files); });
    }
    function ask(path, headers, body) {
      return fetch(path, { method: "POST", headers: Object.assign({ "Authorization": "Bearer " + o.token() }, headers), body: body })
        .then(function (r) { return r.json().catch(function () { return { ok: false }; }); });
    }
    var problem = "", drawn = "";
    function draw(list) {
      if (list) items = list;
      var now = JSON.stringify([items, sending, problem]);
      if (now === drawn) return;              /* the pages ask every few seconds: a finger on the X keeps its button */
      drawn = now;
      o.list.textContent = "";
      items.forEach(function (f) {
        var chip = document.createElement("span"), x = document.createElement("button");
        chip.className = "lexi-file"; chip.title = f.about || "";
        var name = document.createElement("span");
        name.textContent = (f.kind === "photo" ? "\uD83D\uDCF7 " : "\uD83D\uDCC4 ") + f.name;
        x.type = "button"; x.textContent = "\u2715"; x.setAttribute("aria-label", "Remove " + f.name);
        x.addEventListener("click", function () {
          ask("/lexi-api/attach-remove", { "Content-Type": "application/json" }, JSON.stringify({ id: f.id }))
            .then(function (r) { if (r.files) draw(r.files); }).catch(function () { problem = "I couldn't remove that just now. Please try again."; draw(); });
        });
        chip.appendChild(name); chip.appendChild(x); o.list.appendChild(chip);
      });
      if (sending) { var s = document.createElement("span"); s.className = "lexi-file"; s.textContent = "Reading the file\u2026"; o.list.appendChild(s); }
      if (problem) { var p = document.createElement("span"); p.className = "lexi-file-no"; p.setAttribute("role", "alert"); p.textContent = problem; o.list.appendChild(p); }
      o.list.classList.toggle(o.hidden || "hidden", !items.length && !sending && !problem);
    }
    function add(files) {
      files = Array.prototype.slice.call(files || []);
      if (!files.length) return Promise.resolve();
      sending += 1; problem = ""; draw();
      var chain = Promise.resolve();
      files.forEach(function (f) {
        chain = chain.then(function () { return smaller(f); }).then(function (blob) {
          return ask("/lexi-api/attach?surface_id=" + encodeURIComponent(o.surface() || "") + "&name=" + encodeURIComponent(f.name || "photo.jpg"),
            { "Content-Type": blob.type || "application/octet-stream" }, blob);
        }).then(function (r) {
          if (r.files) items = r.files;
          if (!r.ok) problem = r.message || "I couldn't read that file.";
        }).catch(function () { problem = "I couldn't send that file. Check your connection and try again."; });
      });
      return chain.then(function () {
        sending -= 1; draw();
        if (!problem) { o.state("Got it. Ask me about " + (files.length > 1 ? "them" : "it") + ", or say which job or folder to save " + (files.length > 1 ? "them" : "it") + " to."); if (!("ontouchstart" in window)) o.input.focus(); }
      });
    }
    o.button.addEventListener("click", function () { pick.value = ""; pick.click(); });
    pick.addEventListener("change", function () { add(pick.files); });
    o.input.addEventListener("paste", function (e) {
      var f = e.clipboardData && e.clipboardData.files;
      if (f && f.length) { e.preventDefault(); add(f); }
    });
    return { draw: draw, add: add, count: function () { return items.length; }, busy: function () { return sending > 0; } };
  }

  /* ---- The conversation moves at her speed (David, 2026-12-26: "slow the scroll down as the same speed as lexi so the user can
     read as it being made") ----
     A reading line goes down the newest words: with her voice while she talks, else at the speed she would say them. The
     conversation scrolls only as far as keeps that line a little below the middle. The person's own words show at once.
     Scrolling back by hand stops it until the next turn, or until they scroll down again; it never pulls anyone back up.
     o.blocks: the turns and cards, top to bottom; o.busy: she is saying something, or about to; o.rate: speech speed;
     o.still: reduced motion. */
  var SAID_PER_SEC = 15, READ_AT = 0.55;
  function plainText(el) {
    var walk = document.createTreeWalker(el, NodeFilter.SHOW_TEXT), str = "", map = [], n;
    while ((n = walk.nextNode()))
      for (var i = 0; i < n.data.length; i++) {
        var c = n.data[i].toLowerCase();
        if (/[a-z0-9]/.test(c)) { str += c; map.push([n, i]); }
      }
    return { str: str, map: map };
  }
  /* where in el she is reading: {start, end} in pixels from its top, or null when she says it in other words */
  function findSaid(el, text) {
    var want = String(text).toLowerCase().replace(/[^a-z0-9]/g, ""), p = plainText(el), i, j, tail;
    if (!want) return null;
    i = p.str.indexOf(want.slice(0, 20));
    if (i < 0 && want.length > 30) { i = p.str.indexOf(want.slice(10, 30)); if (i >= 0) i = Math.max(0, i - 10); }
    if (i < 0) return null;
    tail = want.slice(-16); j = p.str.indexOf(tail, i);
    j = j >= 0 && j - i < want.length * 1.6 ? j + tail.length - 1 : Math.min(i + want.length, p.str.length) - 1;
    function edge(k, side) {
      var r = document.createRange(); r.setStart(p.map[k][0], p.map[k][1]); r.setEnd(p.map[k][0], p.map[k][1] + 1);
      return r.getBoundingClientRect()[side] - el.getBoundingClientRect().top;
    }
    return { start: edge(i, "top"), end: edge(j, "bottom") };
  }
  function createFollow(box, o) {
    var at = null, say = null, back = false, held = false, touching = false, pos = -1, high = 0, raf = 0, before = 0;
    box.style.overflowAnchor = "none";
    function most() { return Math.max(0, box.scrollHeight - box.clientHeight); }
    function top(el) { return el.getBoundingClientRect().top - box.getBoundingClientRect().top + box.scrollTop; }
    function put(y) { box.scrollTop = pos = Math.max(0, Math.min(most(), y)); }
    function now() { return performance.now() / 1000; }
    /* the reading line, on something that is still there */
    function line(list) {
      if (!list.length) return null;
      if (!at) at = { el: list[list.length - 1], y: Infinity };
      var i = list.indexOf(at.el);
      if (i < 0) { i = Math.min(at.i || 0, list.length - 1); at = { el: list[i], y: Infinity }; }
      at.i = i; at.y = Math.min(at.y, at.el.offsetHeight);
      return at;
    }
    function read(list) { return at.i === list.length - 1 && at.y >= at.el.offsetHeight - 1; }
    function want(list) { return read(list) ? most() : Math.min(most(), top(at.el) + at.y - box.clientHeight * READ_AT); }
    function advance(list, dt) {
      if (!o.busy()) say = null;
      else if (!say) return;                                   /* her voice is being made: wait for it */
      else {
        if (say.found === undefined) {
          say.found = null;
          for (var k = 0; k < list.length + 6 && !say.found; k++) {      /* from the line on, then a little way back */
            var n = k < list.length - at.i ? at.i + k : at.i - 1 - (k - (list.length - at.i));
            if (n < 0 || n >= list.length) break;
            say.found = findSaid(list[n], say.text);
            if (say.found) say.el = list[n];
          }
        }
        if (say.found && list.indexOf(say.el) >= 0) {
          var f = Math.max(0, Math.min(1, (now() - say.t) / say.secs)), y = say.found.start + (say.found.end - say.found.start) * f;
          if (top(say.el) + y > top(at.el) + at.y) at = { el: say.el, y: y, i: list.indexOf(say.el) };
          return;
        }
      }
      while (dt > 0 && !read(list)) {
        var h = at.el.offsetHeight, n2 = (at.el.textContent || "").length;
        var speed = Math.max(20, Math.min(160, SAID_PER_SEC * (o.rate() || 1) * h / Math.max(1, n2))), need = (h - at.y) / speed;
        if (need > dt || at.i === list.length - 1) { at.y = Math.min(h, at.y + speed * dt); return; }
        dt -= need; at = { el: list[at.i + 1], y: 0, i: at.i + 1 };
      }
    }
    function tick() {
      raf = 0;
      var t = now(), dt = Math.min(0.1, t - before), h = box.clientHeight, list = o.blocks(), fresh = !high;
      before = t; high = h;
      if (!h || held || !line(list)) return;
      advance(list, dt);
      var to = want(list), cur = Math.abs(box.scrollTop - pos) < 2 ? pos : box.scrollTop, gap = to - cur;
      if (fresh && !back) put(to);                             /* it was closed: open where she is */
      else if (!back && !touching && gap > 0) {
        if (!o.still()) put(gap < 0.5 ? to : cur + gap * (1 - Math.exp(-dt / 0.15)));
        else if (gap > h * 0.3 || read(list)) put(to);
      }
      if (!read(list) || (!back && want(list) - pos >= 0.5 && !(box.scrollTop >= most() - 1))) kick();
    }
    function kick() { if (!raf) { if (now() - before > 0.2) before = now(); raf = requestAnimationFrame(tick); } }
    box.addEventListener("scroll", function () {
      var y = box.scrollTop;
      if (!box.clientHeight || Math.abs(y - pos) <= 2) return;             /* this moved it */
      if (y >= most() - 2) back = false;
      else if (y < pos) back = true;
      else if (at && at.el.isConnected && y >= want(o.blocks()) - 4) back = false;
      pos = y; kick();
    });
    box.addEventListener("touchstart", function () { touching = true; }, { passive: true });
    ["touchend", "touchcancel"].forEach(function (ev) { document.addEventListener(ev, function () { touching = false; kick(); }, { passive: true }); });
    new MutationObserver(kick).observe(box, { childList: true, subtree: true, characterData: true });
    if (window.ResizeObserver) new ResizeObserver(kick).observe(box);
    function jump() { at = null; say = null; back = held = false; if (line(o.blocks())) put(most()); kick(); }
    return {
      jump: jump, kick: kick,
      mine: function (el) {                                    /* the person's own words */
        if (o.blocks().pop() === el) return jump();
        at = { el: el, y: Infinity }; say = null; back = held = false; kick();
      },
      hers: function (el) {                                    /* her words or a card: read from their start */
        var list = o.blocks(), i = at ? list.indexOf(at.el) : -1;
        if (!at || back || held || !box.clientHeight || i > list.indexOf(el)) at = { el: el, y: 0, i: list.indexOf(el) };
        back = held = false; kick();
      },
      saying: function (text, secs) { say = { text: text, secs: secs || Math.max(0.5, String(text).length / (SAID_PER_SEC * (o.rate() || 1))), t: now() }; kick(); },
      heard: function (part) { if (say && part > 0) say.t = now() - say.secs * part; },      /* the browser's voice tells how far it is */
      stop: function () { held = true; }
    };
  }

  /* Her text box grows line by line, as in Claude chat, then scrolls; sent, cleared or shortened, it shrinks again (2026-12-29, the owner: "will it
     shrink down after you hit the send button"). Measured on a copy, so the conversation above doesn't jump. A program that sets the text (Send
     empties it) makes no "input" event, so that is noticed here too. */
  function growBox(box) {
    var own = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value");
    function fit() {
      if (!box.clientWidth) { box.style.height = ""; return; }                    /* not on the screen now */
      var css = getComputedStyle(box), copy = document.createElement("textarea"), seen = (window.visualViewport || window).height || window.innerHeight, h, most;
      copy.rows = 1; copy.tabIndex = -1; copy.setAttribute("aria-hidden", "true");
      copy.style.cssText = "position:fixed;left:-9999px;top:0;visibility:hidden;height:0;min-height:0;max-height:none;margin:0;border:0;overflow:hidden;resize:none;box-sizing:border-box";
      ["fontFamily", "fontSize", "fontWeight", "fontStyle", "letterSpacing", "lineHeight", "paddingTop", "paddingRight", "paddingBottom", "paddingLeft", "whiteSpace", "overflowWrap", "wordBreak"].forEach(
        function (k) { copy.style[k] = css[k]; });
      copy.style.width = box.clientWidth + "px"; copy.style.minWidth = copy.style.maxWidth = "0"; copy.style.maxWidth = "none";
      own.set.call(copy, own.get.call(box));
      document.body.appendChild(copy); h = copy.scrollHeight; copy.remove();
      most = Math.max(68, Math.min(212, seen * 0.35));                             /* 8 lines, fewer above a phone's keyboard */
      box.style.height = Math.min(h, most) + "px";
      box.style.overflowY = h > most ? "auto" : "hidden";
      if (h > most && box.selectionEnd >= own.get.call(box).length) box.scrollTop = box.scrollHeight;
    }
    Object.defineProperty(box, "value", { configurable: true, get: function () { return own.get.call(box); }, set: function (v) { own.set.call(box, v); fit(); } });
    box.addEventListener("input", fit); box.addEventListener("focus", fit); window.addEventListener("resize", fit);
    if (window.visualViewport) window.visualViewport.addEventListener("resize", fit);
    fit();
    return fit;
  }

  var api = { createFollow: createFollow, growBox: growBox, FILES: { tray: fileTray, smaller: smaller, TYPES: FILE_TYPES }, MIC: MIC, STAGE: STAGE, createDeviceVoice: createDeviceVoice, createNowPlaying: createNowPlaying, voiceChoices: voiceChoices, chosenVoice: chosenVoice, CLIPS: CLIPS, LOOPS: LOOPS, BASE_IMG: BASE_IMG,
      HOME_POSE: HOME_POSE, TRANSITION_MS: TRANSITION_MS,
      CLIP_TRANSITION_MS: CLIP_TRANSITION_MS,
      transitionPlan: transitionPlan,
              SPRITE: SPRITE, KEYSHAPES: KEYSHAPES,
              keyWeights: keyWeights, capShape: capShape,
              capWeights: capWeights,
              smoothWeights: smoothWeights,
              maskAlphaAt: maskAlphaAt, MOUTH_MASK: MOUTH_MASK,
              VISEMES: VISEMES, OPENNESS: OPENNESS,
              SHAPES: SHAPES, NEUTRAL: NEUTRAL, RIG: RIG,
              shapeAt: shapeAt, smoothShape: smoothShape,
              displacementAt: displacementAt, blinkAt: blinkAt,
              wordVisemes: wordVisemes, visemesForText: visemesForText,
              PAUSE_DUR: PAUSE_DUR, gateTrackTime: gateTrackTime,
              entryAt: entryAt,
              reanchorTrack: reanchorTrack,
              scaleTrackToDuration: scaleTrackToDuration,
              alignTrackToWords: alignTrackToWords,
              normalizeExternalTrack: normalizeExternalTrack,
              visemeAt: visemeAt, stateMedia: stateMedia,
              createStage: createStage,
              openFace: openFace, facePlan: facePlan, faceMoves: faceMoves, faceTooLate: faceTooLate,
              createSpeechQueue: createSpeechQueue };
  global.LexiStage = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
