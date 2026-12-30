/* "Show me" (2026-12-26, the owner: "can Lexi click/navigate at human speed through the App (with a Lexi cursor) to the pages necessary
 * and then explain from there?"). The steps come from lexi/howto.py; widget.js starts this in the app itself.
 *
 * Her cursor goes from place to place like a hand on a mouse. It presses only what opens something: a tab, a page, an empty form. A button
 * that saves, sends, deletes or pays is never pressed, whatever the step says (NEVER; "take me to" presses only an app's own tabs, one is "Pay & Benefits"). Steps of the kind "you" wait for the person.
 * Pause, Back, Next and Stop are on her bar; touching the page yourself pauses her. */
(function () {
  "use strict";
  if (window.LexiTour) return;
  var NEVER = /\b(save|send|delete|remove|pay|create|approve|un-?approve|submit|email|text|charge|upload|sign ?out|clock (in|out)|start trip|import|confirm|yes)\b/i;
  var SPEED = function () { return window.__lexiTourSpeed || 1; };          /* tests only */
  var now = null, sheetMade = false;

  var CSS = "#lexiTour,#lexiTour :where(:not(svg,path)){all:revert;box-sizing:border-box}" +
    "#lexiTour{position:fixed;inset:0;z-index:2147483646;pointer-events:none;font:400 16px/1.4 system-ui,-apple-system,'Segoe UI',sans-serif;color:#16262c;color-scheme:light}" +
    "#lexiTour .lt-ring{position:fixed;border:4px solid #e08a00;border-radius:12px;box-shadow:0 0 0 1px rgba(255,255,255,.85),0 0 18px rgba(224,138,0,.6);opacity:0;transition:opacity .25s}" +
    "#lexiTour .lt-ring.lt-on{opacity:1}" +
    "#lexiTour .lt-cursor{position:fixed;left:0;top:0;width:0;height:0;will-change:transform}" +
    "#lexiTour .lt-cursor svg{position:absolute;left:-3px;top:-2px;width:38px;height:38px;overflow:visible;filter:drop-shadow(0 2px 4px rgba(0,0,0,.45));transition:transform .13s;transform-origin:4px 3px}" +
    "#lexiTour .lt-cursor.lt-down svg{transform:scale(.8)}" +
    "#lexiTour .lt-name{position:absolute;left:25px;top:27px;background:#0b6871;color:#fff;font-size:13px;font-weight:700;line-height:1;padding:5px 9px;border-radius:11px;border:2px solid #fff;" +
      "box-shadow:0 2px 6px rgba(0,0,0,.35)}" +
    "#lexiTour .lt-tap{position:absolute;left:-22px;top:-22px;width:44px;height:44px;border-radius:50%;border:4px solid #e08a00;opacity:0}" +
    "#lexiTour .lt-cursor.lt-down .lt-tap{animation:lt-tap .45s ease-out}" +
    "@keyframes lt-tap{from{opacity:.95;transform:scale(.3)}to{opacity:0;transform:scale(1.5)}}" +
    "#lexiTour .lt-bar{position:fixed;left:50%;transform:translateX(-50%);width:min(470px,calc(100vw - 16px));background:#f7fafa;border:2px solid #0b6871;border-radius:18px;padding:11px 14px 9px;" +
      "pointer-events:auto;box-shadow:0 8px 28px rgba(0,0,0,.4)}" +
    "#lexiTour .lt-bar.lt-low{bottom:max(12px,env(safe-area-inset-bottom))}#lexiTour .lt-bar.lt-high{top:max(12px,env(safe-area-inset-top))}" +
    "#lexiTour .lt-head{display:flex;justify-content:space-between;gap:10px;font-size:13px;color:#4a5d64;margin:0 0 3px}#lexiTour .lt-head b{color:#0b5d66;font-weight:700}" +
    "#lexiTour .lt-say{margin:0 0 7px;font-size:16px;line-height:1.4}" +
    "#lexiTour .lt-note{margin:0 0 7px;font-size:14px;color:#7a4b00}#lexiTour .lt-note:empty{display:none}" +
    "#lexiTour .lt-keys{display:flex;flex-wrap:wrap;gap:7px}" +
    "#lexiTour button{min-height:44px;border-radius:12px;border:1px solid #0b6871;background:#fff;color:#123c4a;padding:7px 13px;font-family:inherit;font-size:15px;cursor:pointer;margin:0}" +
    "#lexiTour button.lt-main{background:#0b6871;color:#fff;font-weight:600}#lexiTour button:disabled{opacity:.45;cursor:default}" +
    "#lexiTour button.lt-stop{margin-left:auto}" +
    "#lexiTour button:focus-visible{outline:3px solid #0b6871;outline-offset:2px}" +
    "@media (prefers-reduced-motion:reduce){#lexiTour *{animation:none!important;transition:none!important}}";
  function style() {
    if (sheetMade) return;
    sheetMade = true;
    try {                                                  /* the Estimator allows no <style> tags */
      var s = new CSSStyleSheet(); s.replaceSync(CSS);
      document.adoptedStyleSheets = Array.prototype.slice.call(document.adoptedStyleSheets).concat(s);
    } catch (e) { var t = document.createElement("style"); t.textContent = CSS; document.head.appendChild(t); }
  }
  function calm() { return !!(window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches); }
  function words(e) { return [e.textContent, e.getAttribute("aria-label"), e.value && e.tagName !== "SELECT" ? e.value : ""].join(" ").replace(/\s+/g, " ").trim(); }

  function start(tour, host) {
    if (now) now.end("again");
    style();
    var box = document.createElement("div");
    box.id = "lexiTour";
    box.innerHTML = '<div class="lt-ring"></div>' +
      '<div class="lt-bar lt-low" role="dialog" aria-label="Lexi is showing you"><p class="lt-head"><b></b><span></span></p><p class="lt-say" aria-live="polite"></p><p class="lt-note" aria-live="polite"></p>' +
      '<div class="lt-keys"><button type="button" class="lt-back">Back</button><button type="button" class="lt-pause">Pause</button><button type="button" class="lt-next">Next</button>' +
      '<button type="button" class="lt-stop">Stop</button></div></div>' +
      '<div class="lt-cursor"><span class="lt-tap"></span><svg viewBox="0 0 38 38" aria-hidden="true"><path d="M3 2 L3 28 L10 21.5 L14.5 32 L19.5 30 L15 19.5 L25 19.5 Z" fill="#0b6871" stroke="#fff" stroke-width="2.4" ' +
      'stroke-linejoin="round"/></svg><span class="lt-name">Lexi</span></div>';
    document.body.appendChild(box);
    var q = function (s) { return box.querySelector(s); };
    var ring = q(".lt-ring"), bar = q(".lt-bar"), cursor = q(".lt-cursor"), sayEl = q(".lt-say"), noteEl = q(".lt-note"),
      backB = q(".lt-back"), pauseB = q(".lt-pause"), nextB = q(".lt-next"), stopB = q(".lt-stop");
    var steps = tour.steps, at = -1, run = 0, paused = false, typed = false, pressed = false, target = null, over = false, waiting = false;
    var b = host.bubble.getBoundingClientRect(), x = b.left + b.width / 2, y = b.top + b.height / 2;
    q(".lt-head b").textContent = tour.auto ? "Taking you there" : tour.title;
    if (tour.auto) { pauseB.style.display = backB.style.display = nextB.style.display = "none"; }

    /* ---- time: a pause holds everything, a new step drops what the old one was waiting for ---- */
    function sleep(ms, mine) {
      return new Promise(function (done) {
        var left = ms * SPEED(), t0 = performance.now();
        (function tick() {
          if (mine !== run || over) return;                /* never answered: that step is over */
          var t1 = performance.now();
          if (!paused) left -= t1 - t0;
          t0 = t1;
          if (left <= 0 && !paused) done(); else setTimeout(tick, 30);
        })();
      });
    }
    function seen(e) { return !!e && !box.contains(e) && !host.root.contains(e) && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== "hidden"; }
    function find(s) {
      var all = [].filter.call(document.querySelectorAll(s.at), function (e) { return !s.has || words(e).indexOf(s.has) >= 0; });
      var got = all.filter(seen)[0];
      if (!got && all[0] && all[0].closest("details:not([open])")) {       /* inside a part that is folded up */
        for (var d = all[0].closest("details"); d; d = d.parentElement && d.parentElement.closest("details")) d.open = true;
        got = all.filter(seen)[0];
      }
      return got || null;
    }
    function waitFor(look, ms, mine) {
      return new Promise(function (done) {
        var left = ms, t0 = performance.now();
        (function tick() {
          if (mine !== run || over) return;
          var got = look(), t1 = performance.now();
          if (!paused) left -= t1 - t0;
          t0 = t1;
          if (got || left <= 0) done(got); else setTimeout(tick, 90);
        })();
      });
    }

    /* ---- her hand ---- */
    function put() { cursor.style.transform = "translate(" + x + "px," + y + "px)"; }
    function spot(e) {
      var r = e.getBoundingClientRect(), wide = r.width > 260;      /* a wide box: near its start, where the words are */
      return [Math.max(6, Math.min(innerWidth - 10, r.left + (wide ? Math.min(120, r.width / 3) : r.width / 2))),
              Math.max(6, Math.min(innerHeight - 10, r.top + Math.min(r.height / 2, 40)))];
    }
    function moveTo(e, mine) {
      return new Promise(function (done) {
        var x0 = x, y0 = y, to = spot(e), far = Math.hypot(to[0] - x0, to[1] - y0), ms = calm() ? 0 : Math.min(1300, 420 + far * 0.95) * SPEED();
        var bend = Math.min(70, far * 0.13) * (to[0] > x0 ? -1 : 1), t = 0, last = performance.now();
        (function frame() {
          if (mine !== run || over) return;
          var n = performance.now();
          if (!paused) t += n - last;
          last = n;
          to = spot(e);                                     /* the page may still be settling */
          var p = ms ? Math.min(1, t / ms) : 1, k = p < 0.5 ? 4 * p * p * p : 1 - Math.pow(-2 * p + 2, 3) / 2;
          x = x0 + (to[0] - x0) * k; y = y0 + (to[1] - y0) * k + Math.sin(Math.PI * k) * bend;
          put();
          if (p < 1) requestAnimationFrame(frame); else done();
        })();
      });
    }
    function hug() {                                        /* the ring stays round it while the page moves */
      if (over) return;
      if (target && !target.isConnected && steps[at]) {     /* the page was drawn anew */
        var anew = find(steps[at]);
        if (anew) { target = anew; if (off(anew)) anew.scrollIntoView({ block: "center", inline: "center" }); var to = spot(anew); x = to[0]; y = to[1]; put(); }
      }
      round();
      requestAnimationFrame(hug);
    }
    function round() {
      if (target && target.isConnected && target.getClientRects().length) {
        var r = target.getBoundingClientRect();
        ring.style.left = r.left - 4 + "px"; ring.style.top = r.top - 4 + "px"; ring.style.width = r.width + 8 + "px"; ring.style.height = r.height + 8 + "px";   /* the words above a box stay readable */
      } else ring.classList.remove("lt-on");
    }
    function aside(e) {                                     /* neither her bar nor her picture covers it */
      var r = e.getBoundingClientRect(), high = r.top + Math.min(r.height / 2, 60) > innerHeight * 0.52;
      bar.classList.toggle("lt-high", high); bar.classList.toggle("lt-low", !high);
      var k = bar.getBoundingClientRect();
      if (host.uncover) host.uncover([r.left, r.top, Math.min(r.width, 320), Math.min(r.height, 90)], [k.left, k.top, k.width, k.height]);
      var p = host.bubble.getBoundingClientRect();      /* on a phone her picture would lie on the Stop button */
      host.root.style.visibility = innerWidth < 700 || (p.left < k.right + 8 && p.right > k.left - 8 && p.top < k.bottom + 8 && p.bottom > k.top - 8) ? "hidden" : "";
    }
    function headed(e) {                                    /* how much of the window's top the page keeps for its own header */
      var r = e.getBoundingClientRect(), px = Math.max(4, Math.min(innerWidth - 4, r.left + r.width / 2)), low = 0;
      for (var n = 0; n < 4; n++) {
        var h = document.elementsFromPoint(px, low + 3).filter(function (o) { return !box.contains(o) && !host.root.contains(o) && !o.contains(e); })[0], stays = null;
        for (; h && h !== document.body && !h.contains(e); h = h.parentElement) if (/fixed|sticky/.test(getComputedStyle(h).position)) stays = h;
        var b = stays ? stays.getBoundingClientRect().bottom : 0;
        if (b <= low || b > innerHeight * 0.4) break;
        low = b;
      }
      return low;
    }
    function off(e) {                                       /* outside the window: a row of tabs that jumped back, say */
      var r = e.getBoundingClientRect(), a = r.left + Math.min(r.width / 2, 60), b = r.top + Math.min(r.height / 2, 40);
      return a < 0 || a > innerWidth || b < 0 || b > innerHeight;
    }
    function reach(s, e, mine, left) {                      /* her hand on it, also when the page is drawn anew under way */
      return moveTo(e, mine).then(function () {
        e = find(s) || e;
        if (left && off(e)) return bring(e, mine, true).then(function () { return reach(s, find(s) || e, mine, left - 1); });
        return e;
      });
    }
    function bring(e, mine, now) {
      for (var d = e.closest("details"); d; d = d.parentElement && d.parentElement.closest("details")) d.open = true;
      var tall = e.getBoundingClientRect().height > innerHeight * 0.6, had = e.style.scrollMarginTop;
      if (tall) e.style.scrollMarginTop = headed(e) + 10 + "px";
      e.scrollIntoView({ block: tall ? "start" : "center", inline: "center", behavior: now || calm() ? "auto" : "smooth" });
      if (tall) setTimeout(function () { e.style.scrollMarginTop = had; }, 1500);
      var last = null;
      return waitFor(function () {                          /* until it lies still */
        var r = e.getBoundingClientRect(), now = [r.left, r.top].join();
        var still = now === last; last = now; return still;
      }, 1500, mine);
    }

    /* ---- the bar ---- */
    function say(text) {
      sayEl.textContent = text;
      if (tour.auto) return;                                /* "Here's the Customers tab ..." was her answer; she isn't cut off */
      host.hush(); host.speak(text);
    }
    function note(text) { noteEl.textContent = text || ""; }
    function keys() {
      var s = steps[at] || {}, last = at === steps.length - 1;
      q(".lt-head span").textContent = tour.auto ? "" : (at + 1) + " of " + steps.length;
      backB.disabled = at < 1;
      pauseB.textContent = paused ? "Go on" : "Pause";
      pauseB.style.display = tour.auto || waiting ? "none" : "";
      nextB.style.display = tour.auto || (s.do === "you" && !last) ? "none" : "";
      nextB.textContent = last ? "Done" : "Next";
      pauseB.classList.toggle("lt-main", paused);
      nextB.classList.toggle("lt-main", !paused);
    }
    function hold(why) { if (over || paused || waiting || tour.auto) return; paused = true; note(why); host.hush(); keys(); }
    function goOn() { paused = false; note(""); keys(); if (steps[at]) host.speak(steps[at].say); }
    function reading(text, mine) {                          /* as long as it takes to say or read it */
      return sleep(Math.max(2300, 1100 + text.length * 48), mine).then(function () {
        return waitFor(function () { return !host.talking(); }, 25000, mine); }).then(function () { return sleep(350, mine); });
    }

    /* ---- one step ---- */
    function press(e, mine) {
      if (!tour.auto && !steps[at].nav && NEVER.test(words(e))) return Promise.reject(new Error("never"));
      pressed = true;
      cursor.classList.add("lt-down");
      return sleep(190, mine).then(function () { e.click(); return sleep(230, mine); }).then(function () { cursor.classList.remove("lt-down"); });
    }
    function step(i, quiet) {
      var mine = ++run, s = steps[i];
      at = i; target = null; waiting = pressed = false; ring.classList.remove("lt-on"); note(""); cursor.classList.remove("lt-down");
      if (!s) { finish(); return; }
      paused = false; keys();
      waitFor(function () { return i || tour.auto || !host.talking(); }, 9000, mine).then(function () {      /* what she was saying first */
        return waitFor(function () { return find(s); }, s.skip ? 1500 : 9000, mine);
      }).then(function (e) {
        if (!e && s.skip) { if (i === steps.length - 1) finish(); else step(i + 1); return; }
        if (!e) { stuck(s.missing || "I can't see that on this page right now, so I'll stop here. It may not be for your role, or it needs something first."); return; }
        return bring(e, mine).then(function () {
          e = find(s) || e;
          aside(e);
          say(s.say);
          return reach(s, e, mine, 2);
        }).then(function (there) {
          target = e = there; ring.classList.add("lt-on"); round();      /* there at once, not a frame round the last one (2026-12-29) */
          if (s.do === "press") {
            return sleep(tour.auto ? 350 : Math.min(1500, 500 + s.say.length * 14), mine).then(function () { e = find(s) || e; return press(e, mine); }).then(function () {
              return s.wait ? waitFor(function () { return find({ at: s.wait }); }, 9000, mine) : true;
            }).then(function (there) {
              if (!there) { stuck("That page didn't open the way I expected, so I'll stop here."); return; }
              if (i === steps.length - 1) return sleep(tour.auto ? 1400 : 2600, mine).then(finish);
              return waitFor(function () { return !host.talking(); }, 15000, mine).then(function () { return sleep(tour.auto ? 250 : 500, mine); }).then(function () { step(i + 1); });
            }, function () { you(s, i, mine, "This one is yours to press. I don't press buttons that save or send."); });
          }
          if (s.do === "you") { you(s, i, mine, ""); return; }
          return reading(s.say, mine).then(function () { if (i === steps.length - 1) finish(); else step(i + 1); });
        });
      });
    }
    function you(s, i, mine, why) {                          /* the person's own press */
      waiting = true; note(why); keys();
      if (i === steps.length - 1) return;                    /* the last one: Done, or pressing it (see touch) */
      if (!s.wait) { waiting = false; nextB.style.display = ""; return; }
      waitFor(function () { return find({ at: s.wait }); }, 1e9, mine).then(function () { sleep(600, mine).then(function () { step(i + 1); }); });
    }
    function stuck(text) {
      if (host.stuck) setTimeout(host.stuck, 1500);
      run++; waiting = true; sayEl.textContent = text; host.hush(); host.speak(text); target = null;
      pauseB.style.display = nextB.style.display = "none"; bar.style.display = ""; backB.disabled = at < 1; stopB.textContent = "Close"; stopB.classList.add("lt-main");
    }
    function covered(e) {
      var p = spot(e), hit = document.elementsFromPoint(p[0], p[1]).filter(function (o) { return !box.contains(o) && !host.root.contains(o); })[0];      /* what lies under herself counts */
      return !!hit && !e.contains(hit) && !hit.contains(e);
    }
    function back() {
      if (at < 1) return;
      stopB.textContent = "Stop"; stopB.classList.remove("lt-main");
      var to = at - 1;
      while (to > 0 && steps[to].skip && !find(steps[to])) to--;
      var e = find(steps[to]);
      if (e && !covered(e)) { step(to); return; }
      if (typed) { note("You've typed something in this form, so I won't close it. Finish it or close it first, then press Back."); return; }
      (tour.close || []).forEach(function (sel) { var c = find({ at: sel }); if (c) c.click(); });
      /* what is needed to be there again: the presses before it, quickly and without words */
      var mine = ++run, first = to;
      while (first > 0 && steps[first].do !== "you" && !(steps[first].do === "press" && find(steps[first]) && !covered(find(steps[first])))) first--;
      (function again(k) {
        if (mine !== run || over) return;
        if (k >= to || steps[k].do === "you") { step(Math.min(k, to)); return; }
        if (steps[k].do !== "press") { again(k + 1); return; }
        waitFor(function () { return find(steps[k]); }, 5000, mine).then(function (el) {
          if (el && (steps[k].nav || !NEVER.test(words(el)))) el.click();
          setTimeout(function () { again(k + 1); }, 450);
        });
      })(first);
    }
    function finish() { end(tour.auto ? "auto" : "done"); }
    function end(how) {
      if (over) return;
      over = true; run++; now = null;
      ["pointerdown", "keydown", "wheel", "input"].forEach(function (n) { window.removeEventListener(n, touch, true); });
      document.removeEventListener("visibilitychange", away);
      if (how !== "done" && how !== "auto") host.hush();
      box.remove();
      host.root.style.visibility = "";
      host.over(how);
    }
    /* ---- the person's own hand comes first ---- */
    function touch(e) {
      if (!e.isTrusted && !window.__lexiTourTest) return;
      var t = e.target;
      if (over || (t && t.nodeType === 1 && (box.contains(t) || host.root.contains(t)))) return;
      if (e.type === "input") { typed = true; return; }
      if (waiting) {
        var s = steps[at];
        if (e.type === "pointerdown" && at === steps.length - 1 && target && target.contains(t)) setTimeout(function () { finish(); }, 500);
        else if (s && s.do === "you") return;
        return;
      }
      if (tour.auto) { end("stopped"); return; }
      hold("Paused, because you're using the page. Press Go on when you're ready.");
    }
    function away() { if (document.visibilityState !== "visible") hold("Paused while you were away. Press Go on when you're ready."); }
    ["pointerdown", "keydown", "wheel", "input"].forEach(function (n) { window.addEventListener(n, touch, { capture: true, passive: true }); });
    document.addEventListener("visibilitychange", away);
    backB.addEventListener("click", back);
    pauseB.addEventListener("click", function () { if (paused) goOn(); else hold("Paused. Press Go on when you're ready."); });
    function next() {
      var s = steps[at];
      host.hush();
      if (s && s.do === "press" && !pressed) {               /* ahead of her: the page still has to open */
        var e = find(s), mine = ++run, i = at;
        paused = false; pressed = true; note("");
        if (!e) { step(i); return; }
        if (s.nav || !NEVER.test(words(e))) e.click();
        waitFor(function () { return !s.wait || find({ at: s.wait }); }, 9000, mine).then(function (there) {
          if (!there) stuck("That page didn't open the way I expected, so I'll stop here.");
          else if (i >= steps.length - 1) finish(); else step(i + 1); });
        return;
      }
      if (at >= steps.length - 1) finish(); else step(at + 1);
    }
    nextB.addEventListener("click", next);
    stopB.addEventListener("click", function () { end("stopped"); });

    now = { end: end, at: function () { return at; } };
    put(); hug(); step(0);
  }
  window.LexiTour = { start: start, stop: function () { if (now) now.end("stopped"); }, running: function () { return !!now; },
                      step: function () { return now ? now.at() : -1; }, never: function (t) { return NEVER.test(t); } };
})();
