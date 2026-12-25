/* Spec check on the Estimate page (2026-12-23, David): "a new spec change happens, and the contractor wants to see how it
 * affects its estimate / cost". Add the spec revisions and addenda, compare them (no AI), then see what each change does
 * to this estimate, priced by the app, and add it with one click.
 *
 * Loaded after estimates.js (el, api, money, when, words, toast, errorBox, route, API, APP_TOKEN, ApiError).
 * The card loads itself (GET /estimates/<id>/spec-check), so a slow comparison never holds up the page.
 */
"use strict";

const SC_STATUS = { different: ["⚠", "Different from the spec"], missing: ["✗", "Missing from the estimate"], check: ["?", "Find out"],
                    covered: ["✓", "Already covered"], other_trade: ["–", "Another trade's work"] };
const SC_ADD = { problem: "doesn't fit the old spec", not_done: "NOT in the new spec", partly: "only partly in the new spec", check: "check by eye",
                 replaced: "changed again by a later addendum", done: "in the new spec", ready: "fits the old spec", notice: "notice" };

function specCheckCard(d) {
  const est = d.estimate;
  const box = el("div", { class: "card section", id: "spec-check" }, el("h3", {}, "📄 Spec check"), el("p", { class: "muted small" }, "Loading…"));
  scLoad(est, box);
  return box;
}

async function scLoad(est, box) {
  try {
    const r = await api("GET", "/estimates/" + est.id + "/spec-check");
    if (!r.available) { box.remove(); return; }
    scDraw(est, box, r);
  } catch (e) { if (e.status !== 401) box.replaceChildren(el("h3", {}, "📄 Spec check"), errorBox(e)); }
}

function scUpload(eid, f, as, onProgress) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("POST", API + "/estimates/" + eid + "/spec-check/upload?name=" + encodeURIComponent(f.name) + "&as=" + as);
    x.withCredentials = true;
    if (APP_TOKEN) x.setRequestHeader("Authorization", "Bearer " + APP_TOKEN);
    x.setRequestHeader("X-Estimator-Request", "1");
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.upload.onprogress = ev => { if (ev.lengthComputable) onProgress(ev.loaded / ev.total); };
    x.onload = () => {
      let data = null;
      try { data = JSON.parse(x.responseText); } catch (e) { data = null; }
      if (x.status >= 200 && x.status < 300 && data && data.ok !== false) resolve(data);
      else reject(new ApiError(x.status, data));
    };
    x.onerror = () => reject(new Error("The upload failed — check the connection and try again."));
    x.send(f);
  });
}

/* Three places, one meaning each (David: "the user does not know where to put the old spec and the new spec"):
 *   1 the spec the estimate was made from   2 the new spec   + addenda that came as separate files
 * The app remembers which is which (GET ... plan) and, when another new spec comes, moves step 1 up only if the last one's
 * changes are on the estimate. */
function scDraw(est, box, r) {
  const base = "/estimates/" + est.id + "/spec-check", reload = () => scLoad(est, box);
  const c = r.check, docs = r.documents, plan = r.plan, byId = Object.fromEntries(docs.map(x => [x.id, x]));
  const old = byId[plan.base], fresh = byId[plan.new], adds = docs.filter(x => x.role === "addendum");
  const others = docs.filter(x => x.role === "spec" && x !== old && x !== fresh);
  const out = el("div", { id: "spec-message", role: "status" });
  const fail = e => { if (e.status !== 401) out.replaceChildren(errorBox(e)); };
  const post = (path, body) => async () => { try { await api("POST", base + path, body); reload(); } catch (e) { fail(e); } };
  const small = (text, fn, attrs) => { const x = el("button", { class: "button small", type: "button", ...attrs }, text); x.addEventListener("click", fn); return x; };
  const remove = x => x.from === "bid package" ? null : small("Remove", post("/remove", { document: x.id }), { "aria-label": "Take " + x.name + " off the list" });

  const picker = (label, as, many) => {
    const inp = el("input", { type: "file", id: "spec-add-" + as, accept: ".pdf,.docx,.txt,.md", multiple: !!many, class: "sc-file", "aria-label": label });
    inp.addEventListener("change", async () => {
      const files = [...inp.files];
      try {
        for (const f of files) await scUpload(est.id, f, as, p => { out.textContent = "Uploading " + f.name + " " + Math.round(100 * p) + "%"; });
        toast(files.length === 1 ? "Added " + files[0].name : "Added " + files.length + " files");
        reload();
      } catch (e) { fail(e); }
      inp.value = "";
    });
    return inp;
  };
  const file = (x, ...more) => el("div", { class: "sc-doc", "data-spec-doc": x.id }, el("strong", {}, "📄 " + x.name), " ",
    el("span", { class: "muted small" }, "added " + when(x.added_at) + (x.from === "bid package" ? ", from the bid package" : "")), " ", ...more, remove(x));
  const step = (n, title, hint, x, as) => el("div", { class: "sc-step", id: "spec-step-" + as },
    el("div", { class: "sc-step-title" }, el("span", { class: "sc-n", "aria-hidden": "true" }, n), el("strong", {}, title)),
    x ? file(x) : null, el("p", { class: "muted small" }, hint),
    x ? el("details", {}, el("summary", { class: "small" }, as === "new" ? "Another new version came out" : "Use a different file"), picker(title, as)) : picker(title, as));

  const parts = [el("h3", {}, "📄 Spec check"),
    el("p", { class: "muted" }, "See what a new spec or an addendum changes, and what that does to this estimate's price."),
    el("div", { class: "sc-steps" },
      step("1", "The spec this estimate was made from", old ? "Keep this one here when a new spec comes out. It's what the new one is compared with."
        : fresh ? "Add it to see only what changed. Don't have it? Leave this empty, and the estimate is checked against the whole new spec."
          : "Start here. With just this one, the estimate is checked against everything the spec asks for.", old, "base"),
      step("2", "The new spec", fresh ? (old ? "Compared with the spec in step 1." : "Checked as a whole, because step 1 is empty.")
        : "Only when a new version comes out. Add it here; step 1 stays as it is.", fresh, "new"))];
  if (plan.held && old) parts.push(el("p", { class: "note", id: "spec-held" }, "Still compared with " + old.name + ", because not every change from " + plan.held +
    " is on this estimate yet. If your estimate already follows " + plan.held + ", choose it below."));
  if (others.length) parts.push(el("details", { id: "spec-others", open: !!plan.held }, el("summary", {}, "Other versions (" + others.length + ")"), others.map(x => file(x,
    small("My estimate follows this one", post("/use", { document: x.id, as: "base" }), { "data-spec-use-base": x.id }), " ",
    small("This is the new spec", post("/use", { document: x.id, as: "new" }), { "data-spec-use-new": x.id }), " "))));

  // ---- addenda: only the ones that came as their own file
  const ticks = adds.map(x => el("input", { type: "checkbox", value: x.id, checked: !plan.handled.includes(x.id), "data-spec-addendum": x.id }));
  parts.push(el("div", { class: "sc-step sc-addenda", id: "spec-step-addenda" },
    el("div", { class: "sc-step-title" }, el("span", { class: "sc-n", "aria-hidden": "true" }, "+"), el("strong", {}, "Addenda that came as separate files"), el("span", { class: "muted small" }, "(optional)")),
    el("p", { class: "muted small" }, "Is the addendum already inside the new spec? Don't add it here. Its changes show up when the specs are compared, and addendum pages bound into a spec are found and checked by themselves."),
    adds.map((x, i) => el("div", { class: "sc-doc", "data-spec-doc": x.id }, el("label", {}, ticks[i], " " + x.name), " ",
      el("span", { class: "muted small" }, plan.handled.includes(x.id) ? "already on this estimate" : "added " + when(x.added_at)), " ", remove(x))),
    picker("Add an addendum", "addendum", true)));

  // ---- one sentence that says what the button does
  const main = fresh || old;
  if (main) {
    const say = el("p", { id: "spec-will" }), go = el("button", { class: "primary", type: "button", id: "spec-run" });
    const picked = () => ticks.filter(t => t.checked).map(t => t.value);
    const tell = () => {
      const more = picked().map(k => byId[k].name).join(", ");
      say.replaceChildren(...(old && fresh ? ["This compares ", el("strong", {}, old.name), " with ", el("strong", {}, fresh.name), more ? " and checks " + more + "." : "."]
        : more ? ["This checks ", el("strong", {}, more), " against " + main.name + "."]
          : ["This reads ", el("strong", {}, main.name), " so the estimate can be checked against everything it asks for in your trades."]),
        " It's free, uses no AI and changes nothing on the estimate.");
      go.textContent = old && fresh ? "Compare the specs" : more ? "Check the addendum" : "Read the spec";
    };
    ticks.forEach(t => t.addEventListener("change", tell));
    tell();
    if (c && c.state === "working") go.disabled = true;
    go.addEventListener("click", async () => {
      go.disabled = true;
      try { await api("POST", base + "/run", { spec: main.id, older: old && fresh ? old.id : "", addenda: picked() }); reload(); }
      catch (e) { go.disabled = false; fail(e); }
    });
    parts.push(say, el("div", { class: "row" }, go));
  }
  parts.push(out);

  if (c) {
    // is this result about the files that are in the steps now?
    const now = main && c.spec_id === main.id && c.older_id === (old && fresh ? old.id : "");
    if (!now && c.state !== "working") parts.push(el("p", { class: "note", id: "spec-earlier" }, "Below is your last check. The files above have changed since" +
      (main ? ". Use the button above to check them." : ".")));
    parts.push(...scResult(est, box, r, c, base, reload));
    if (c.addendum_file) parts.push(el("div", { class: "row" }, small("Use it as an addendum", post("/use", { document: c.addendum_file, as: "addendum" }), { id: "spec-is-addendum" })));
    // done with this one: the next new spec is compared with it
    if (now && c.state === "done" && c.impact && c.mode !== "spec" && (fresh || adds.some(x => !plan.handled.includes(x.id))))
      parts.push(el("div", { class: "row", id: "spec-settle" }, small("✓ My estimate now follows " + (fresh ? fresh.name : "the addenda"), post("/up-to-date", {}), { id: "spec-up-to-date" }),
        el("span", { class: "muted small" }, fresh ? "Moves it to step 1, so the next new spec is compared with it." : "They won't be checked again next time.")));
  }
  box.replaceChildren(...parts);
  if (c && c.state === "working") {
    setTimeout(() => { if (box.isConnected) reload(); }, 2000);
  }
}

function scResult(est, box, r, c, base, reload) {
  const n = c.names;
  const title = c.mode === "revision" ? n.older + " → " + n.spec : c.mode === "addenda" ? n.addenda.join(", ") + " against " + n.spec : n.spec;
  const P = [el("h4", { id: "spec-result-title" }, title), el("p", { class: "muted small" }, "Checked " + when(c.created_at) + (n.addenda.length && c.mode === "revision" ? " · with " + n.addenda.join(", ") : ""))];
  if (c.state === "working") {
    P.push(el("p", { id: "spec-working", "aria-live": "polite" }, "⏳ Reading and comparing: " + (c.step || "starting") + ". You can leave this page; it keeps going."));
    return P;
  }
  if (c.state === "failed") { P.push(el("p", { class: "note warn", id: "spec-failed" }, c.message)); return P; }
  for (const x of c.cautions) P.push(el("p", { class: "note warn", "data-spec-caution": "1" }, "⚠️ " + x));

  if (c.mode === "revision") {
    P.push(el("p", { id: "spec-summary" }, el("strong", {}, "What changed: "), c.summary));
    if (c.points.length) P.push(el("ul", { id: "spec-points" }, c.points.map(x => el("li", {}, x))));
  }
  if (c.addenda && (c.addenda.inside || []).length) P.push(el("p", { class: "note", id: "spec-inside" }, "Found Addendum " + c.addenda.inside.join(" and ") +
    " inside " + n.spec + ", so it was checked too. You don't have to add it."));
  if (c.addenda) P.push(scAddenda(c));
  if (c.changes.length) P.push(scChanges(c));
  if (c.tables.length) {
    P.push(el("details", { id: "spec-tables" }, el("summary", {}, "Tables that changed (" + c.tables.length + ")"), c.tables.map(t => el("div", {},
      el("strong", {}, t.title || "Table"), " ", el("span", { class: "muted small" }, t.status),
      el("ul", {}, t.cells.map(x => el("li", {}, x.row + " / " + x.col + ": ", el("del", {}, x.old || "(blank)"), " ", el("ins", {}, x.new || "(blank)"))),
        t.rows_added.map(x => el("li", {}, el("ins", {}, x.join(" | ")))), t.rows_removed.map(x => el("li", {}, el("del", {}, x.join(" | ")))))))));
  }
  if (c.pictures.length) {
    const wrap = el("details", { id: "spec-pictures" }, el("summary", {}, "Pictures and drawings that changed (" + c.pictures.length + ")"));
    wrap.addEventListener("toggle", () => {
      if (!wrap.open || wrap.dataset.loaded) return;
      wrap.dataset.loaded = "1";
      wrap.append(el("p", { class: "muted small" }, "Old on the left, new on the right. What differs is boxed in red."),
        ...c.pictures.map(p => el("figure", { class: "sc-pic" },
          el("img", { src: API + base + "/" + c.id + "/picture/" + p.n, alt: "Picture " + p.n + ", old and new side by side", loading: "lazy" }),
          el("figcaption", { class: "small" }, "Picture " + p.n + ": " + p.status + (p.new_page || p.old_page ? " (p." + (p.new_page || p.old_page) + ")" : "")))));
    });
    P.push(wrap);
  }
  if (c.report) P.push(el("p", {}, el("a", { id: "spec-report", href: API + base + "/" + c.id + "/report", target: "_blank", rel: "noopener" }, "Open the full report")));
  P.push(...scImpact(est, r, c, base, reload));
  if (c.mode !== "spec") P.push(scLearn(c, base));
  return P;
}

function scAddWords(c, status) {
  const own = { done: "already in the spec's own text", not_done: "NOT in the spec's own text", partly: "only partly in the spec's own text", problem: "doesn't fit the spec's own text" };
  return (c.mode === "spec" && own[status]) || SC_ADD[status] || status;
}

function scAddenda(c) {
  const order = ["problem", "not_done", "partly", "check", "replaced", "done", "ready", "notice"];
  const items = c.addenda.items.slice().sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
  const bad = items.filter(x => ["problem", "not_done", "partly", "check"].includes(x.status)).length;
  const wrap = el("details", { id: "spec-addendum-check", open: bad > 0 },
    el("summary", {}, "Addendum check: " + items.length + " instruction" + (items.length === 1 ? "" : "s") + (bad ? ", " + bad + " to look at" : ", all in order")),
    items.length ? el("table", { class: "list" }, el("thead", {}, el("tr", {}, el("th", {}, "Where"), el("th", {}, "Instruction"), el("th", {}, "Result"))),
      el("tbody", {}, items.map(x => el("tr", { "data-spec-instruction": x.n, "data-status": x.status },
        el("td", {}, x.section + " " + x.para, el("div", { class: "muted small" }, x.addendum)), el("td", {}, x.text),
        el("td", { class: ["problem", "not_done", "partly"].includes(x.status) ? "warn" : "" }, scAddWords(c, x.status), x.why ? el("div", { class: "small" }, x.why) : null)))))
      : el("p", {}, "No instructions could be read from it. Read the addendum yourself."));
  if (c.mode === "revision") {
    const u = c.addenda.uncovered;
    wrap.append(el("p", { id: "spec-uncovered" }, u.length ? "⚠️ " + u.length + " change" + (u.length === 1 ? " is" : "s are") + " in the new spec but in no addendum: " +
      u.slice(0, 40).map(x => "#" + x).join(", ") + (u.length > 40 ? " …" : "") : "Every change in the new spec is in an addendum."));
  }
  return wrap;
}

function scChanges(c) {
  const mark = x => x.marked ? x.marked.flatMap(([op, w]) => [op === " " ? w : el(op === "-" ? "del" : "ins", {}, w), " "])
    : [el(x.kind === "removed" ? "del" : x.kind === "added" ? "ins" : "span", {}, x.new || x.old)];
  return el("details", { id: "spec-changes" }, el("summary", {}, "Every change (" + c.total_changes + ")"),
    el("ul", { class: "plain" }, c.changes.map(x => el("li", { class: "sc-change", "data-spec-change": x.ref },
      el("div", { class: "muted small" }, x.ref + " " + words(x.kind) + " · " + x.where + (x.flags.length ? " · " + x.flags.join(", ") : "")), ...mark(x)))),
    c.total_changes > c.changes.length ? el("p", { class: "muted" }, (c.total_changes - c.changes.length) + " more are in the full report.") : null);
}

// What it does to this estimate: the Inspector agent matches each change to the lines, the app prices it.
function scImpact(est, r, c, base, reload) {
  const insp = r.inspector || {}, imp = c.impact, P = [el("h4", {}, "What it does to this estimate")];
  const run = el("button", { class: imp ? "button" : "primary", type: "button", id: "spec-impact-run" }, imp ? "Run it again" : "Check this estimate");
  const status = el("div", { class: "muted small", id: "spec-impact-status", "aria-live": "polite" });
  const use = el("input", { type: "checkbox", id: "spec-learnings", checked: r.plan.learnings });
  const why = !insp.enabled ? "The Inspector is off — turn it on in AI-Prowler's 🏗 Estimator tab → 🤖 AI agents and budget (Inspector). Or ask Claude, Muse or Grok: “Check estimate " + est.id + " against the new spec.”"
    : !insp.ready ? "The Inspector agent can't run yet: " + (insp.why_not || "its provider is not ready.") : "";
  run.disabled = !!why;
  run.addEventListener("click", async () => {
    run.disabled = true; run.setAttribute("aria-busy", "true");
    const label = run.textContent, t0 = Date.now();
    run.textContent = "⏳ Checking…";
    const tick = () => status.replaceChildren("The Inspector is matching the spec to each line. This takes a minute or more (" + Math.round((Date.now() - t0) / 1000) + " s so far).");
    tick();
    const timer = setInterval(tick, 1000);
    try { await api("POST", base + "/" + c.id + "/impact", { learnings: use.checked }); toast("Spec check done"); reload(); }
    catch (e) { run.disabled = false; run.textContent = label; run.removeAttribute("aria-busy"); if (e.status !== 401) status.replaceChildren(errorBox(e)); }
    finally { clearInterval(timer); }
  });
  if (imp) {
    const t = imp.totals, up = t.price_change_cents;
    const need = imp.items.filter(x => ["different", "missing", "check"].includes(x.status));
    P.push(el("p", { id: "spec-impact-total", class: "note" }, el("strong", {}, !need.length ? "Nothing on this estimate needs to change."
      : t.priced ? "If you take every priced suggestion: " + money(t.now_total_cents) + " → " + money(t.after_total_cents) + " (" + (up >= 0 ? "+" : "−") + money(Math.abs(up)) + ")"
        : "None of these could be priced by the app yet."),
      t.cost_change_cents !== undefined && t.priced ? el("span", { class: "muted" }, " · your cost " + (t.cost_change_cents >= 0 ? "+" : "−") + money(Math.abs(t.cost_change_cents))) : null,
      t.not_priced && need.length ? el("div", { class: "small" }, "⚠️ " + t.not_priced + " item" + (t.not_priced === 1 ? " isn't" : "s aren't") + " in that price yet. See “Find out” and “needs a price” below.") : null));
    if (imp.outdated) P.push(el("p", { class: "note warn", id: "spec-impact-outdated" }, "⚠️ The estimate changed since this check. Run it again."));
    if (!r.editable) P.push(el("p", { class: "note", id: "spec-not-editable" }, r.status === "won"
      ? "The customer accepted this estimate, so put the extra work on a change order (➕ Change order… above)."
      : "This estimate is " + words(r.status) + ". Use ✏️ Reopen for changes… or New version… above, then add the changes here."));
    P.push(el("table", { class: "list", id: "spec-impact" }, el("thead", {}, el("tr", {}, el("th", {}, ""), el("th", {}, "Spec"), el("th", {}, "What to do"), el("th", {}, "Price"), el("th", {}, ""))),
      el("tbody", {}, imp.items.flatMap(x => scItem(est, r, c, base, x)))));
    const left = [];
    if (imp.skipped.length) left.push(imp.skipped.length + " change(s) got no answer (" + imp.skipped.slice(0, 25).join(", ") + "). Read them yourself or run it again.");
    if (imp.not_sent.length) left.push(c.mode === "spec" ? imp.not_sent.length + " part(s) of the spec look like other trades' work and weren't checked."
      : imp.not_sent.length + " change(s) furthest from this estimate's trades weren't checked (" + imp.not_sent.slice(0, 25).join(", ") + ").");
    if (left.length) P.push(el("p", { class: "note warn", id: "spec-impact-left" }, "⚠️ " + left.join(" ")));
    if (imp.learnings && imp.learnings.length) P.push(el("details", { id: "spec-learnings-used" }, el("summary", {}, "🧠 Learnings it was given (" + imp.learnings.length + ")"),
      el("ul", {}, imp.learnings.map(t => el("li", {}, t)))));
    else if (imp.learnings) P.push(el("p", { class: "muted small", id: "spec-learnings-none" }, "🧠 None of your learnings are about this estimate or these changes."));
    P.push(el("p", { class: "muted small" }, imp.no_effect.length + " don't affect this estimate. Checked by " + (imp.by === "chat" ? "your AI chat" : "the Inspector") + " " + when(imp.at) + ". Check the official spec before you send a price."));
  }
  P.push(el("label", { class: "sc-learn" }, use, " 🧠 Also use what AI-Prowler has learned from you ", el("span", { class: "muted small" }, "(your learnings that fit this job: preferences, suppliers, past lessons)")));
  P.push(el("div", { class: "row" }, run, why ? el("span", { class: "muted small", id: "spec-impact-why" }, why) : null), status);
  return P;
}

function scItem(est, r, c, base, x) {
  const [icon, name] = SC_STATUS[x.status] || ["", x.status], act = x.action, out = el("div", {}), rows = [];
  let cell = null, pick = null;
  const send = async (btn, extra) => {
    btn.disabled = true; out.replaceChildren();
    try { await api("POST", base + "/" + c.id + "/apply", { item: x.id, rev: est.rev, ...extra }); toast("On the estimate"); route(); }
    catch (e) { btn.disabled = false; if (e.status !== 401) out.replaceChildren(errorBox(e)); }
  };
  if (x.applied) cell = el("span", { class: "status" }, "✓ on the estimate");
  else if (act && r.editable) {
    const go = el("button", { class: "button", type: "button", "data-spec-apply": x.id }, act.type === "add_line" ? (x.needs_price ? "Add it…" : "Add it") : "Change it");
    if (x.needs_price) {
      const sel = el("select", { "aria-label": "Price book item", "data-spec-pick": x.id }, (act.matches || []).map(p => el("option", { value: p.price_key }, p.description + " — " + money(p.cost_cents) + " / " + p.unit)),
        el("option", { value: "" }, "None of these — type a price"));
      const qty = el("input", { value: act.quantity, size: 5, inputmode: "decimal", "aria-label": "Quantity" });
      const cost = el("input", { size: 8, inputmode: "decimal", placeholder: "$ each", "aria-label": "Unit cost in dollars", "data-spec-cost": x.id });
      const costBox = el("label", { class: "small" }, "Unit cost ", cost), ok = el("button", { class: "primary", type: "button", "data-spec-pick-go": x.id }, "Add it");
      const sync = () => { costBox.hidden = !!sel.value; };
      sel.value = act.matches && act.matches.length && act.matches[0].strong ? act.matches[0].price_key : "";
      sel.addEventListener("change", sync); sync();
      ok.addEventListener("click", () => {
        const extra = { quantity: qty.value.trim() };
        if (sel.value) extra.price_key = sel.value;
        else {
          const v = parseFloat(cost.value.replace(/[$,]/g, ""));
          if (isNaN(v) || v < 0) { out.replaceChildren(el("p", { class: "error" }, "Type the unit cost in dollars, or pick a price book item.")); cost.focus(); return; }
          extra.unit_cost_cents = Math.round(v * 100);
        }
        send(ok, extra);
      });
      pick = el("tr", { hidden: true, "data-spec-pick-row": x.id }, el("td", {}), el("td", { colspan: 4 }, el("div", { class: "row" }, sel, el("label", { class: "small" }, "Qty ", qty), costBox, ok)));
      go.addEventListener("click", () => { pick.hidden = !pick.hidden; });
    } else go.addEventListener("click", () => send(go, {}));
    cell = go;
  }
  const p = x.price_change_cents;
  rows.push(el("tr", { "data-spec-item": x.id, "data-status": x.status },
    el("td", { title: name }, icon),
    el("td", {}, x.what, el("div", { class: "muted small" }, name + " · " + x.refs.slice(0, 8).join(", ") + (x.note ? " · " + x.note : "")),
      (x.learned || []).length ? el("div", { class: "small", "data-spec-learned": x.id }, "🧠 From your learnings: " + x.learned.join("; ")) : null),
    el("td", {}, act ? act.say : x.action_problem ? el("span", { class: "muted small" }, "Change it by hand (" + x.action_problem + ")") : ""),
    el("td", { class: "money" }, p !== undefined ? (p >= 0 ? "+" : "−") + money(Math.abs(p)) : x.needs_price ? "needs a price" : ""),
    el("td", {}, cell, out)));
  if (pick) rows.push(pick);
  return rows;
}

function scLearn(c, base) {
  const wrap = el("div", { class: "row", id: "spec-learn" });
  if (c.learned) { wrap.append(el("span", { class: "muted small" }, c.learned === "yes" ? "🧠 AI-Prowler remembers these changes." : "These changes weren't saved to AI-Prowler's learnings.")); return wrap; }
  const ask = yes => async () => {
    try { const a = await api("POST", base + "/" + c.id + "/learn", { yes }); wrap.replaceChildren(el("span", { class: "muted small", id: "spec-learned" }, a.message)); }
    catch (e) { if (e.status !== 401) wrap.append(errorBox(e)); }
  };
  const y = el("button", { class: "button", type: "button", id: "spec-learn-yes" }, "Yes, remember them"), n = el("button", { class: "button", type: "button", id: "spec-learn-no" }, "No");
  y.addEventListener("click", ask(true)); n.addEventListener("click", ask(false));
  wrap.append(el("span", {}, "🧠 Should AI-Prowler remember these spec changes for later chats?"), y, n);
  return wrap;
}
