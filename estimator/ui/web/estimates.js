/* Estimates screen (Coder 2 Sprint 8): the list, and one estimate with its trades and lines linked both ways to
 * the measurements behind them (spec "Two-way linking").
 *
 * Loaded after app.js (el, api, money, when, words, go, toast, errorBox, askThen, helpLink, canOpen ...).
 * Routes: #/estimates   #/estimates/<id>?line=<line id>
 * Each line shows the measurements that feed it (📏 n); a trade shows where each priced answer came from
 * (measured, differs, typed, waiting) and can be priced again from its approved measurements.
 * Costs and margins only show for roles that can see them (the server leaves them out for the others).
 */
"use strict";

const STATE_WORDS = { measured: "📏 measured", differs: "⚠ differs from the measurements", typed: "typed in",
                      waiting: "📏 measured, not priced yet", none: "—" };

async function renderEstimates(main, screen) {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const status = q.get("status") || "";
  const r = await api("GET", "/estimates?" + new URLSearchParams({ status, limit: 200 }));
  const pick = el("select", { id: "estimates-status", "aria-label": "Status" },
    el("option", { value: "" }, "All"), STATUSES.map(s => el("option", { value: s, selected: s === status }, words(s))));
  pick.addEventListener("change", () => { location.hash = "#/estimates" + (pick.value ? "?status=" + pick.value : ""); });
  const parts = [el("div", { class: "page-head" }, el("h2", {}, screen.label), helpLink("estimates")),
    el("div", { class: "row filters" }, el("label", {}, "Status", pick))];
  const rows = r.estimates || [];
  parts.push(rows.length ? el("table", { class: "list clickable", id: "estimates-list" },
    el("thead", {}, el("tr", {}, el("th", {}, "Estimate"), el("th", {}, "Status"), el("th", {}, "Total"), el("th", {}, "Updated"))),
    el("tbody", {}, rows.map(e => el("tr", { "data-id": e.id, onclick: () => go("#/estimates/" + e.id) },
      el("td", {}, el("a", { href: "#/estimates/" + e.id }, e.title), e.practice ? el("span", { class: "status sample" }, " practice") : null),
      el("td", {}, el("span", { class: "status" }, words(e.status))),
      el("td", { class: "money" }, e.total_cents !== undefined && e.total_cents !== null ? money(e.total_cents) : "—"),
      el("td", {}, when(e.updated_at))))))
    : el("div", { class: "card empty", id: "estimates-empty" }, "No estimates" + (status ? " that are " + words(status) : "") + " yet. ",
      status ? el("a", { href: "#/estimates" }, "Show all estimates") : el("a", { href: "#/projects" }, "Create one from Projects"), "."));
  main.replaceChildren(...parts);
}

async function renderEstimate(main, id) {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const focusLine = +(q.get("line") || 0);
  const d = await api("GET", "/estimates/" + id + "/detail");
  // The price book for "Add a line by hand" and the per-line edit form: a role that can't open it still gets the key box.
  let book = null;
  if (d.can_edit) { try { book = await api("GET", "/price-book"); } catch (e) { book = null; } }
  const est = d.estimate, links = d.links;
  const lineLinks = new Map(links.lines.map(l => [l.line_id, l]));
  const meas = new Map(links.measurements.map(m => [m.id, m]));
  const msg = el("div", { id: "estimate-message", role: "status" });
  const t = est.totals || {};
  const parts = [el("p", {}, el("a", { href: "#/projects/" + est.id }, "← Project home")),
    el("div", { class: "page-head" }, el("h2", {}, "🧮 " + est.title + (est.revision > 1 ? " (v" + est.revision + ")" : "")),
      el("div", { class: "row" }, el("span", { class: "status big" }, words(est.status)), helpLink("estimates")))];
  if (est.editing_warning) parts.push(el("p", { class: "note warn" }, est.editing_warning));
  // A change order: which accepted quote it adds to (2026-11-16, David).
  const co = d.change_order;
  if (co) {
    parts.push(el("div", { class: "card section note", id: "change-order-of" },
      el("strong", {}, "➕ Change order " + co.n), " to ",
      el("a", { href: "#/estimates/" + co.of_estimate_id }, co.of_title),
      co.of_number ? " (accepted quote " + co.of_number + ", " + money(co.of_total_cents) + ")" : "",
      co.job_id ? " · job " + co.job_id : "",
      co.summary ? el("p", { class: "muted" }, "For: " + co.summary) : null,
      el("p", { class: "muted small" }, "Price only the extra or changed work here. Its quote tells the customer it's in addition to the accepted one; when they accept it, the job's amount goes up by it.")));
  } else if (est.change_summary) parts.push(el("p", { class: "muted" }, "What changed in this version: " + est.change_summary));
  // "Other lines" (lines added by hand) is a section but not a trade, so it isn't counted as one (2026-11-16, David).
  const work = (d.work || []).filter(w => w.priced), tradeCount = work.length, onlyServices = tradeCount > 0 && work.every(isService);
  const handLines = est.sections.filter(s => s.module_id === "custom").reduce((n, s) => n + s.lines.length, 0);
  parts.push(el("div", { class: "tiles" }, tile(money(t.total_cents || 0), "total"),
    d.see_margins && t.margin_pct !== undefined ? tile(Math.round(parseFloat(t.margin_pct) * 1000) / 10 + "%", "margin") : null,
    Object.assign(tile(tradeCount, workLabel(work)), { id: "tile-est-trades" }),
    handLines ? tile(handLines, handLines === 1 ? "line added by hand" : "lines added by hand") : null,
    onlyServices && !links.measurements.length ? null : tile(links.measurements.filter(m => m.status === "approved").length, "approved measurements")));
  // Reopened after approval: what changed since, so the next approval only checks that (2026-11-16, David).
  if (d.since_approval) parts.push(sinceApprovalCard(d.since_approval));
  if ((d.change_orders || []).length) {
    parts.push(el("div", { class: "card section", id: "change-orders" }, el("h3", {}, "➕ Change orders"),
      el("table", { class: "list" },
        el("thead", {}, el("tr", {}, el("th", {}, "#"), el("th", {}, "For"), el("th", {}, "Status"), el("th", {}, "Total"))),
        el("tbody", {}, d.change_orders.map(c => el("tr", { "data-change-order": c.id },
          el("td", {}, el("a", { href: "#/estimates/" + c.id }, "Change order " + c.n)), el("td", {}, c.summary || ""),
          el("td", {}, words(c.status)), el("td", { class: "money" }, money(c.total_cents || 0))))))));
  }
  // The project's Director: what to do next and why, and the Approve / Send buttons (2026-11-12, David).
  if (!est.practice && typeof directorPanel === "function") parts.push(directorPanel(est.id));
  parts.push(estimateActions(d, msg), msg);
  // 2026-12-31: an AI on the PC does the work and no API key is in use (open_model.py estimating_note)
  if (d.ai_warning) parts.push(el("p", { class: "note warn", id: "estimate-ai-warning" }, "⚠️ " + d.ai_warning));
  const stale = d.can_edit ? stalePricesCard(d, book, msg) : null;
  if (stale) parts.push(stale);
  // Where each trade's quantities come from (measured / differs / typed / waiting), then its lines.
  const tradesWithoutLines = links.trades.filter(tr => !est.sections.some(s => s.module_id === tr.module_id));
  for (const sec of est.sections) {
    const tr = links.trades.find(x => x.module_id === sec.module_id);
    parts.push(sectionBlock(d, sec, tr, lineLinks, meas, focusLine, msg, book));
  }
  for (const tr of tradesWithoutLines) parts.push(sectionBlock(d, { id: null, module_id: tr.module_id, lines: [], subtotal_cents: 0 }, tr, lineLinks, meas, focusLine, msg, book));
  // 2026-12-23 (David): the spec check - a new spec revision or an addendum, and what it does to this estimate's price.
  if (typeof specCheckCard === "function" && !est.practice) parts.push(specCheckCard(d));
  // The Tax collection review is one card for the whole estimate, not per trade (unlike the Inspector's).
  if (est.sections.some(s => s.lines.length)) parts.push(taxReviewCard(d, msg));
  // The Inspector's code review lives inside each trade's section now (sectionBlock).
  if (!est.sections.length && !tradesWithoutLines.length) {
    const next = d.can_edit
      ? ["Open ", el("a", { href: "#/takeoffs/" + est.id }, "Measure from plans (takeoff)"), ", measure the plans and Recalculate, or add a line below."]
      : ["Ask an estimator to price it."];
    parts.push(el("div", { class: "card empty", id: "estimate-empty" }, "No trades priced yet. ", ...next));
  }
  if (est.sections.length) parts.push(totalsCard(d, links));
  if (d.can_edit) parts.push(addLineForm(d, msg, book));
  const wantAssembly = q.get("assembly");                         // 2026-12-05 (A1): ?assembly=1 or ?assembly=<key>
  const asmBox = d.can_edit ? companyAssemblyForm(d, wantAssembly && wantAssembly !== "1" ? wantAssembly : null) : null;
  if (asmBox) parts.push(asmBox);                                 // 2026-12-03 takeoff parity F5
  main.replaceChildren(...parts);
  if (asmBox && wantAssembly) { asmBox.open = true; asmBox.scrollIntoView({ block: "start" }); }
  if (focusLine) {
    const row = main.querySelector('[data-line="' + focusLine + '"]');
    if (row) { row.classList.add("focus"); row.scrollIntoView({ block: "center" }); const b = row.querySelector(".link-chip"); if (b) b.click(); }
  }
  // 2026-12-01 (David: reopened for changes, the Director should lead back to typing the changes): ?edit=<trade> opens
  // that trade's answers (the windows list, the counts ...) ready to change, scrolled into view.
  const editTrade = q.get("edit");
  if (editTrade) {
    // used once: after "Price it again" the page reloads without the form popping open again
    history.replaceState(null, "", "#/estimates/" + id);
    const b = main.querySelector("#edit-answers-" + CSS.escape(editTrade));
    if (b) { b.click(); b.scrollIntoView({ block: "start" }); }
  }
}

// 2026-12-05 (human-style step 5, P1): a price changed in the Price Book reaches an estimate only when its trade is priced
// again - and nothing on the estimate said so, so a draft could go out at last month's prices. On an estimate that can
// still be changed, this says which trades use older prices (with an example) and prices each again in one click, with
// the same answers. A line whose cost was set by hand is the person's own and isn't counted.
function stalePricesCard(d, book, msg) {
  const est = d.estimate;
  const byKey = new Map(((book && book.prices) || []).map(p => [p.price_key, p]));
  const trades = [];
  for (const sec of est.sections) {
    if (sec.module_id === "custom" || !sec.answers) continue;
    const old = sec.lines.filter(ln => {
      const p = ln.price_key && byKey.get(ln.price_key);
      const handCost = ln.override && ln.override.changed && ("unit_cost_cents" in ln.override.changed || "price_key" in ln.override.changed);
      return p && !handCost && p.cost_cents !== ln.unit_cost_cents;
    });
    if (old.length) trades.push({ sec, old });
  }
  if (!trades.length) return null;
  const tradeName = sec => ((d.links.trades || []).find(t => t.module_id === sec.module_id) || {}).name || words(sec.module_id);
  const rows = trades.map(({ sec, old }) => {
    const ln = old[0], p = byKey.get(ln.price_key);
    const btn = el("button", { class: "button", type: "button", id: "reprice-" + sec.module_id }, "↻ Price " + tradeName(sec) + " with today's prices");
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        const r = await api("POST", "/quick", { module_id: sec.module_id, answers: sec.answers, estimate_id: est.id, rev: est.rev });
        toast(tradeName(sec) + " priced with today's prices" + (r && r.totals ? " — total " + money(r.totals.total_cents) : ""));
        route();
      } catch (e) { btn.disabled = false; if (e.status !== 401) msg.replaceChildren(errorBox(e)); }
    });
    return el("li", { "data-stale-trade": sec.module_id }, el("strong", {}, tradeName(sec)), ": " + old.length + " line" + (old.length === 1 ? "" : "s")
      + " (e.g. " + ln.description + " " + money(ln.unit_cost_cents) + " → " + money(p.cost_cents) + " / " + p.unit + ") ", btn);
  });
  return el("div", { class: "card section note warn", id: "estimate-stale-prices" },
    el("strong", {}, "💲 Your Price Book has changed since this was priced"),
    el("ul", { class: "plain" }, rows),
    el("p", { class: "muted small" }, "Pricing a trade again uses its same answers and keeps any line you changed by hand."));
}

function estimateActions(d, msg) {
  const est = d.estimate, row = el("div", { class: "row", id: "estimate-actions" });
  const out = el("div", { id: "estimate-results" });
  // One button for "the plans changed, update the estimate" (2026-11-20, David: "add a button to update the estimate,
  // I can't figure out how to update the estimate with rev2 items/changes"). Shown when any trade differs from its
  // approved measurements; on an approved or sent estimate it reopens it first (the server asks, saying so).
  const stale = ((d.links || {}).trades || []).filter(t => t.can_use_measurements);
  const updAsk = el("div", { id: "update-plans-ask" });
  if (stale.length && (d.can_edit || d.can_reopen)) {
    const upd = el("button", { class: "primary", type: "button", id: "estimate-update-plans" }, "🔄 Update from the plans…");
    upd.addEventListener("click", () => askThen(updAsk, upd, "/estimates/" + est.id + "/update-from-plans", { rev: est.rev },
      r => "Updated from the plans: " + (r.updated || []).map(t => t.name).join(", ") + " · total " + money((r.totals || {}).total_cents || 0), "update-plans"));
    row.append(upd);
  }
  const services = (d.work || []).length > 0 && d.work.every(isService) && !d.links.measurements.length;         // nothing to measure on plans
  if (d.can_review && !services) row.append(el("a", { class: "button", id: "estimate-review", href: "#/takeoffs/" + est.id }, "📏 Measure from plans (takeoff)"));
  if (d.can_edit) {
    const calc = el("button", { class: "button", type: "button", id: "estimate-calc" }, "Recalculate");
    calc.addEventListener("click", async () => {
      calc.disabled = true;
      try { await api("POST", "/estimates/" + est.id + "/calculate", { rev: est.rev }); toast("Recalculated"); route(); }
      catch (e) { if (e.status !== 401) msg.replaceChildren(errorBox(e)); } finally { calc.disabled = false; }
    });
    row.append(calc);
  }
  const check = el("button", { class: "button", type: "button", id: "estimate-validate" }, "✓ Check it");
  check.addEventListener("click", async () => {
    try { out.replaceChildren(validateCard(await api("GET", "/estimates/" + est.id + "/validate"))); }
    catch (e) { if (e.status !== 401) out.replaceChildren(errorBox(e)); }
  });
  row.append(check);
  if (d.see_margins) {
    const hist = el("button", { class: "button", type: "button", id: "estimate-history" }, "Compare with past jobs");
    hist.addEventListener("click", async () => {
      try { out.replaceChildren(historyCard(await api("GET", "/estimates/" + est.id + "/history"))); }
      catch (e) { if (e.status !== 401) out.replaceChildren(errorBox(e)); }
    });
    row.append(hist);
  }
  // An approved or sent estimate (not won) can be reopened in place (same plans and measurements); the next approval
  // shows only what changed, and a sent quote is replaced by one saying what changed (2026-11-16, David).
  if (d.can_reopen) {
    const ro = el("button", { class: "button", type: "button", id: "estimate-reopen" }, "✏️ Reopen for changes…");
    ro.addEventListener("click", () => {
      const why = el("input", { id: "reopen-why", maxlength: 500, placeholder: "Why? e.g. revise the footer answers", "aria-label": "Why reopen" });
      const goBtn = el("button", { class: "primary", type: "button", id: "reopen-go" }, "Reopen it…");
      const ask = el("div", {});
      out.replaceChildren(el("div", { class: "card section" },
        el("p", { class: "muted small" }, "It goes back to draft so you can change answers and lines. When it's approved again, only what changed needs checking."
          + (est.status !== "approved" ? " The quote the customer was sent is kept on record as replaced, and the updated quote tells them what changed." : "")),
        el("div", { class: "row" }, el("label", {}, "Why (optional)", why), goBtn), ask));
      why.focus();
      goBtn.addEventListener("click", () => askThen(ask, goBtn, "/estimates/" + est.id + "/reopen", { rev: est.rev, reason: why.value.trim() },
        () => { setTimeout(route, 0); return "Reopened for changes"; }, "reopen"));
    });
    row.append(ro);
  }
  if (d.can_edit || d.can_reopen) row.append(el("a", { class: "button", id: "estimate-add-work", href: "#/projects/" + est.id + "?go=work" }, "➕ Add a service or trade"));
  // The customer accepted, then wants more or different work: a change order, priced and quoted on its own.
  if (d.can_change_order) {
    const cb = el("button", { class: "button", type: "button", id: "estimate-change-order" }, "➕ Change order…");
    cb.addEventListener("click", () => {
      const why = el("input", { id: "change-order-why", maxlength: 500, placeholder: "What does the customer want? e.g. extend the patio 10 ft", "aria-label": "What's added or changed" });
      const goBtn = el("button", { class: "primary", type: "button", id: "change-order-go" }, "Make the change order…");
      const ask = el("div", {});
      out.replaceChildren(el("div", { class: "card section" },
        el("p", { class: "muted small" }, "A new estimate just for the extra or changed work. The accepted quote stays as signed; when the customer accepts the change order, the job's amount goes up by it."),
        el("div", { class: "row" }, el("label", {}, "What's added or changed", why), goBtn), ask));
      why.focus();
      goBtn.addEventListener("click", () => {
        if (!why.value.trim()) { why.focus(); return; }
        askThen(ask, goBtn, "/estimates/" + est.id + "/change-order", { change_summary: why.value.trim() },
          r => { setTimeout(() => go("#/estimates/" + r.id), 0); return "Change order " + ((r.change_order || {}).n || "") + " made"; }, "change-order");
      });
    });
    row.append(cb);
  }
  if (d.can_revise) {
    const rev = el("button", { class: "button", type: "button", id: "estimate-revise" }, "New version…");
    rev.addEventListener("click", () => {
      const why = el("input", { id: "revise-why", maxlength: 500, placeholder: "What's changing? e.g. customer added the back patio", "aria-label": "What's changing" });
      const goBtn = el("button", { class: "primary", type: "button", id: "revise-go" }, "Make the new version…");
      const ask = el("div", {});
      out.replaceChildren(el("div", { class: "card section" }, el("div", { class: "row" }, el("label", {}, "What's changing", why), goBtn), ask));
      why.focus();
      goBtn.addEventListener("click", () => {
        if (!why.value.trim()) { why.focus(); return; }
        askThen(ask, goBtn, "/estimates/" + est.id + "/revision", { change_summary: why.value.trim() },
          r => { setTimeout(() => go("#/estimates/" + r.id), 0); return "Version " + r.revision + " made"; }, "revise");
      });
    });
    row.append(rev);
  }
  return el("div", { class: "section" }, row, updAsk, out);
}

function sectionBlock(d, sec, tr, lineLinks, meas, focusLine, msg, book) {
  const est = d.estimate, box = el("div", { class: "card section estimate-trade", "data-module": sec.module_id });
  const name = tr ? tr.name : (sec.module_id === "custom" ? "Other lines" : words(sec.module_id));
  const head = el("div", { class: "page-head" }, el("h3", {}, name), el("strong", { class: "money" }, money(sec.subtotal_cents || 0)));
  box.append(head);
  if (tr) box.append(sourcesTable(d, tr, meas, msg));
  if (tr && d.can_edit && tr.can_use_measurements) {
    const use = el("button", { class: "primary", type: "button", id: "use-" + sec.module_id }, "Price it with the approved measurements…");
    const ask = el("div", {});
    use.addEventListener("click", () => askThen(ask, use, "/estimates/" + est.id + "/use-measurements", { module_id: sec.module_id, rev: est.rev },
      r => name + " priced from the measurements: " + money(r.totals.total_cents) + " in all", "use"));
    box.append(el("div", { class: "row" }, use), ask);
  }
  if (tr && d.can_edit && sec.module_id !== "custom") {
    const edit = el("button", { class: "button", type: "button", id: "edit-answers-" + sec.module_id }, "Edit answers\u2026");
    const form = el("div", {});
    edit.addEventListener("click", () => editAnswers(d, sec, tr, form));
    box.append(el("div", { class: "row" }, edit), form);
  }
  if (sec.id && d.can_options && sec.module_id !== "custom") box.append(optionsBlock(d, sec, msg));
  const bom = bomBlock(d, sec, msg); if (bom) box.append(bom);
  if (sec.id && (d.reviewable_trades || []).includes(sec.module_id) && ((d.inspector || {}).enabled || (d.inspection_reviews || []).some(r => r.module_id === sec.module_id))) box.append(inspectionReviewCard(d, sec, msg));
  // 2026-12-05 (I1, human walk): with the Inspector off the card never drew, so nobody could find out the code check
  // exists. Now the first trade it could check says so in one line, once per estimate, to people who can edit.
  else if (sec.id && d.can_edit && !d._inspectorHint && (d.reviewable_trades || []).includes(sec.module_id) &&
           !(d.inspector || {}).enabled && !(d.inspection_reviews || []).length) {
    d._inspectorHint = true;
    box.append(el("p", { class: "muted small", id: "inspector-off-hint" },
      "🔍 The Inspector agent can check this estimate against the building code and permits for its zip code. " +
      "It's off — turn it on in AI-Prowler's 🏗 Estimator tab → 🤖 AI agents and budget (Inspector)."));
  }
  if (!sec.lines.length) { box.append(el("p", { class: "muted" }, "No lines priced for this trade yet.")); return box; }
  const see = d.see_margins;
  const cols = 4 + (see ? 3 : 0) + (d.can_edit ? 1 : 0);
  const tbl = el("table", { class: "list", id: "lines-" + sec.module_id },
    el("thead", {}, el("tr", {}, el("th", {}, "Line"), el("th", {}, "Quantity"), see ? el("th", {}, "Unit cost") : null,
      see ? el("th", {}, "Waste") : null,
      see ? el("th", { title: "Quantity × unit cost, plus waste and labor burden" }, "Cost") : null,
      el("th", see ? { title: "Cost plus overhead, profit and tax" } : {}, see ? "Price (with markups)" : "Price"),
      el("th", {}, "From the plans"),
      d.can_edit ? el("th", {}, "") : null)));
  const body = el("tbody", {});
  // 2026-12-06 (David): in "Other lines", lines that came from a company assembly sit under the assembly's
  // name, so the estimate shows what it contains. Grouped by calc.company_assembly.key (the stable identity);
  // the name shown is calc.company_assembly.name. Hand-entered lines carry no company_assembly and keep
  // "entered by hand" - never misattributed. Only the custom section groups; other sections never carry it.
  const assemblyOf = ln => (sec.module_id === "custom" && ln.calc && ln.calc.company_assembly) ? ln.calc.company_assembly : null;
  let lastAsmKey = null;
  for (const ln of sec.lines) {
    const asm = assemblyOf(ln);
    if (asm && asm.key !== lastAsmKey) {
      body.append(el("tr", { class: "assembly-group", "data-assembly-group": asm.key },
        el("td", { colspan: cols }, el("strong", {}, "🧩 " + (asm.name || asm.key)))));
    }
    lastAsmKey = asm ? asm.key : null;
    const lk = lineLinks.get(ln.id) || { measurement_ids: [], proposed_ids: [], questions: [] };
    const ids = lk.measurement_ids.concat(lk.proposed_ids);
    const sub = el("tr", { class: "line-links", hidden: true }, el("td", { colspan: cols }, lineMeasurementList(est, ln, lk, meas, d)));
    let chip;
    if (ids.length) {
      chip = el("button", { class: "link-chip", type: "button", "data-line-chip": ln.id, title: "Show the measurements behind this line" },
        "📏 " + lk.measurement_ids.length + (lk.proposed_ids.length ? " (+" + lk.proposed_ids.length + " to review)" : ""));
      chip.addEventListener("click", () => { sub.hidden = !sub.hidden; chip.classList.toggle("open", !sub.hidden); });
    } else if (asm) {
      chip = el("span", { class: "muted small" }, "🧩 company assembly");
    } else {
      chip = el("span", { class: "muted small" }, lk.questions.length ? "not measured" : "entered by hand");
    }
    // 2026-12-05 (human-style step 5, E1): a line changed by hand says so, with who and why, and can be put back
    const changedByHand = ln.override && sec.module_id !== "custom";
    const row = el("tr", { "data-line": ln.id },
      el("td", {}, ln.description, el("span", { class: "muted small" }, " · " + words(ln.kind)),
        changedByHand ? el("div", { class: "small warn", "data-line-override": ln.id },
          "✎ changed by hand" + (ln.override.by ? " by " + ln.override.by : "") + (ln.override.reason ? ": " + ln.override.reason : "")) : null),
      el("td", {}, ...(shownQty(ln) ? [shownQty(ln), Number(ln.quantity) !== Number(ln.calc.show_quantity)
        ? el("div", { class: "muted small", "data-priced-as": ln.id, title: "The answers (how dirty, stories, size...) make it more or less work, so it's priced as this much." }, "priced as " + num2(ln.quantity) + " " + ln.unit) : null]
        : [num2(ln.quantity) + " " + ln.unit])),
      see ? el("td", { class: "money" }, ln.unit_cost_cents !== undefined ? money(ln.unit_cost_cents) : "—") : null,
      see ? el("td", {}, Math.round(parseFloat(ln.waste_pct || 0) * 1000) / 10 + "%") : null,
      see ? el("td", { class: "money", "data-line-cost": ln.id }, linePrice(ln) ? money(linePrice(ln).cost_cents || 0) : "—") : null,
      el("td", Object.assign({ class: "money" }, see && linePrice(ln) ? { title: markupNote(linePrice(ln)) } : {}),
        money(ln.total_cents || 0),
        see && linePrice(ln) ? el("div", { class: "muted small", "data-line-markup": ln.id }, markupNote(linePrice(ln))) : null),
      el("td", {}, chip));
    body.append(row, sub);
    if (d.can_edit) {
      const cell = el("td", {});
      const editBtn = el("button", { class: "button", type: "button", "data-line-edit": ln.id }, "Edit\u2026");
      const delBtn = el("button", { class: "button", type: "button", "data-line-del": ln.id }, "Delete\u2026");
      cell.append(editBtn, " ", delBtn);
      let formRow = null, formSeq = 0;
      const closeForm = () => { formSeq++; if (formRow) { formRow.remove(); formRow = null; } };
      if (changedByHand) {
        const backBtn = el("button", { class: "button", type: "button", "data-line-revert": ln.id, title: "Put this line back to how the trade priced it" }, "↩ Put back…");
        cell.append(" ", backBtn);
        backBtn.addEventListener("click", () => {
          closeForm();
          const ask = el("div", {});
          const cancel = el("button", { class: "button", type: "button" }, "Cancel");
          cancel.addEventListener("click", closeForm);
          formRow = el("tr", { class: "line-edit" }, el("td", { colspan: cols }, ask, el("div", { class: "row" }, cancel)));
          row.after(formRow);
          askThen(ask, backBtn, "/estimates/" + est.id + "/lines/" + ln.id, { rev: est.rev, revert: true }, () => "Line put back as priced", "line-revert");
        });
      }
      row.append(cell);
      editBtn.addEventListener("click", async () => {
        closeForm();
        const seq = formSeq;
        // The price book is fetched fresh when the form opens, so an item added since this page loaded is in the
        // list (2026-12-06, David); a failed fetch falls back to the copy the page loaded, so editing still works.
        let fresh = book;
        try { fresh = await api("GET", "/price-book"); } catch (e) { fresh = book; }
        if (seq !== formSeq) return;
        formRow = lineEditRow(d, sec, ln, cols, closeForm, fresh);
        row.after(formRow);
      });
      delBtn.addEventListener("click", () => { closeForm(); formRow = lineDeleteRow(d, sec, ln, cols, closeForm); row.after(formRow); });
    }
  }
  tbl.append(body);
  box.append(tbl);
  return box;
}

function linePrice(ln) { return ln.calc && ln.calc.price ? ln.calc.price : null; }

function markupNote(p) {
  const parts = ["cost " + money(p.cost_cents || 0)];
  if (p.burden_cents) parts.push("incl. labor burden " + money(p.burden_cents));
  // 2026-12-16 (Vicki): the sales tax the contractor pays on its materials is inside the cost - say so, so the
  // markups can be seen to cover it (pricing/stack.py: overhead and profit are figured on cost incl. this tax)
  if (p.contractor_tax_cents) parts.push("incl. sales tax you pay " + money(p.contractor_tax_cents));
  if (p.overhead_cents) parts.push("+ overhead " + money(p.overhead_cents));
  if (p.profit_cents) parts.push("+ profit " + money(p.profit_cents));
  if (p.tax_cents) parts.push("+ tax " + money(p.tax_cents));
  return parts.join(" ");
}

// The whole estimate at the bottom: each trade and the lines added by hand, then the markups and the total
// (2026-11-16, David).
function totalsCard(d, links) {
  const est = d.estimate, t = est.totals || {}, see = d.see_margins;
  const nameOf = s => {
    const tr = links.trades.find(x => x.module_id === s.module_id);
    return tr ? tr.name : (s.module_id === "custom" ? "Other lines (added by hand)" : words(s.module_id));
  };
  const costOf = s => s.lines.reduce((n, ln) => n + ((linePrice(ln) || {}).cost_cents || 0), 0);
  const row = (label, cost, price, cls) => el("tr", cls ? { class: cls } : {}, el("th", {}, label),
    see ? el("td", { class: "money" }, cost === null ? "" : money(cost)) : null, el("td", { class: "money" }, price === null ? "" : money(price)));
  const rows = est.sections.map(s => row(nameOf(s), costOf(s), s.subtotal_cents || 0));
  rows.forEach((r, i) => r.setAttribute("data-section", est.sections[i].module_id));
  const sum = est.sections.reduce((n, s) => n + (s.subtotal_cents || 0), 0);
  rows.push(row("Subtotal", see ? (t.cost_cents || 0) : null, sum, "subtotal"));
  if (see) {
    rows.push(el("tr", { class: "muted" }, el("th", {}, "Of which: overhead"), el("td", {}, ""), el("td", { class: "money" }, money(t.overhead_cents || 0))));
    rows.push(el("tr", { class: "muted" }, el("th", {}, "Of which: profit"), el("td", {}, ""), el("td", { class: "money" }, money(t.profit_cents || 0))));
    rows.push(el("tr", { class: "muted" }, el("th", {}, "Of which: sales tax charged to the customer"), el("td", {}, ""), el("td", { class: "money" }, money(t.tax_cents || 0))));
    if (t.contractor_tax_cents) rows.push(el("tr", { class: "muted", id: "totals-contractor-tax" },
      el("th", {}, "Sales tax you pay on materials (in the cost above, marked up)"),
      el("td", { class: "money" }, money(t.contractor_tax_cents)), el("td", {}, "")));
  }
  if (t.minimum_charge_adjustment_cents) rows.push(row("Minimum charge adjustment", null, t.minimum_charge_adjustment_cents));
  if (t.rounding_adjustment_cents) rows.push(row("Rounding", null, t.rounding_adjustment_cents));
  rows.push(row("Total", null, t.total_cents || 0, "total"));
  return el("div", { class: "card section", id: "estimate-totals" }, el("h3", {}, "Estimate total"),
    el("table", { class: "list totals" },
      el("thead", {}, el("tr", {}, el("th", {}, "Trade / section"), see ? el("th", {}, "Cost") : null, el("th", {}, "Price (with markups)"))),
      el("tbody", {}, rows)), taxNotes(t, see));
}

// 2026-12-27 (the owner: "put a warning on inspections and tax rates that AI can make mistakes and should be checked")
const AI_CAUTION = {
  tax: "AI can make mistakes. Check the tax rate and who pays it with the revenue department of the state the job is in, or your tax adviser, before you rely on it.",
  inspection: "AI can make mistakes and miss things. Local rules vary: check this list, the code edition and the permits with the building department before you rely on it. It doesn't replace an inspection.",
};
function aiCaution(kind) { return el("p", { class: "note warn small", "data-ai-caution": kind }, "⚠️ " + AI_CAUTION[kind]); }

// Why the sales tax is what it is, per trade (2026-12-16, David: "when charging tax note why in the estimate"). Written
// by the tax guide when the estimate was priced (estimating/tax_guide.py). People who see margins get the full note
// (the tax paid on materials, the rule); others get the customer's line. Recalculate looks up anything missing.
function taxNotes(t, see) {
  const notes = t.tax_notes || [];
  if (!notes.length) return null;
  return el("div", { class: "note" + (t.tax_pending ? " warn" : ""), id: "estimate-tax-notes" },
    el("strong", {}, "🧾 Sales tax" + (t.tax_zip ? " (job site zip " + t.tax_zip + ")" : "")),
    el("ul", {}, notes.map(n => el("li", { "data-tax-trade": n.trade, class: n.pending ? "warn" : "" },
      see ? n.text : (n.customer_text || n.text),
      see && n.sources && n.sources.length ? el("span", { class: "muted small" }, " Sources: ",
        ...n.sources.slice(0, 3).flatMap((x, i) => [i ? ", " : "", el("a", { href: x.url, target: "_blank", rel: "noopener" }, x.title)])) : null))),
    t.tax_pending ? el("p", { class: "muted small" }, "Press Recalculate to have the tax agent look up what's missing.") : null,
    aiCaution("tax"));
}

// What changed since the estimate was last approved (it was reopened): only these need checking again.
function sinceApprovalCard(s) {
  const items = s.answers.map(a => el("li", {}, el("strong", {}, a.trade + ": "), a.label + " ",
      el("span", { class: "muted" }, (a.from === null ? "none" : a.from) + " → "), a.to === null ? "none" : a.to))
    .concat(s.lines.map(l => el("li", {}, el("strong", {}, l.trade + ": "), l.description + " ",
      el("span", { class: "muted" }, l.change + (l.fields ? " (" + l.fields.join(", ").replace(/_/g, " ") + ")" : "") + ", "),
      (l.from || "—") + " → " + (l.to || "—"))));
  return el("div", { class: "card section note", id: "since-approval" },
    el("h3", {}, "✏️ Changed since it was approved"),
    el("p", {}, s.summary + "."),
    items.length ? el("ul", {}, items) : null,
    s.unchanged_lines ? el("p", { class: "muted small" }, "The other " + s.unchanged_lines + " line(s) are as approved; only the changes above need checking.") : null);
}

function num2(v) { const n = parseFloat(v); return isNaN(n) ? String(v) : n.toLocaleString(undefined, { maximumFractionDigits: 2 }); }

function sourcesTable(d, tr, meas, msg) {
  const rows = tr.questions.filter(q => q.state !== "none" || q.measurement_ids.length || q.proposed_ids.length);
  if (!rows.length) return el("p", { class: "muted small" }, "Nothing on this trade comes from the plans yet.");
  return el("table", { class: "kv sources", id: "sources-" + tr.module_id },
    rows.map(q => el("tr", { "data-question": q.id, class: "state-" + q.state },
      el("th", {}, q.label),
      el("td", {}, (q.answer !== null && q.answer !== undefined ? "priced at " + num2(q.answer) + (q.unit ? " " + q.unit : "") : "not priced"),
        q.measured !== null && q.measured !== undefined ? " · measured " + num2(q.measured) + (q.unit ? " " + q.unit : "") : "",
        " · ", el("span", { class: "status" + (q.state === "differs" ? " sample" : "") }, STATE_WORDS[q.state] || q.state),
        q.proposed_ids.length ? el("span", { class: "muted small" }, " · " + q.proposed_ids.length + " waiting for approval") : null))));
}

// (Not lineMeasurements: the web scripts share one global scope, and review.js has a function of that name.)
function lineMeasurementList(est, ln, lk, meas, d) {
  const ids = lk.measurement_ids.concat(lk.proposed_ids);
  const list = el("ul", { class: "plain line-measurements", "data-line-list": ln.id },
    ids.map(mid => {
      const m = meas.get(mid) || { id: mid };
      return el("li", { "data-mid": mid },
        (m.status === "approved" ? "🔒 " : "⏳ ") + (m.label || words(m.feeds)) + (m.room ? " (" + m.room + ")" : "") + " · " +
        num2(m.qty) + " " + (m.unit || "") + " · " + (m.status === "approved" ? "approved" : "waiting for approval") + " ",
        d.can_review && m.sheet_id ? el("a", { href: "#/takeoffs/" + est.id + "?m=" + mid }, "show on the plan") :
          el("span", { class: "muted small" }, m.sheet_id ? "" : "typed, not on a sheet"));
    }));
  const parts = [el("p", { class: "small" }, "Its quantity comes from " + lk.questions.map(words).join(", ") + ". Only approved measurements are priced.")];
  if (d.can_review && ids.some(mid => (meas.get(mid) || {}).sheet_id)) {
    parts.push(el("p", {}, el("a", { class: "button", href: "#/takeoffs/" + est.id + "?line=" + ln.id, id: "line-on-plan-" + ln.id }, "Show all of them on the plan")));
  }
  return el("div", {}, ...parts, list);
}

function optionsBlock(d, sec, msg) {
  const est = d.estimate, saved = (d.options || []).filter(o => o.module_id === sec.module_id);
  const defs = ((d.scenario_defs || {})[sec.module_id]) || [];
  const tip = el("div", { class: "options-tip", id: "options-tip-" + sec.module_id, hidden: true },
    el("p", {}, "Good / better / best prices different versions of this trade \u2014 for example, different materials or finishes \u2014 so you can offer the customer a choice. Nothing changes until you pick one with \u201CUse this one\u2026\u201D."),
    defs.length
      ? el("ul", {}, defs.map(o => el("li", {}, o.label)))
      : el("p", { class: "muted" }, "This trade has no built-in options yet."));
  const sum = el("summary", { class: "options-tip-target", id: "options-summary-" + sec.module_id },
    "Good / better / best options", tip);
  sum.addEventListener("mouseenter", () => { tip.hidden = false; });
  sum.addEventListener("mouseleave", () => { tip.hidden = true; });
  const wrap = el("details", { class: "options", id: "options-" + sec.module_id, open: saved.length > 0 }, sum);
  const out = el("div", {});
  const show = opts => out.replaceChildren(el("table", { class: "list" },
    el("thead", {}, el("tr", {}, el("th", {}, "Option"), el("th", {}, "Total"), el("th", {}, ""))),
    el("tbody", {}, opts.map(o => {
      const ask = el("div", {});
      const choose = o.current || o.chosen ? el("span", { class: "status" }, "this quote")
        : el("button", { class: "button", type: "button", "data-option": o.id }, "Use this one…");
      if (choose.tagName === "BUTTON") {
        choose.addEventListener("click", () => askThen(ask, choose, "/estimates/" + est.id + "/options/choose",
          { option_id: o.id, module_id: sec.module_id, rev: est.rev }, () => "Switched to " + o.label, "option"));
      }
      return el("tr", {}, el("td", {}, o.label), el("td", { class: "money" }, money(o.total_cents)), el("td", {}, choose, ask));
    }))));
  if (saved.length) show(saved);
  const price = el("button", { class: "button", type: "button", id: "options-price-" + sec.module_id }, saved.length ? "Price them again" : "Price the options");
  price.addEventListener("click", async () => {
    price.disabled = true;
    try { show((await api("POST", "/estimates/" + est.id + "/options", { module_id: sec.module_id })).options); }
    catch (e) { if (e.status !== 401) out.replaceChildren(errorBox(e)); } finally { price.disabled = false; }
  });
  wrap.append(el("div", { class: "row" }, price), out);
  return wrap;
}

// The Bill of Materials for one construction trade: the material lines, aggregated by price book item,
// with the quantity to order (waste included) and a checklist of what's ordered already. Service trades
// and "Other lines" have no list, so nothing renders for them.
function bomBlock(d, sec, msg) {
  const est = d.estimate, see = d.see_margins;
  const entry = (d.bom || []).find(b => b.module_id === sec.module_id);
  const items = (entry && entry.items) || [];
  if (!items.length) return null;
  const costOf = item => item.unit_cost_cents === undefined || item.unit_cost_cents === null ? null
    : Math.round(item.unit_cost_cents * parseFloat(item.order_quantity));
  const rows = items.map(item => {
    const box = el("input", { type: "checkbox", checked: item.ordered, "aria-label": "Ordered: " + item.description,
      "data-bom-ordered": item.item_key });
    box.addEventListener("change", async () => {
      const ordered = box.checked;
      box.disabled = true;
      try {
        await api("POST", "/estimates/" + est.id + "/bom/ordered",
          { section_id: entry.section_id, item_key: item.item_key, ordered });
      } catch (e) {
        box.checked = !ordered;
        if (e.status !== 401) msg.replaceChildren(errorBox(e));
      } finally { box.disabled = false; }
    });
    const cost = costOf(item);
    return el("tr", { "data-bom-item": item.item_key },
      el("td", {}, item.description),
      el("td", {}, num2(item.order_quantity)),
      el("td", {}, item.unit),
      el("td", {}, item.supplier || "\u2014"),
      see ? el("td", { class: "money" }, cost === null ? "\u2014" : money(cost)) : null,
      el("td", {}, box));
  });
  const csvCell = v => { const s = String(v === null || v === undefined ? "" : v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
  // The total material cost: every priced item; unpriced ones are counted so the total isn't read as complete.
  const costs = items.map(costOf);
  const total = costs.reduce((a, c) => a + (c === null ? 0 : c), 0);
  const unpriced = costs.filter(c => c === null).length;
  const totalNote = unpriced ? " (" + unpriced + " item" + (unpriced === 1 ? "" : "s") + " not priced)" : "";
  const totalRow = see ? [["Total" + totalNote, "", "", "", "", (total / 100).toFixed(2)]] : [];
  const csv = [["Item", "Qty to order", "Unit", "Supplier", "Unit cost", "Cost"]]
    .concat(items.map(item => {
      const cost = costOf(item);
      return [item.description, item.order_quantity, item.unit, item.supplier || "",
        item.unit_cost_cents === undefined || item.unit_cost_cents === null ? "" : (item.unit_cost_cents / 100).toFixed(2),
        cost === null ? "" : (cost / 100).toFixed(2)];
    }))
    .concat(totalRow)
    .map(r => r.map(csvCell).join(",")).join("\r\n");
  const copy = el("button", { class: "button", type: "button", id: "bom-copy-" + sec.module_id }, "Copy list");
  copy.addEventListener("click", async () => {
    const text = items.map(item => item.order_quantity + " " + item.unit + " \u2014 " + item.description).join("\n");
    const withTotal = see ? text + String.fromCharCode(10) + "Total: " + money(total) + totalNote : text;
    try { await navigator.clipboard.writeText(withTotal); toast("Bill of materials copied"); }
    catch (e) { msg.replaceChildren(errorBox(e)); }
  });
  const download = el("button", { class: "button", type: "button", id: "bom-csv-" + sec.module_id }, "Download CSV");
  download.addEventListener("click", () => {
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    const a = el("a", { href: url, download: "bom-" + est.id + "-" + sec.module_id + ".csv" });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  return el("details", { class: "bom", id: "bom-" + sec.module_id },
    el("summary", {}, "Bill of Materials (" + items.length + (items.length === 1 ? " item" : " items")
      + (see ? " · " + money(total) : "") + ")"),
    el("div", { class: "row" }, copy, download),
    el("table", { class: "list", id: "bom-table-" + sec.module_id },
      el("thead", {}, el("tr", {}, el("th", {}, "Item"), el("th", {}, "Qty to order"), el("th", {}, "Unit"),
        el("th", {}, "Supplier"), see ? el("th", {}, "Cost") : null, el("th", {}, "Ordered"))),
      el("tbody", {}, rows),
      see ? el("tfoot", {}, el("tr", { id: "bom-total-" + sec.module_id },
        el("th", {}, "Total materials" + totalNote), el("td", {}), el("td", {}), el("td", {}),
        el("th", { class: "money" }, money(total)), el("td", {}))) : null));
}

// Run a review that can take minutes (the AI on this PC). The way to AI-Prowler can drop after about 100 seconds while the PC works on
// (2026-12-31): then look every few seconds whether the new review is there. newest(answer) gives the latest review's id, or 0.
async function runReview(path, body, newest) {
  const before = newest(await api("GET", path)), until = Date.now() + 15 * 60000;
  try { await api("POST", path, body); } catch (e) {
    if ((e.status && !NO_WAY.includes(e.status)) || NEVER_CAME.includes(e.status)) throw e;
    for (;;) {
      await new Promise(ok => setTimeout(ok, window.__reviewWait || 5000));
      let now = before;
      try { now = newest(await api("GET", path)); } catch (x) { if (x.status === 401) throw x; }
      if (now !== before) return;
      if (Date.now() > until) throw e;
    }
  }
}

// The Inspector's code review of one trade: run it, read the checklist, add what's missing.
function inspectionReviewCard(d, sec, msg) {
  const est = d.estimate, insp = d.inspector || {},
    review = (d.inspection_reviews || []).find(r => r.module_id === sec.module_id) || null;
  const box = el("div", { class: "card section", id: "inspection-review-" + sec.module_id },
    el("h3", {}, "🔍 Inspection review"), aiCaution("inspection"));
  const zips = (est.address || "").match(/\b\d{5}\b/g) || [];
  const zipFromAddress = zips.length ? zips[zips.length - 1] : "";
  const zip = (review && review.zip_code) || zipFromAddress;
  if (review) {
    const j = review.jurisdiction || {};
    const place = (j.city ? j.city + ", " + j.state_abbr : "Zip " + review.zip_code) + (j.county ? " (" + j.county + ")" : "");
    const edition = (j.edition || {}).code || "Code edition not in the local table";
    box.append(el("p", { class: "muted", id: "inspection-jurisdiction-" + sec.module_id },
      place + " — " + edition + (j.verified === false ? " (unverified — the zip lookup was unreachable)" : ""),
      " · reviewed " + when(review.created_at)));
  }
  const runRow = el("div", { class: "row" });
  let zipInput = null;
  if (!zipFromAddress) {
    zipInput = el("input", { id: "inspection-zip-" + sec.module_id, maxlength: 5, inputmode: "numeric", value: zip || "",
      placeholder: "Zip code", "aria-label": "Zip code" });
    runRow.append(el("label", {}, "Zip code", zipInput));
  } else if (!review) {
    runRow.append(el("span", { class: "muted" }, "Zip " + zipFromAddress + " (from the address)"));
  }
  const run = el("button", { class: "button", type: "button", id: "inspection-run-" + sec.module_id },
    review ? "Run the review again" : "Run inspection review");
  runRow.append(run);
  // 2026-12-01 (David: "I hit run inspection review and nothing happened"): it had run - the AI takes about a minute -
  // but the button only grayed out, and an error would have shown at the top of the page, out of sight. Now it says
  // it's working (with the seconds), and the result or the error shows right here.
  const runStatus = el("div", { class: "muted small", id: "inspection-status-" + sec.module_id, "aria-live": "polite" });
  let whyDisabled = "";
  if (!d.can_inspect_review) whyDisabled = "Only the owner, a manager or a staff member can run a review.";
  else if (!insp.enabled) whyDisabled = "The Inspector is off — turn it on in AI-Prowler's 🏗 Estimator tab → 🤖 AI agents and budget (Inspector).";
  else if (!insp.ready) whyDisabled = "The Inspector agent can't run yet: " + (insp.why_not || "its provider is not ready.");
  run.disabled = !!whyDisabled;
  if (whyDisabled) runRow.append(el("span", { class: "muted small" }, whyDisabled));
  run.addEventListener("click", async () => {
    const z = zipInput ? zipInput.value.trim() : zipFromAddress;
    if (!z) { if (zipInput) zipInput.focus(); return; }
    run.disabled = true;
    run.setAttribute("aria-busy", "true");
    run.classList.add("bp-auto-run-busy");
    const label = run.textContent, started = Date.now();
    run.textContent = "⏳ Reviewing…";
    const tick = () => {
      const s = Math.round((Date.now() - started) / 1000);
      runStatus.replaceChildren("The Inspector is checking the code, the jurisdiction and permitting for zip " + z +
        " — this usually takes a minute, up to three on this PC's own AI (" + s + " s so far).");
    };
    tick();
    const timer = setInterval(tick, 1000);
    try {
      await runReview("/estimates/" + est.id + "/inspection-review", { zip_code: z, module_id: sec.module_id },
        a => ((a.reviews || []).find(r => r.module_id === sec.module_id) || {}).id || 0);
      clearInterval(timer);
      run.removeAttribute("aria-busy");
      run.classList.remove("bp-auto-run-busy");
      runStatus.replaceChildren("✓ Review done — loading it…");
      toast("Inspection review done");
      route();
    } catch (e) {
      clearInterval(timer);
      run.removeAttribute("aria-busy");
      run.classList.remove("bp-auto-run-busy");
      run.textContent = label;
      run.disabled = false;
      if (e.status !== 401) runStatus.replaceChildren(errorBox(e));
    }
  });
  box.append(runRow, runStatus);
  if (review) {
    const icon = { pass: "✓", flag: "⚠", missing: "✗" };
    // 2026-11-23 (David: "when I review the inspection and click add to the estimate, nothing happens"): the AI had
    // named items that aren't in the price book, and the refusal showed at the top of the page. Now an item in the
    // price book adds in one click; one that isn't opens a picker right under its row (the closest items, or type a
    // price), and anything that goes wrong is said beside the button.
    const apply = async (btn, out, item, extra) => {
      btn.disabled = true;
      out.replaceChildren();
      try {
        await api("POST", "/estimates/" + est.id + "/inspection-review/" + review.id + "/apply",
          { item_id: item.id, rev: est.rev, ...extra });
        toast("Added to the estimate — see Other lines");
        route();
      } catch (e) {
        if (e.status !== 401) out.replaceChildren(errorBox(e));
        btn.disabled = false;
      }
    };
    const pickerRow = (item, action, cols) => {
      const tr = el("tr", { class: "inspection-pick", "data-inspection-pick": item.id, hidden: "" });
      const matches = action.matches || [];
      const pick = el("select", { "data-inspection-price": item.id, "aria-label": "Price book item" },
        ...matches.map(p => el("option", { value: p.price_key },
          p.description + " — " + money(p.cost_cents) + " / " + p.unit + (p.sample ? " (sample)" : ""))),
        el("option", { value: "" }, "None of these — type a price"));
      const qty = el("input", { "data-inspection-qty": item.id, inputmode: "decimal", maxlength: 20, size: 5,
        value: String(action.quantity || 1), "aria-label": "Quantity" });
      const cost = el("input", { "data-inspection-cost": item.id, inputmode: "decimal", maxlength: 20, size: 8,
        placeholder: "$ each", "aria-label": "Unit cost in dollars" });
      const costLabel = el("label", { class: "small" }, "Unit cost ", cost);
      const sync = () => { costLabel.hidden = !!pick.value; };
      pick.addEventListener("change", sync);
      sync();
      const out = el("div", {});
      const go = el("button", { class: "primary", type: "button", "data-inspection-pick-go": item.id }, "Add it");
      const cancel = el("button", { class: "button", type: "button" }, "Cancel");
      cancel.addEventListener("click", () => { tr.hidden = true; });
      go.addEventListener("click", () => {
        const extra = { quantity: qty.value.trim() };
        if (pick.value) extra.price_key = pick.value;
        else {
          const dollarsTyped = parseFloat(cost.value.replace(/[$,]/g, ""));
          if (isNaN(dollarsTyped) || dollarsTyped < 0) {
            out.replaceChildren(el("p", { class: "error" }, "Type the unit cost in dollars, or pick a price book item."));
            cost.focus();
            return;
          }
          extra.unit_cost_cents = Math.round(dollarsTyped * 100);
        }
        apply(go, out, item, extra);
      });
      tr.append(el("td", {}), el("td", { colspan: String(cols - 1) },
        el("p", { class: "small" }, (action.price_key ? "“" + action.price_key + "” isn't in your price book. " : "") +
          (matches.length ? "Pick the closest item, or type a price:" : "Nothing close in your price book — type a price:")),
        el("div", { class: "row" }, matches.length ? pick : null, el("label", { class: "small" }, "Qty ", qty),
          costLabel, go, cancel),
        out));
      // only a close match is chosen for you; otherwise it starts on "type a price" (the list is still there)
      pick.value = matches.length && matches[0].strong ? matches[0].price_key : "";
      sync();
      return tr;
    };
    const rows = [];
    // 2026-12-01 (David): the review works for any US zip code - first what it settled about the place (codes in force,
    // climate zone, design loads), then the code items, then the permitting items, each part under its own heading
    const groupOf = item => item.group ||
      (String(item.id || "").startsWith("permit_") ? "permit" : String(item.id || "").startsWith("jurisdiction_") ? "jurisdiction" : "code");
    const all = review.checklist || [];
    const ordered = ["jurisdiction", "code", "permit"].flatMap(g => all.filter(i => groupOf(i) === g));
    const j = review.jurisdiction || {};
    const where = "zip " + (review.zip_code || "") + (j.city ? " — " + j.city + ", " + (j.state_abbr || j.state || "") : "") +
      (j.county ? " (" + j.county + ")" : "");
    const headings = {
      jurisdiction: ["inspection-jurisdiction-heading", "data-inspection-jurisdiction", "📍 Jurisdiction for " + where],
      code: ["inspection-code-heading", "data-inspection-code", "🔍 Code check"],
      permit: ["inspection-permit-heading", "data-inspection-permits", "📋 Permitting for " + where],
    };
    const hasJurisdiction = all.some(i => groupOf(i) === "jurisdiction");
    let lastGroup = null;
    ordered.forEach(item => {
      const g = groupOf(item);
      // the code heading only shows when a jurisdiction part comes before it (older reviews have none)
      if (g !== lastGroup && (g !== "code" || hasJurisdiction)) {
        const [cls, data, text] = headings[g];
        rows.push(el("tr", { class: cls, [data]: "1" }, el("td", { colspan: "5" }, el("strong", {}, text))));
      }
      lastGroup = g;
      const action = item.suggested_action;
      let cell = null, picker = null;
      if (action && d.can_edit) {
        const out = el("div", {});
        const missing = action.in_price_book === false;
        const add = el("button", { class: "button", type: "button", "data-inspection-add": item.id },
          missing ? "Add to estimate…" : "Add to estimate");
        if (missing) {
          picker = pickerRow(item, action, 5);
          add.addEventListener("click", () => {
            picker.hidden = !picker.hidden;
            if (!picker.hidden) { const f = picker.querySelector("select, input"); if (f) f.focus(); }
          });
        } else add.addEventListener("click", () => apply(add, out, item, {}));
        cell = el("div", {}, add, out);
      }
      const price = action && action.price ? " — " + money(action.price.cost_cents) + " / " + action.price.unit +
        (action.price.sample ? " (sample price)" : "") : "";
      rows.push(el("tr", { "data-inspection-item": item.id },
        el("td", {}, icon[item.status] || "?"),
        el("td", {}, item.description,
          action ? el("div", { class: "muted small" },
            "Add: " + (action.quantity || 1) + " " + (action.unit || "") + " " + (action.description || action.price_key) +
            price + (action.in_price_book === false ? " (not in your price book)" : "")) : null),
        el("td", {}, item.code_ref),
        el("td", {}, item.note || ""),
        el("td", {}, cell)));
      if (picker) rows.push(picker);
    });
    box.append(el("table", { class: "list", id: "inspection-checklist-" + sec.module_id },
      el("thead", {}, el("tr", {}, el("th", {}, ""), el("th", {}, "Check"), el("th", {}, "Code"), el("th", {}, "Note"), el("th", {}, ""))),
      el("tbody", {}, rows)));
  }
  return box;
}

// The Tax collection review of the tax on the whole estimate: run it, read the per-trade verdicts.
function taxReviewCard(d, msg) {
  const est = d.estimate, tax = d.tax_collector || {},
    review = d.tax_review || null;
  const box = el("div", { class: "card section", id: "tax-review" },
    el("h3", {}, "🧾 Tax collection review"), aiCaution("tax"));
  const zips = (est.address || "").match(/\b\d{5}\b/g) || [];
  const zipFromAddress = zips.length ? zips[zips.length - 1] : "";
  const zip = (review && review.zip_code) || zipFromAddress;
  if (review) {
    const j = review.jurisdiction || {};
    const place = (j.city ? j.city + ", " + j.state_abbr : "Zip " + review.zip_code) + (j.county ? " (" + j.county + ")" : "");
    box.append(el("p", { class: "muted", id: "tax-jurisdiction" },
      place + (j.verified === false ? " (unverified — the zip lookup was unreachable)" : ""),
      " · reviewed " + when(review.created_at)));
    // 2026-12-16: a review made before the estimate was last priced (e.g. before the tax guide) is out of date
    if (review.outdated) box.append(el("p", { class: "note warn", id: "tax-review-outdated" },
      "⚠️ This review is older than the estimate's current prices" +
      (est.totals && est.totals.tax_notes ? " and the tax guide's rates" : "") +
      " — its numbers may not match. Press Run the review again."));
    // The building type the review used, and why - estimates carry no such flag, so the review must say.
    box.append(el("p", { class: "muted", id: "tax-building-type" },
      "Building type: " + words(review.building_type || "") + " — " + (review.assumption || "")));
    // 2026-12-24: which rules it was checked against, looked up for this zip
    if (j.rules) box.append(el("p", { class: "muted", id: "tax-rules" }, "Checked against the rules looked up for this zip code " + when(j.rules.looked_up_at) + ": the rate is " + num(parseFloat(j.rules.rate) * 100, 3) + "%. Read from: ",
      ...(j.rules.sources || []).slice(0, 6).flatMap((s, i) => [i ? ", " : "", /^https?:\/\//.test(s.url) ? el("a", { href: s.url, target: "_blank", rel: "noopener noreferrer" }, s.title) : s.title]),
      j.rules.note ? el("div", { class: "small" }, "Not sure of: " + j.rules.note) : null));
    if (j.rules_problem) box.append(el("p", { class: "note warn", id: "tax-rules-problem" }, "⚠️ The rules for this zip code couldn't be looked up: " + j.rules_problem +
      ". It was checked only against the rules built into AI-Prowler. Press Run the review again to retry."));
  }
  const runRow = el("div", { class: "row" });
  let zipInput = null;
  if (!zipFromAddress) {
    zipInput = el("input", { id: "tax-zip", maxlength: 5, inputmode: "numeric", value: zip || "",
      placeholder: "Zip code", "aria-label": "Zip code" });
    runRow.append(el("label", {}, "Zip code", zipInput));
  } else if (!review) {
    runRow.append(el("span", { class: "muted" }, "Zip " + zipFromAddress + " (from the address)"));
  }
  // The building type for the review: the owner picks it, or leaves it for the review to say.
  const pick = el("select", { id: "tax-building-type-pick", "aria-label": "Building type" },
    el("option", { value: "unknown" }, "Building type: not sure — let the review say"),
    el("option", { value: "residential" }, "Residential"),
    el("option", { value: "nonresidential" }, "Nonresidential"));
  pick.value = (review && review.building_type) || "unknown";
  runRow.append(el("label", {}, "Building type ", pick));
  // 2026-12-24 (a public school in Texas): an exempt owner can take the tax on materials out of the cost
  const owner = el("select", { id: "tax-owner-pick", "aria-label": "Project owner" },
    el("option", { value: "unknown" }, "Not sure — let the review say"),
    el("option", { value: "private" }, "Private: a person or a company"),
    el("option", { value: "exempt" }, "Tax exempt: public school, city, county, state, church"));
  owner.value = (review && review.jurisdiction && review.jurisdiction.owner_type) || "unknown";
  runRow.append(el("label", {}, "Project owner ", owner));
  const run = el("button", { class: "button", type: "button", id: "tax-run" },
    review ? "Run the review again" : "Run tax review");
  runRow.append(run);
  // 2026-12-06 (like I1 for the Inspector): with Tax Collection off the card still shows, so the owner can
  // find out the check exists - the run button says where to turn it on.
  const runStatus = el("div", { class: "muted small", id: "tax-status", "aria-live": "polite" });
  let whyDisabled = "";
  if (!d.can_tax_review) whyDisabled = "Only the owner, a manager or a staff member can run a review.";
  else if (!tax.enabled) whyDisabled = "Tax Collection is off — turn it on in AI-Prowler's 🏗 Estimator tab → 🤖 AI agents and budget (Tax Collection).";
  else if (!tax.ready) whyDisabled = "The Tax Collection agent can't run yet: " + (tax.why_not || "its provider is not ready.");
  run.disabled = !!whyDisabled;
  if (whyDisabled) runRow.append(el("span", { class: "muted small" }, whyDisabled));
  if (!tax.enabled && !review) {
    box.append(el("p", { class: "muted small", id: "tax-collector-off-hint" },
      "🧾 The Tax Collection agent can look up the sales-tax rules for this job's zip code, in any state, and check the estimate against them. " +
      "It's off — turn it on in AI-Prowler's 🏗 Estimator tab → 🤖 AI agents and budget (Tax Collection)."));
  }
  run.addEventListener("click", async () => {
    const z = zipInput ? zipInput.value.trim() : zipFromAddress;
    if (!z) { if (zipInput) zipInput.focus(); return; }
    run.disabled = true;
    const label = run.textContent, started = Date.now();
    run.textContent = "⏳ Reviewing…";
    let looking = true;
    const tick = () => {
      const s = Math.round((Date.now() - started) / 1000);
      runStatus.replaceChildren(looking ? "Looking up the sales-tax rules for zip " + z + " — the first time at a zip code this can take a minute or two (" + s + " s so far)."
        : "Tax Collection is checking the tax on each trade for zip " + z + " — this usually takes about a minute (" + s + " s so far).");
    };
    tick();
    const timer = setInterval(tick, 1000);
    try {
      // the lookup runs in the background and is asked about in short calls; whatever it ends in, the review runs and says so
      let r = await api("POST", "/estimates/" + est.id + "/tax-review/rules", { zip_code: z });
      while (r.state === "looking" && Date.now() - started < 300000) {
        await new Promise(ok => setTimeout(ok, 2500));
        r = await api("POST", "/estimates/" + est.id + "/tax-review/rules", { zip_code: z, wait: true });
      }
      looking = false;
      tick();
      await runReview("/estimates/" + est.id + "/tax-review", { zip_code: z, building_type: pick.value, owner_type: owner.value },
        a => (a.review || {}).id || 0);
      clearInterval(timer);
      runStatus.replaceChildren("✓ Review done — loading it…");
      toast("Tax review done");
      route();
    } catch (e) {
      clearInterval(timer);
      run.textContent = label;
      run.disabled = false;
      if (e.status !== 401) runStatus.replaceChildren(errorBox(e));
    }
  });
  box.append(runRow, runStatus);
  if (review) {
    const icon = { ok: "✓", over: "↑", under: "↓", flag: "⚠" };
    const rows = (review.checklist || []).map(item => el("tr", { "data-tax-item": item.id },
      el("td", {}, icon[item.status] || "?"),
      el("td", {}, item.trade === "company" ? "Tax rate" : words(item.trade || ""),
        el("div", { class: "muted small" }, item.description)),
      el("td", {}, item.rule_name || item.tax_ref),
      el("td", { class: "money" }, money(item.tax_charged_cents || 0)),
      el("td", { class: "money" }, money(item.tax_should_be_cents || 0)),
      el("td", {}, item.note || "")));
    box.append(el("table", { class: "list", id: "tax-checklist" },
      el("thead", {}, el("tr", {}, el("th", {}, ""), el("th", {}, "Trade"), el("th", {}, "Rule"),
        el("th", {}, "Tax collected"), el("th", {}, "Should be"), el("th", {}, "Note"))),
      el("tbody", {}, rows)));
    box.append(el("p", { class: "muted", id: "tax-totals" },
      "Tax collected " + money(review.tax_charged_cents || 0) + " · should be " + money(review.tax_should_be_cents || 0)));
    const inCost = (review.jurisdiction || {}).tax_paid_in_cost;      // left out for people who don't see costs
    if (inCost && inCost.total) box.append(el("p", { class: "muted", id: "tax-in-cost" }, "Tax you pay yourself, already inside the cost: " + money(inCost.total) + " (" + money(inCost.material) + " of it on materials)." +
      ((review.jurisdiction || {}).owner_type === "exempt" ? " The owner is tax exempt, so tax on materials may come out: get the exemption certificate first." : "")));
  }
  box.append(el("p", { class: "muted small" },
    "This review reports; it never changes tax settings or line prices."));
  return box;
}

// ------------------------------------------------------------------ company assemblies (takeoff parity F5, 2026-12-03)
// Pick one of the company's own assemblies, answer its inputs (an option fills several; a measured input comes from the
// estimate's approved measurements when left blank), see every line priced, then add it. Applying it again replaces
// the lines it added before. The assemblies themselves are made and edited on the Price Book's Assemblies page.
function companyAssemblyForm(d, preselect) {
  const est = d.estimate;
  const out = el("div", { id: "ca-form" });
  const box = el("details", { class: "card section", id: "add-assembly" },
    el("summary", {}, "🧩 Add a company assembly"), out);
  let loaded = false;
  box.addEventListener("toggle", async () => {
    if (!box.open || loaded) return;
    loaded = true;
    out.replaceChildren(el("p", { class: "muted" }, "Loading your assemblies…"));
    let list;
    try { list = await api("GET", "/assemblies"); } catch (e) { if (e.status !== 401) out.replaceChildren(errorBox(e)); return; }
    if (!list.company.length) {
      out.replaceChildren(el("p", { class: "muted", id: "ca-none" }, "No company assemblies yet. ",
        el("a", { href: "#/assemblies" }, "Make one or copy a starter kit"), " (deck, AC pad, bathroom floor, bedroom paint…)."));
      return;
    }
    const pick = el("select", { id: "ca-pick", "aria-label": "Assembly" },
      [el("option", { value: "" }, "— choose an assembly —"),
        ...list.company.map(a => el("option", { value: a.key }, a.name + (a.module_id ? " (" + words(a.module_id) + ")" : "")))]);
    const formBox = el("div", { id: "ca-inputs" });
    pick.addEventListener("change", () => assemblyInputs(est, pick.value, formBox));
    out.replaceChildren(el("div", { class: "row" }, el("label", {}, "Assembly ", pick),
      el("a", { class: "small", href: "#/assemblies" }, "Manage assemblies")), formBox);
    if (preselect && list.company.some(a => a.key === preselect)) {       // picked in the Quick estimate (A1)
      pick.value = preselect;
      assemblyInputs(est, preselect, formBox);
    } else pick.focus();
  });
  return box;
}

async function assemblyInputs(est, key, formBox) {
  formBox.replaceChildren();
  if (!key) return;
  let a;
  try { a = await api("GET", "/assemblies/" + encodeURIComponent(key)); } catch (e) { if (e.status !== 401) formBox.replaceChildren(errorBox(e)); return; }
  const fields = {};
  const rows = a.inputs.map(i => {
    let f;
    if (i.type === "choice") {
      f = el("select", { "data-input": i.id, "aria-label": i.label },
        i.choices.map(c => el("option", { value: c.value, selected: c.value === i.default }, c.label)));
    } else if (i.type === "boolean") {
      f = el("input", { type: "checkbox", "data-input": i.id, checked: !!i.default, "aria-label": i.label });
    } else {
      f = el("input", { "data-input": i.id, inputmode: "decimal", maxlength: 20, "aria-label": i.label,
        placeholder: i.from_measurement ? "from the takeoff, else " + i.default : String(i.default) });
    }
    fields[i.id] = { i, f };
    return el("label", {}, i.label + (i.unit ? " (" + i.unit + ")" : "") + " ", f,
      i.from_measurement ? el("span", { class: "muted small" }, " measured") : null);
  });
  const opt = a.options.length ? el("select", { id: "ca-option", "aria-label": "Option" },
    [el("option", { value: "" }, "— no option —"), ...a.options.map(o => el("option", { value: o.id }, o.label))]) : null;
  const go1 = el("button", { class: "primary", type: "button", id: "ca-preview" }, "Price it…");
  const ask = el("div", { id: "ca-ask" });
  formBox.replaceChildren(el("p", { class: "muted small" }, a.description || ""),
    el("div", { class: "qgrid" }, ...rows, opt ? el("label", {}, "Option ", opt) : null),
    el("p", { class: "muted small" }, "Leave a box empty to use the option, the takeoff (measured inputs) or the default."),
    el("div", { class: "row" }, go1), ask);
  const body = () => {
    const answers = {};
    for (const [id, { i, f }] of Object.entries(fields)) {
      if (i.type === "boolean") { if (f.checked !== !!i.default) answers[id] = f.checked; }
      else if (i.type === "choice") { if (f.value !== i.default) answers[id] = f.value; }
      else if (f.value.trim() !== "") answers[id] = f.value.trim();
    }
    return { rev: est.rev, key, answers, option: opt && opt.value ? opt.value : null };
  };
  go1.addEventListener("click", async () => {
    go1.disabled = true;
    ask.replaceChildren();
    try {
      const r = await api("POST", "/estimates/" + est.id + "/company-assembly", body());
      if (!r.needs_confirmation) { toast("Added"); route(); return; }
      const yes = el("button", { class: "primary", type: "button", id: "ca-confirm" }, "Add these lines");
      const no = el("button", { class: "button", type: "button", id: "ca-cancel" }, "Cancel");
      ask.replaceChildren(el("div", { class: "confirm", id: "ca-confirm-box" }, el("p", {}, el("strong", {}, r.question)),
        el("table", { class: "list", id: "ca-lines" },
          el("thead", {}, el("tr", {}, el("th", {}, "Line"), el("th", {}, "Quantity"), el("th", {}, "Waste"), el("th", { class: "money" }, "Cost"))),
          el("tbody", {}, r.lines.map(l => el("tr", {}, el("td", {}, l.description + (l.sample_price ? " (sample price)" : "")),
            el("td", {}, l.quantity + " " + l.unit), el("td", {}, Math.round(parseFloat(l.waste) * 100) + "%"),
            el("td", { class: "money" }, money(l.cost_cents)))))),
        el("p", { class: "muted small" }, "Answers: " + Object.entries(r.answers).map(([k, v]) =>
          words(k) + " " + (v === true ? "yes" : v === false ? "no" : v) + " (" + r.sources[k] + ")").join(" · ")),
        el("div", { class: "row" }, yes, no)));
      no.addEventListener("click", () => ask.replaceChildren(el("p", { class: "muted" }, "Cancelled — nothing added.")));
      yes.addEventListener("click", async () => {
        yes.disabled = no.disabled = true;
        try {
          const done = await api("POST", "/estimates/" + est.id + "/company-assembly", { ...body(), confirm: true });
          toast(a.name + " added" + (done.applied && done.applied.replaced ? " (replaced its earlier lines)" : ""));
          route();
        } catch (e) { yes.disabled = no.disabled = false; if (e.status !== 401) ask.append(errorBox(e)); }
      });
    } catch (e) { if (e.status !== 401) ask.replaceChildren(errorBox(e)); }
    finally { go1.disabled = false; }
  });
}

function addLineForm(d, msg, book) {
  const est = d.estimate;
  const kind = el("select", { id: "line-kind", "aria-label": "Kind" }, d.line_kinds.map(k => el("option", { value: k }, words(k))));
  const desc = el("input", { id: "line-desc", maxlength: 200, placeholder: "e.g. Dumpster rental", "aria-label": "Description" });
  const qty = el("input", { id: "line-qty", inputmode: "decimal", maxlength: 20, value: "1", "aria-label": "Quantity" });
  const unit = el("input", { id: "line-unit", maxlength: 20, value: "ea", "aria-label": "Unit" });
  const cost = el("input", { id: "line-cost", inputmode: "decimal", maxlength: 20, placeholder: "450.00", "aria-label": "Unit cost in dollars" });
  const key = el("input", { id: "line-key", maxlength: 100, placeholder: "or a price book key", "aria-label": "Price book key" });
  const waste = el("input", { id: "line-waste", inputmode: "decimal", maxlength: 6, value: "0", "aria-label": "Waste percent" });
  // Pick a price book item instead of typing its key: fills description, unit, cost and key.
  const prices = ((book && book.prices) || []).slice().sort((a, b) => String(a.description).localeCompare(String(b.description)));
  let picked = null;
  const pick = prices.length ? el("select", { id: "line-pick", "aria-label": "Price book item" },
    el("option", { value: "" }, "Pick a price book item\u2026"),
    prices.map(p => el("option", { value: p.price_key },
      p.description + " \u2014 " + money(p.cost_cents) + " / " + p.unit + (p.sample ? " (sample)" : "")))) : null;
  if (pick) {
    pick.addEventListener("change", () => {
      picked = prices.find(x => x.price_key === pick.value) || null;
      if (!picked) return;
      desc.value = picked.description; unit.value = picked.unit;
      cost.value = dollars(picked.cost_cents); key.value = picked.price_key;
      // The item's own kind (a pump truck is equipment or a sub, not material), so labor and tax come out right.
      if (picked.kind && d.line_kinds.includes(picked.kind)) kind.value = picked.kind;
    });
    // A hand-edited cost is a hand cost, not the price book's: drop the key so the typed cost is used.
    cost.addEventListener("input", () => {
      if (picked && key.value === picked.price_key && cost.value.trim() !== dollars(picked.cost_cents)) {
        key.value = ""; pick.value = ""; picked = null;
      }
    });
  }
  const add = el("button", { class: "primary", type: "button", id: "line-add" }, "Add the line");
  const out = el("div", {});
  add.addEventListener("click", async () => {
    const body = { rev: est.rev, kind: kind.value, description: desc.value.trim(), quantity: qty.value.trim(), unit: unit.value.trim(),
                   waste_pct: String((parseFloat(waste.value) || 0) / 100) };
    if (key.value.trim()) body.price_key = key.value.trim();
    else {
      const dollars = parseFloat(cost.value.replace(/[$,]/g, ""));
      if (isNaN(dollars)) { out.replaceChildren(el("p", { class: "error" }, "Give a unit cost or a price book key.")); cost.focus(); return; }
      body.unit_cost_cents = Math.round(dollars * 100);
    }
    add.disabled = true;
    try { await api("POST", "/estimates/" + est.id + "/lines", body); toast("Line added"); route(); }
    catch (e) { if (e.status !== 401) out.replaceChildren(errorBox(e)); } finally { add.disabled = false; }
  });
  // 2026-12-05 (human-style step 5, E2): the price book item comes first (it fills the rest), and the key - an
  // internal name - is tucked under "Type a price book key" for the few who know theirs.
  return el("details", { class: "card section", id: "add-line" }, el("summary", {}, "＋ Add a line by hand"),
    pick ? el("div", { class: "qgrid" }, el("label", {}, "Price book item (fills the rest)", pick)) : null,
    el("div", { class: "qgrid" }, el("label", {}, "Kind", kind), el("label", {}, "Description", desc), el("label", {}, "Quantity", qty),
      el("label", {}, "Unit", unit), el("label", {}, "Unit cost ($)", cost), el("label", {}, "Waste %", waste)),
    el("details", { class: "small", id: "line-key-box" }, el("summary", { class: "muted" }, "Type a price book key instead"),
      el("label", {}, "Price book key", key)),
    el("div", { class: "row" }, add), out);
}


// Change one priced line in place (quantity, unit cost, waste, description, price book item), with the reason the
// override needs; the server asks first, showing the change, then applies it. Picking another price book item fills
// the description and cost from it, and the picked item stays on the line when the trade is priced again;
// "Back to the trade's own item" clears a pick back to the trade's own item.
function lineEditRow(d, sec, ln, cols, close, book) {
  const est = d.estimate, see = d.see_margins, fromAssembly = sec.module_id !== "custom";
  const desc = el("input", { maxlength: 200, value: ln.description, "aria-label": "Description" });
  const qty = el("input", { inputmode: "decimal", maxlength: 20, value: ln.quantity, "aria-label": "Quantity" });
  const cost = el("input", { inputmode: "decimal", maxlength: 20, placeholder: "unit cost $",
    value: ln.unit_cost_cents !== undefined && ln.unit_cost_cents !== null ? dollars(ln.unit_cost_cents) : "", "aria-label": "Unit cost in dollars" });
  const waste = el("input", { inputmode: "decimal", maxlength: 6, value: Math.round(parseFloat(ln.waste_pct || 0) * 1000) / 10, "aria-label": "Waste percent" });
  const reason = el("input", { maxlength: 300, placeholder: fromAssembly ? "Why this changes (needed)" : "Why (optional)", "aria-label": "Reason" });
  // Pick a price book item instead of the one the line has: fills description and cost, and sets the price key.
  // Every price book item is offered, whatever its unit (2026-12-06, David: no unit comparison here). The line
  // keeps its own unit, and each option shows the item's unit, so a per-sqft pick on a per-ea line is visible.
  // The line's current item is selected. A picked item can be cleared back to the trade's own item.
  const swapped = !!(ln.override && ln.override.changed && ln.override.changed.price_key);
  const prices = ((book && book.prices) || [])
    .slice().sort((a, b) => String(a.description).localeCompare(String(b.description)));
  let picked = null, toDefault = false, pick = null;
  if (prices.length || (fromAssembly && swapped)) {
    const options = [];
    if (!ln.price_key) options.push(el("option", { value: "" }, "Pick a price book item\u2026"));
    if (ln.price_key && !prices.some(p => p.price_key === ln.price_key)) {
      options.push(el("option", { value: ln.price_key, selected: true }, ln.description + " (no longer in the price book)"));
    }
    for (const p of prices) options.push(el("option", { value: p.price_key, selected: p.price_key === ln.price_key },
      p.description + " \u2014 " + money(p.cost_cents) + " / " + p.unit + (p.sample ? " (sample)" : "")));
    if (fromAssembly && swapped) options.push(el("option", { value: "__default__" }, "\u21A9 Back to the trade's own item"));
    pick = el("select", { id: "line-edit-pick-" + ln.id, "aria-label": "Price book item" }, ...options);
    pick.addEventListener("change", () => {
      toDefault = pick.value === "__default__";
      picked = toDefault ? null : prices.find(x => x.price_key === pick.value) || null;
      if (!picked) return;
      desc.value = picked.description;
      if (see) cost.value = dollars(picked.cost_cents);
    });
    // A hand-edited cost is a hand cost, not the price book's: drop the pick so the typed cost is used.
    cost.addEventListener("input", () => {
      if (picked && cost.value.trim() !== dollars(picked.cost_cents)) {
        pick.value = ln.price_key || ""; picked = null;
      }
    });
  }
  const save = el("button", { class: "primary", type: "button" }, "Save the change\u2026");
  const cancel = el("button", { class: "button", type: "button" }, "Cancel");
  const ask = el("div", {});
  cancel.addEventListener("click", close);
  save.addEventListener("click", () => {
    const body = { rev: est.rev };
    if (qty.value.trim() !== String(ln.quantity)) body.quantity = qty.value.trim();
    if (desc.value.trim() !== ln.description) body.description = desc.value.trim();
    if (see) {
      const c = parseFloat(cost.value.replace(/[$,]/g, ""));
      if (!isNaN(c) && Math.round(c * 100) !== ln.unit_cost_cents) body.unit_cost_cents = Math.round(c * 100);
      const w = parseFloat(waste.value);
      if (!isNaN(w) && String(w / 100) !== String(ln.waste_pct)) body.waste_pct = String(w / 100);
    }
    if (toDefault) body.price_default = true;
    else if (picked && picked.price_key !== (ln.price_key || null)) body.price_key = picked.price_key;
    if (fromAssembly && !reason.value.trim()) { ask.replaceChildren(el("p", { class: "error" }, "Say why this priced line changes.")); reason.focus(); return; }
    if (reason.value.trim()) body.reason = reason.value.trim();
    if (!("quantity" in body || "description" in body || "unit_cost_cents" in body || "waste_pct" in body || "price_key" in body || "price_default" in body)) {
      ask.replaceChildren(el("p", { class: "muted" }, "Nothing changed.")); return;
    }
    askThen(ask, save, "/estimates/" + est.id + "/lines/" + ln.id, body, () => "Line changed", "line");
  });
  const fields = [el("label", {}, "Description", desc), el("label", {}, "Quantity", qty)];
  if (see) fields.push(el("label", {}, "Unit cost ($)", cost), el("label", {}, "Waste %", waste));
  if (pick) fields.push(el("label", {}, "Price book item", pick));
  fields.push(el("label", {}, "Reason", reason));
  const note = pick && fromAssembly ? el("p", { class: "muted small" },
    "The item you pick stays on this line when this trade is priced again.") : null;
  // The line's own price book item changed since the line was priced (2026-11-17, David): picking it again does
  // nothing (it's already the one selected), so say what the price book has now and fill it in with one click.
  const mine = prices.find(p => p.price_key === ln.price_key);
  let drift = null;
  // A trade's lines are named by the trade ("Place and finish concrete"), not by their price book item, so for them
  // only a different cost counts; a line added by hand is named after its item, so a new name counts too.
  if (mine && ((see && mine.cost_cents !== ln.unit_cost_cents) || (!fromAssembly && mine.description !== ln.description))) {
    const useIt = el("button", { class: "button", type: "button", id: "line-edit-use-book-" + ln.id }, "Use the price book's");
    useIt.addEventListener("click", () => {
      desc.value = mine.description;
      if (see) cost.value = dollars(mine.cost_cents);
      picked = mine;
      useIt.disabled = true;
    });
    drift = el("p", { class: "note", "data-line-drift": ln.id },
      "This line's price book item is now “" + mine.description + "”" + (see ? " at " + money(mine.cost_cents) + " / " + mine.unit : "")
      + "; this line still has “" + ln.description + "”" + (see ? " at " + money(ln.unit_cost_cents) : "") + ". ", useIt);
  }
  return el("tr", { class: "line-edit" }, el("td", { colspan: cols },
    drift, el("div", { class: "qgrid" }, ...fields), note, el("div", { class: "row" }, save, cancel), ask));
}

// Take one priced line off: the reason comes first (the trade's assembly made it), then the server asks.
function lineDeleteRow(d, sec, ln, cols, close) {
  const est = d.estimate, fromAssembly = sec.module_id !== "custom";
  const reason = el("input", { maxlength: 300, placeholder: fromAssembly ? "Why this line comes off (needed)" : "Why (optional)", "aria-label": "Reason" });
  const take = el("button", { class: "primary", type: "button" }, "Take this line off\u2026");
  const cancel = el("button", { class: "button", type: "button" }, "Cancel");
  const ask = el("div", {});
  cancel.addEventListener("click", close);
  take.addEventListener("click", () => {
    if (fromAssembly && !reason.value.trim()) { ask.replaceChildren(el("p", { class: "error" }, "Say why this priced line comes off.")); reason.focus(); return; }
    const body = { rev: est.rev, remove: true };
    if (reason.value.trim()) body.reason = reason.value.trim();
    askThen(ask, take, "/estimates/" + est.id + "/lines/" + ln.id, body, () => "Line taken off", "line");
  });
  return el("tr", { class: "line-edit" }, el("td", { colspan: cols },
    el("p", {}, "Take off \u201c" + ln.description + "\u201d (" + (shownQty(ln) || num2(ln.quantity) + " " + ln.unit) + ")?"),
    el("div", { class: "qgrid" }, el("label", {}, "Reason", reason)),
    el("div", { class: "row" }, take, cancel), ask));
}

// Re-open a trade's question form with its current answers, and price the trade again on submit
// (quick.answer replaces the trade's lines, so no duplicates).
async function editAnswers(d, sec, tr, form) {
  const est = d.estimate;
  form.replaceChildren(el("p", { class: "muted" }, "Loading the questions\u2026"));
  let q;
  try { q = await api("GET", "/modules/" + encodeURIComponent(sec.module_id) + "/questions"); }
  catch (e) { if (e.status !== 401) form.replaceChildren(errorBox(e)); return; }
  // Every saved answer comes from the trade's section: tr.questions only lists the questions a line's quantity
  // formula uses, so yes/no and choice answers (vapor barrier, rebar size, pump...) came back blank (2026-11-17, David).
  const current = new Map((tr.questions || []).map(x => [x.id, x.answer]));
  for (const [k, v] of Object.entries(sec.answers || {})) current.set(k, v);
  // 2026-12-01 (David: "I just added 10 new windows, and it did not save any of them - I was expecting it to save in
  // real time"): what was typed and not saved yet (the page was left, the save failed) is kept in this browser and
  // comes back here, then saved.
  const draftKey = "estimator-draft-" + est.id + "-" + sec.module_id;
  let draft = null;
  try { draft = JSON.parse(localStorage.getItem(draftKey) || "null"); } catch (e) { draft = null; }
  if (draft && draft.answers) for (const [k, v] of Object.entries(draft.answers)) current.set(k, v);
  for (const qq of q.questions) {
    if (current.has(qq.id) && current.get(qq.id) !== null && current.get(qq.id) !== undefined) qq.default = current.get(qq.id);
  }
  const btn = el("button", { class: "primary", type: "submit", id: "edit-answers-price-" + sec.module_id }, "Price it again");
  const cancel = el("button", { class: "button", type: "button", id: "edit-answers-close-" + sec.module_id }, "Close");
  const status = el("span", { class: "muted small", id: "autosave-" + sec.module_id, "aria-live": "polite" },
    "Changes save automatically a moment after you type.");
  const out = el("div", {});
  const f = el("form", { class: "card section", id: "edit-answers-form-" + sec.module_id },
    el("strong", {}, q.module.name + " — answers"),
    ...q.questions.filter(x => x.type === "list").map(questionInput),       // tables (windows list) full width
    el("div", { class: "qgrid" }, q.questions.filter(x => x.type !== "list").map(questionInput)),
    el("div", { class: "row" }, btn, cancel, status), out);
  // Auto-save: a moment after the last change the answers are saved and the trade priced again (the same save as
  // Price it again, without reloading the page, so typing isn't interrupted). A row still being typed (a width with no
  // height yet) waits: the save says what's missing and tries again on the next change.
  let timer = null, saving = false, again = false;
  const keepDraft = answers => {
    try { localStorage.setItem(draftKey, JSON.stringify({ at: Date.now(), answers })); } catch (e) { /* private mode */ }
  };
  const save = async () => {
    if (saving) { again = true; return; }
    saving = true; again = false;
    const answers = collectAnswers(f);                  // app.js: plain questions plus list tables
    keepDraft(answers);
    status.replaceChildren("Saving…");
    try {
      const r = await api("POST", "/quick", { module_id: q.module.id, answers, estimate_id: est.id, rev: est.rev });
      if (r && r.rev) est.rev = r.rev;
      try { localStorage.removeItem(draftKey); } catch (e) { /* private mode */ }
      f.dataset.unsaved = "";
      status.replaceChildren("✓ Saved " + new Date().toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) +
        (r && r.totals ? " — estimate total " + money(r.totals.total_cents) : "") +
        ". Price it again (or Close) to see the lines.");
    } catch (e) {
      if (e.status !== 401) status.replaceChildren(el("span", { class: "error" }, "Not saved yet: " + (e.message || "the save failed") +
        ". It's kept in this browser and saves when that's fixed."));
    } finally {
      saving = false;
      if (again) save();
    }
  };
  const changed = () => {
    f.dataset.unsaved = "1";
    status.replaceChildren("Unsaved changes…");
    clearTimeout(timer);
    timer = setTimeout(save, 1500);
  };
  f.addEventListener("input", changed);
  f.addEventListener("change", changed);
  f.addEventListener("rows-changed", changed);          // a row removed, or rows copied from the windows list
  cancel.addEventListener("click", async () => {
    clearTimeout(timer);
    if (f.dataset.unsaved === "1") await save();
    if (f.dataset.unsaved === "1") return;              // the save failed: stay, the message says why
    form.replaceChildren(); route();
  });
  f.onsubmit = async ev => {
    ev.preventDefault();
    clearTimeout(timer);
    btn.disabled = true;
    await save();
    btn.disabled = false;
    if (f.dataset.unsaved !== "1") { toast(q.module.name + " priced again"); route(); }
  };
  form.replaceChildren(f);
  if (draft && draft.answers) {
    status.replaceChildren("Restored what you typed " + new Date(draft.at).toLocaleString() + " that wasn't saved — saving it now…");
    f.dataset.unsaved = "1";
    save();
  }
}

// Leaving or reloading the page with a change still being saved asks first (2026-12-01).
window.addEventListener("beforeunload", ev => {
  if (document.querySelector("form[data-unsaved='1']")) { ev.preventDefault(); ev.returnValue = ""; }
});

function validateCard(r) {
  const icon = { error: "⛔", warning: "⚠", info: "ℹ" };
  return el("div", { class: "card section", id: "validate-result" },
    el("strong", {}, r.passed ? "✓ Ready to approve" : "⛔ Fix the errors before approving"),
    el("span", { class: "muted" }, " · " + r.errors + " error(s), " + r.warnings + " warning(s)"),
    r.findings.length ? el("ul", { class: "plain" }, r.findings.map(f => el("li", { class: "finding " + f.level }, (icon[f.level] || "") + " " + f.message)))
      : el("p", { class: "muted" }, "Nothing to look at."));
}

function historyCard(r) {
  const lines = r.lines || [];
  return el("div", { class: "card section", id: "history-result" },
    el("strong", {}, "Against past estimates and real job costs"), r.summary ? el("p", { class: "muted" }, r.summary) : null,
    lines.length ? el("table", { class: "list" },
      el("thead", {}, el("tr", {}, el("th", {}, "Line"), el("th", {}, "Unit cost"), el("th", {}, "Past estimates"), el("th", {}, "Jobs"), el("th", {}, ""))),
      el("tbody", {}, lines.map(l => el("tr", { "data-line": l.line_id }, el("td", {}, l.description), el("td", {}, l.unit_cost + " / " + l.unit),
        el("td", {}, l.past_estimates), el("td", {}, l.jobs_with_actuals),
        el("td", {}, l.flag ? el("span", { class: "status sample" }, l.message || words(l.flag)) : "")))))
      : el("p", { class: "muted" }, "No price-book lines to compare."));
}

SCREENS.estimates = renderEstimates;
PAGES.estimate = renderEstimate;
