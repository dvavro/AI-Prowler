/* Settings screen (Coder 2 Sprint 17). Owner only.
 *
 * Loaded after app.js and reports.js (el, api, money, dollars, words, when, helpLink, errorBox, toast, route, askConfirm).
 * Route: #/settings?section=<id>   sections: company, money (tax, markups, labor rates), bids, approvals, people, data, audit
 * Every change asks first: the server lists each change (old → new), then saves on Yes through the same calls the AI
 * uses (est_setup_step, Director settings, pricebook_update).
 */
"use strict";

const SETTINGS_SECTIONS = [["company", "🏢 Company"], ["money", "💲 Tax, markups and labor"], ["bids", "📨 Bid template"],
                           ["approvals", "✅ Approval rules"], ["people", "👥 Users and roles"],
                           ["data", "💾 Data and backups"], ["audit", "📜 Audit log"]];

function field(label, input, hint) {
  return el("label", { class: "field" }, label, input, hint ? el("span", { class: "muted small" }, hint) : null);
}

function textInput(id, value, attrs) {
  return el("input", { id, type: "text", value: value === null || value === undefined ? "" : value, ...(attrs || {}) });
}

// One form section: inputs -> data (only the fields that changed) -> POST /settings/<section>, asked first.
function settingsForm(id, section, title, rows, collect, help) {
  const msg = el("div", { role: "status", id: id + "-message" });
  const save = el("button", { class: "primary", type: "button", id: id + "-save" }, "Save…");
  save.addEventListener("click", () => {
    let data;
    try { data = collect(); } catch (e) { msg.replaceChildren(el("p", { class: "error" }, e.message)); return; }
    if (!Object.keys(data).length) { msg.replaceChildren(el("p", { class: "muted" }, "Nothing changed.")); return; }
    askConfirm(msg, save, "/settings/" + section, { data }, () => { toast(title + " saved."); route(); }, id);
  });
  return el("div", { class: "card section", id }, el("h3", {}, title), help ? el("p", { class: "muted" }, help) : null,
    el("div", { class: "form-grid" }, rows), el("div", { class: "row" }, save), msg);
}

function changed(inputs, current) {
  const out = {};
  for (const [k, inp] of Object.entries(inputs)) {
    const v = inp.type === "checkbox" ? inp.checked : inp.value.trim();
    const was = current[k] === null || current[k] === undefined ? "" : current[k];
    if (inp.type === "checkbox" ? v !== !!was : String(v) !== String(was)) out[k] = v;
  }
  return out;
}

async function renderSettings(main, screen) {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const section = SETTINGS_SECTIONS.some(s => s[0] === q.get("section")) ? q.get("section") : "company";
  const tabs = el("div", { class: "tabs", id: "settings-tabs", role: "tablist" }, SETTINGS_SECTIONS.map(([id, label]) =>
    el("a", { href: "#/settings?section=" + id, role: "tab", "data-tab": id, class: id === section ? "active" : "",
              "aria-selected": id === section ? "true" : "false" }, label)));
  const body = el("div", { id: "settings-body" }, el("p", { class: "muted" }, "Loading…"));
  main.replaceChildren(el("div", { class: "page-head" }, el("h2", {}, screen.label), helpLink("settings")), tabs, body);
  try {
    if (section === "audit") { await settingsAudit(body); return; }
    const s = await api("GET", "/settings");
    const draw = { company: settingsCompany, money: settingsMoney, bids: settingsBids, approvals: settingsApprovals,
                   people: settingsPeople, data: settingsData }[section];
    body.replaceChildren(...draw(s));
  } catch (e) { if (e.status !== 401) body.replaceChildren(errorBox(e)); }
}

function settingsCompany(s) {
  const p = s.company_profile;
  const inputs = { name: textInput("set-name", p.name, { required: true }), address: textInput("set-address", p.address),
                   phone: textInput("set-phone", p.phone), license_no: textInput("set-license", p.license_no),
                   logo_path: textInput("set-logo", p.logo_path, { placeholder: "C:\\Users\\you\\Pictures\\logo.png" }) };
  return [settingsForm("set-company", "company_profile", "Company profile", [field("Company name", inputs.name),
      field("Address", inputs.address), field("Phone", inputs.phone), field("License number", inputs.license_no),
      field("Logo file", inputs.logo_path, "The full path of a PNG or JPG on this PC; it goes on your bids.")],
    () => changed(inputs, p), "Shown at the top of every bid."),
    el("p", { class: "muted small" }, "Setup: " + s.setup.done + " of " + s.setup.total + " steps done.")];
}

// The tax guide (2026-12-16): every zip the tax agent has looked up, its rate and who pays per trade, why, the sources
// it read, and "Look it up again" (rates change each January; a rule from last year is marked).
function taxGuideCard(s) {
  const modName = new Map((s.modules || []).map(m => [m.id, m.name]));
  const box = el("div", { id: "set-tax-guide-body" }, el("p", { class: "muted" }, "Loading the tax guide…"));
  const card = el("div", { class: "card section", id: "set-tax-guide" }, el("h3", {}, "🧾 Tax guide (looked up by the tax agent)"),
    el("p", { class: "muted" }, "Cached per zip code and trade until next January 1st. A job in a new zip is looked up when you press Price it."), aiCaution("tax"), box);
  const pct = r => (Number(r) * 100).toFixed(3).replace(/\.?0+$/, "") + "%";
  const WHO = { contractor: "You pay it on materials (in your price)", customer: "Charged to the customer", none: "No sales tax" };
  async function lookAgain(zip, btn) {
    btn.disabled = true; btn.textContent = "Looking it up… (about a minute)";
    try { await api("POST", "/settings/tax-guide/lookup", { zip }); toast("Tax rules for " + zip + " looked up."); draw(); }
    catch (e) { btn.disabled = false; btn.textContent = "Look it up again"; box.prepend(errorBox(e)); }
  }
  async function draw() {
    try {
      const g = await api("GET", "/settings/tax-guide");
      if (!g.zips.length) {
        const b = el("button", { type: "button", id: "set-tax-guide-first" }, "Look up " + g.home_zip + " now");
        b.addEventListener("click", () => lookAgain(g.home_zip, b));
        box.replaceChildren(el("p", { class: "muted" }, g.looking_up.length ? "The tax agent is looking up " + g.looking_up.join(", ") + "…" :
          "Nothing looked up yet."), b);
        return;
      }
      box.replaceChildren(...g.zips.map(z => {
        const r0 = z.rules[0];
        const b = el("button", { type: "button", "data-zip": z.zip }, "Look it up again");
        b.addEventListener("click", () => lookAgain(z.zip, b));
        const srcs = r0.sources.map(x => el("a", { href: x.url, target: "_blank", rel: "noopener" }, x.title));
        return el("div", { class: "card", "data-tax-zip": z.zip },
          el("h4", {}, z.zip + " - " + [r0.city, r0.county, r0.state].filter(Boolean).join(", ") + ": " + pct(r0.rate) +
             " (" + r0.state + " " + pct(r0.state_rate) + (Number(r0.local_rate) ? " + local " + pct(r0.local_rate) : "") + ")"),
          r0.stale ? el("p", { class: "note warn" }, "Last year's rates - look them up again.") : null,
          g.problems && g.problems[z.zip] ? el("p", { class: "error" }, g.problems[z.zip]) : null,
          el("table", { class: "grid" }, el("thead", {}, el("tr", {}, ["Trade", "Who pays", "On", "Why"].map(h => el("th", {}, h)))),
            el("tbody", {}, z.rules.map(r => el("tr", {}, el("td", {}, modName.get(r.module_id) || r.module_id),
              el("td", {}, WHO[r.who_pays] || r.who_pays), el("td", {}, r.taxed_kinds.join(", ") || "-"),
              el("td", { class: "small" }, r.why + (r.rule_ref ? " (" + r.rule_ref + ")" : "")))))),
          r0.note ? el("p", { class: "muted small" }, "Not sure: " + r0.note) : null,
          el("p", { class: "muted small" }, "Looked up " + when(r0.looked_up_at) + ". Sources: ", ...srcs.flatMap((a, i) => i ? [", ", a] : [a])),
          el("div", { class: "row" }, b));
      }));
    } catch (e) { if (e.status !== 401) box.replaceChildren(errorBox(e)); }
  }
  draw();
  return card;
}

function settingsMoney(s) {
  const t = s.tax, m = s.markups;
  // 2026-12-15 (David: "make sure the final price charged to the customer makes up for the sales tax the contractor is
  // paying for materials"): who pays the sales tax. In Florida and most states a contractor who installs into a
  // building pays the tax on its materials and charges the customer none - the tax is then built into the price.
  const TAX_MODES = [["by_trade", "By trade - construction: I pay it on materials (built into my price); services: charge the customer"],
                     ["contractor", "I pay it on materials - built into my price, never charged to the customer"],
                     ["collect", "Charge the customer sales tax on the taxed items"]];
  // 2026-12-16 (David: "we need an agent that can lookup the rates ... cache these rates per zipcode and per trade ...
  // pull out the user setting tax rate as a default"): with a home zip saved, the tax agent looks up each job site's
  // rates and rules per trade (Price it looks up anything missing) and every estimate notes why. The manual rate below
  // is then not used; it stays only for a company that hasn't entered a home zip.
  const tax = { home_zip: textInput("set-home-zip", t.home_zip, { inputmode: "numeric", maxlength: "5", placeholder: "32168" }),
                delivery: el("select", { id: "set-tax-delivery" }, [["job_site", "to the job site"], ["shop", "to my shop"]].map(([v, l]) =>
                  el("option", { value: v, selected: v === (t.delivery || "job_site") }, l))),
                tax_pct: textInput("set-tax", t.tax_pct, { inputmode: "decimal" }),
                tax_mode: el("select", { id: "set-tax-mode" }, TAX_MODES.map(([v, l]) => el("option", { value: v, selected: v === (t.tax_mode || "collect") }, l))),
                tax_base: el("select", { id: "set-tax-base" }, ["cost", "price"].map(v => el("option", { value: v, selected: v === t.tax_base }, "on " + v))) };
  const kinds = s.kinds.map(k => el("input", { type: "checkbox", value: k, checked: t.taxable_kinds.includes(k), "data-kind": k }));
  const manual = el("details", { class: "field", id: "set-tax-manual", open: !t.guide_in_use },
    el("summary", {}, t.guide_in_use ? "Manual tax setting - not used while the tax guide is on" : "Manual tax setting (used until you enter your home zip)"),
    el("div", { class: "form-grid" }, [field("Tax rate (%)", tax.tax_pct,
        "State rate plus your county's surtax - e.g. 6.5% in Volusia County, FL (6% + 0.5%)."),
      field("Who pays the sales tax", tax.tax_mode,
        "Installing into a building (flooring, roofing, concrete...): in Florida and most states you pay the tax when you buy the " +
        "materials and charge the customer none - the Estimator adds that tax to your material cost, so your markups and price cover it. " +
        "Cleaning and other services: the customer is charged when the state taxes the service. Check your state's rules."),
      el("div", { class: "field" }, "Taxed", el("div", { class: "row", id: "set-tax-kinds" },
        kinds.map(c => el("label", { class: "check" }, c, " " + words(c.value)))))]));
  const taxForm = settingsForm("set-taxes", "tax", "Sales tax", [
      field("Your home zip code", tax.home_zip,
        "Turns on the tax guide: the tax agent looks up each job site's sales tax and who pays it, per trade, and caches it " +
        "until January. Pricing a job in a zip not looked up yet asks the agent then (about a minute, a few cents)."),
      field("Materials are delivered", tax.delivery,
        "The local surtax follows where materials are delivered: the job site (most jobs) or your shop."),
      field("Figured", tax.tax_base), manual],
    () => {
      const out = changed(tax, t);
      const picked = kinds.filter(c => c.checked).map(c => c.value);
      if (picked.join(",") !== t.taxable_kinds.join(",")) out.taxable_kinds = picked;
      return out;
    });
  const mk = { overhead_pct: textInput("set-overhead", m.overhead_pct, { inputmode: "decimal" }),
               profit_pct: textInput("set-profit", m.profit_pct, { inputmode: "decimal" }),
               labor_burden_pct: textInput("set-burden", m.labor_burden_pct, { inputmode: "decimal" }),
               minimum_charge: textInput("set-minimum", m.minimum_charge_cents === null ? "" : dollars(m.minimum_charge_cents), { inputmode: "decimal" }),
               round_to_cents: el("select", { id: "set-round" }, [["", "don't round"], ["100", "whole dollars"], ["500", "$5"], ["1000", "$10"],
                 ["25", "25 cents"], ["50", "50 cents"]].map(([v, l]) => el("option", { value: v, selected: String(m.round_to_cents || "") === v }, l))) };
  const cur = { ...m, minimum_charge: m.minimum_charge_cents === null ? "" : dollars(m.minimum_charge_cents),
                round_to_cents: m.round_to_cents || "" };
  // 2026-12-06 (Item B): each markup field's label is a hover pop-up (the app's hoverLabel, as the question
  // explanations use) saying how to price it, from the pricing stack (estimator/pricing/stack.py): overhead is a
  // % of the line's cost, profit a % of cost + overhead, burden a % of labor cost only, and the estimate total is
  // rounded to a step and then raised to the minimum charge.
  const MARKUP_HELP = {
    overhead_pct: "Overhead is a % of each line's cost - the line's price before overhead and profit (after waste and labor burden). At 10%, $100 of cost carries $10 of overhead.",
    profit_pct: "Profit is a % of cost + overhead, so it covers the overhead too. At 10%, a line costing $100 with $10 of overhead earns $11 of profit.",
    labor_burden_pct: "Added to labor lines only: burden is a % of the labor line's cost (its price before overhead and profit, waste included). Material, equipment and other lines never carry burden.",
    minimum_charge: "The floor for the whole estimate: after the lines are added up and rounded, a total below this is raised to this amount. Blank means no floor.",
    round_to_cents: "The step the whole estimate total is rounded to, to the nearest step (half up) - whole dollars rounds $123.40 to $123. It rounds the total after the lines are added up, not each line.",
  };
  const markupLabel = (key, text) => hoverLabel({ help: MARKUP_HELP[key] }, text);
  const mkForm = settingsForm("set-markups", "markups", "Overhead, profit and minimum charge", [field(markupLabel("overhead_pct", "Overhead (%)"), mk.overhead_pct),
      field(markupLabel("profit_pct", "Profit (%)"), mk.profit_pct),
      field(markupLabel("labor_burden_pct", "Labor burden (%)"), mk.labor_burden_pct, "Payroll taxes and insurance on labor"),
      field(markupLabel("minimum_charge", "Minimum charge ($)"), mk.minimum_charge, "Blank: none"),
      field(markupLabel("round_to_cents", "Round totals to"), mk.round_to_cents)],
    () => changed(mk, cur), "Applied to new and re-priced estimates; bids already made keep their numbers.");
  // 2026-12-06 (Item C): the labor rates are grouped by the trade or service each rate belongs to (the module
  // its price key comes from, in the settings payload), with a header row per group. A rate with no module goes
  // under "Other" - never dropped, never guessed. The inputs and the save below are unchanged: every rate still
  // gets an input in rates[] keyed by price_key.
  const rates = {};
  const modName = new Map((s.modules || []).map(m => [m.id, m.name]));
  const laborGroups = new Map();
  for (const p of s.labor_rates) {
    const name = (p.module_id && modName.get(p.module_id)) || "Other";
    if (!laborGroups.has(name)) laborGroups.set(name, []);
    laborGroups.get(name).push(p);
  }
  const groupNames = [...laborGroups.keys()].sort((a, b) => (a === "Other") - (b === "Other") || a.localeCompare(b));
  const laborRows = groupNames.flatMap(name => [el("tr", { class: "labor-group" },
      el("th", { colspan: 4, "data-group": name }, name))]
    .concat(laborGroups.get(name).map(p => {
      rates[p.price_key] = textInput("rate-" + p.price_key, dollars(p.cost_cents), { inputmode: "decimal", class: "cost", "data-key": p.price_key });
      return el("tr", {}, el("td", {}, p.description, el("div", { class: "muted small" }, p.price_key)), el("td", {}, "$", rates[p.price_key]),
        el("td", {}, "per " + p.unit), el("td", {}, p.sample ? el("span", { class: "status sample" }, "sample") : "yours"));
    })));
  const labor = s.labor_rates.length ? el("table", { class: "list", id: "set-labor" }, el("tbody", {}, laborRows))
    : el("p", { class: "muted" }, "No labor prices yet.");
  const laborForm = settingsForm("set-rates", "labor_rates", "Labor rates", [labor], () => {
    const prices = {};
    for (const p of s.labor_rates) if (rates[p.price_key].value.trim() !== dollars(p.cost_cents)) prices[p.price_key] = rates[p.price_key].value.trim();
    return Object.keys(prices).length ? { prices } : {};
  }, "Your cost per hour for each kind of labor; every other price is in the Price Book.");
  return [taxForm, t.guide_in_use ? taxGuideCard(s) : null, mkForm, laborForm, s.samples_in_use ? el("p", { class: "note warn" }, s.samples_in_use + " sample price(s) are still in use. ",
    el("a", { href: "#/price_book?samples=1" }, "Set your own in the Price Book")) : null];
}

function settingsBids(s) {
  const t = s.bid_template;
  const inputs = { valid_days: textInput("set-valid", t.valid_days, { inputmode: "numeric" }),
                   price_detail: el("select", { id: "set-detail" }, t.price_details.map(v => el("option", { value: v, selected: v === t.price_detail },
                     v === "lines" ? "every line priced" : "one price per trade"))),
                   terms: el("textarea", { id: "set-terms", rows: 4 }, t.terms),
                   inclusions: el("textarea", { id: "set-inclusions", rows: 3 }, (t.inclusions || []).join("\n")),
                   exclusions: el("textarea", { id: "set-exclusions", rows: 3 }, (t.exclusions || []).join("\n")) };
  const cur = { ...t, inclusions: (t.inclusions || []).join("\n"), exclusions: (t.exclusions || []).join("\n") };
  return [settingsForm("set-bids", "bid_template", "Bid template and terms", [field("Valid for (days)", inputs.valid_days),
      field("Prices shown", inputs.price_detail), field("Terms", inputs.terms, "{valid_until} becomes the quote's end date."),
      field("Always included (one per line)", inputs.inclusions), field("Never included (one per line)", inputs.exclusions)],
    () => changed(inputs, cur), "Used for every new bid; you can still change a single bid before sending it.")];
}

function settingsApprovals(s) {
  const a = s.approvals;
  const cur = { review_required_over: dollars(a.review_required_over_cents), quick_send_limit: dollars(a.quick_send_limit_cents),
                follow_up_days: a.follow_up_days, review_reminder_days: a.review_reminder_days, auto_expire_bids: a.auto_expire_bids };
  const inputs = { review_required_over: textInput("set-review-over", cur.review_required_over, { inputmode: "decimal" }),
                   quick_send_limit: textInput("set-quick-limit", cur.quick_send_limit, { inputmode: "decimal" }),
                   follow_up_days: textInput("set-follow-up", cur.follow_up_days, { inputmode: "numeric" }),
                   review_reminder_days: textInput("set-review-remind", cur.review_reminder_days, { inputmode: "numeric" }),
                   auto_expire_bids: el("input", { type: "checkbox", id: "set-expire", checked: !!cur.auto_expire_bids }) };
  return [settingsForm("set-approvals", "approvals", "Approval rules", [
      field("Estimates over ($) need a second check", inputs.review_required_over),
      field("Quick quotes up to this send with one tap ($)", inputs.quick_send_limit),
      field("Follow up on a sent quote after (days)", inputs.follow_up_days),
      field("Remind after (days) when a second check is waiting", inputs.review_reminder_days),
      el("label", { class: "check" }, inputs.auto_expire_bids, " Mark quotes expired after their valid-until date")],
    () => {
      const out = changed(inputs, cur);
      for (const k of ["follow_up_days", "review_reminder_days"]) if (k in out) out[k] = Number(out[k]);
      return out;
    }, "Who may estimate, review, approve and send comes from their role (Users and roles).")];
}


function settingsPeople(s) {
  const perms = ["create_estimate", "edit_estimate", "see_margins", "edit_margins", "approve", "send_bids", "settings"];
  return [el("div", { class: "card section", id: "set-people" }, el("h3", {}, "Users and roles"), el("p", {}, s.roles_note),
    el("table", { class: "list", id: "set-roles" }, el("thead", {}, el("tr", {}, el("th", {}, "Role"), perms.map(p => el("th", {}, words(p))), el("th", {}, "Screens"))),
      el("tbody", {}, s.roles.map(r => el("tr", { "data-role": r.role }, el("td", {}, words(r.role)),
        perms.map(p => el("td", {}, r[p] ? "✓" : "—")), el("td", { class: "small" }, r.screens.join(", ")))))),
    el("p", { class: "muted small" }, s.mode === "server" ? "Add people and change roles in AI-Prowler's Admin (Users, Manage Scopes)." :
      "On a single PC you sign in as the owner. Turn on Server mode in AI-Prowler to add your team."))];
}

function settingsData(s) {
  const msg = el("div", { role: "status", id: "set-backup-message" });
  const btn = el("button", { class: "primary", type: "button", id: "set-backup" }, "💾 Back up now…");
  btn.addEventListener("click", () => askConfirm(msg, btn, "/settings/backup", {}, r => { toast("Backed up: " + r.file); route(); }, "set-backup"));
  return [el("div", { class: "card section", id: "set-data" }, el("h3", {}, "Data folder"),
      el("p", {}, el("code", { id: "set-folder" }, s.data_folder)),
      el("p", { class: "muted small" }, "Plans, bids, exports and backups are kept here. To move it, use the Estimator tab on this PC (Data folder).")),
    el("div", { class: "card section", id: "set-backups" }, el("h3", {}, "Backups"),
      el("p", {}, s.backup_count + " backup(s) kept. " + (s.auto_backup || "")),
      s.backups.length ? el("ul", { class: "small" }, s.backups.map(b => el("li", {}, b.file + " · " + mb(b.size)))) : null,
      el("div", { class: "row" }, btn), msg,
      el("p", { class: "muted small" }, "Restoring a backup is done on this PC, in the Estimator tab, so nothing is replaced from a phone."))];
}

async function settingsAudit(body) {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  const action = q.get("action") || "";
  const r = await api("GET", "/settings/audit?limit=200" + (action ? "&action=" + encodeURIComponent(action) : ""));
  const pick = el("select", { id: "audit-action", "aria-label": "What" }, el("option", { value: "" }, "everything"),
    r.actions.map(a => el("option", { value: a, selected: a === action }, words(a))));
  pick.addEventListener("change", () => { location.hash = "#/settings?section=audit" + (pick.value ? "&action=" + pick.value : ""); });
  body.replaceChildren(el("div", { class: "row filters" }, el("label", {}, "Show", pick)),
    r.events.length ? el("table", { class: "list", id: "audit" }, el("thead", {}, el("tr", {}, ["When", "Who", "What", "Project", "Detail"].map(h => el("th", {}, h)))),
      el("tbody", {}, r.events.map(e => el("tr", { "data-id": e.id }, el("td", {}, when(e.at)),
        el("td", {}, e.actor + (e.on_behalf_of ? " for " + e.on_behalf_of : "")), el("td", {}, words(e.action)),
        el("td", {}, e.estimate_id ? el("a", { href: "#/projects/" + e.estimate_id }, e.estimate_title || "#" + e.estimate_id) : ""),
        el("td", { class: "small muted" }, e.detail || ""))))) : el("p", { class: "muted" }, "Nothing logged yet."),
    el("p", { class: "muted small" }, "The newest 200. Every change by a person or an agent is logged and can't be edited."));
}

// 2026-11-21: the "🎓 Guided tours" section is gone — tours never start on their own now (🎓 Show me this screen
// on each screen, or Help), so there is nothing to turn off.

SCREENS.settings = renderSettings;
