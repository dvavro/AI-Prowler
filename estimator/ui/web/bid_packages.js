/* Public bids — the Bid Package agent's screen (2026-12-09, David).
 *
 *   #/bid_packages            the packages, and a form to start one
 *   #/bid_packages?id=<id>    one package: checklist, bid / no-bid, documents (upload, read with AI, addenda),
 *                             scope, requirements and forms, questions for the agency, the agency's price lines,
 *                             the fill sheet for the bid form, and the result
 *
 * Same calls as the bid_package_* MCP tools (estimator/api/bid_packages_api.py). Nothing here signs, notarizes
 * or submits a bid: the person does, from the fill sheet. All text goes in as text nodes (el()).
 */
"use strict";

const BP_DOC_KINDS = ["specifications", "drawings", "bid_form", "price_schedule", "site_list", "addendum", "form",
                      "contract", "other"];
const BP_REQ_KINDS = ["license", "insurance", "bond", "registration", "certification", "experience", "form", "other"];
const BP_REQ_STATUSES = ["todo", "ready", "needs_signature", "needs_notary", "needs_bond",
                         "needs_insurance_certificate", "not_needed"];
const BP_Q_STATUSES = ["drafted", "sent", "answered", "dropped"];
const BP_STATUS_WORDS = { documents: "add documents", reviewing: "reviewing", pricing: "pricing", package: "package ready",
                          submitted: "submitted", won: "won", lost: "lost", no_bid: "no bid" };

function bpId() {
  const q = new URLSearchParams(location.hash.split("?")[1] || "");
  return /^\d+$/.test(q.get("id") || "") ? +q.get("id") : null;
}

async function bpDo(method, path, body, okMsg) {
  try {
    const r = await api(method, path, body);
    toast((r && r.message) || okMsg || "Saved.");
    return r;
  } catch (e) { if (e.status !== 401) toast(e.message); return null; }
}

// A file goes as the raw body (streamed to disk on the server), like a plan file.
function bpUpload(pid, f, kind, addendumNo, onProgress) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    const qs = "?name=" + encodeURIComponent(f.name) + (kind ? "&kind=" + encodeURIComponent(kind) : "") +
      (addendumNo ? "&addendum_no=" + encodeURIComponent(addendumNo) : "");
    x.open("POST", API + "/bid-packages/" + pid + "/documents/upload" + qs);
    x.withCredentials = true;
    if (APP_TOKEN) x.setRequestHeader("Authorization", "Bearer " + APP_TOKEN);
    x.setRequestHeader("X-Estimator-Request", "1");
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.upload.onprogress = ev => { if (ev.lengthComputable && onProgress) onProgress(ev.loaded / ev.total); };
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

function bpSelect(id, values, current, label) {
  return el("select", { id, "aria-label": label || id },
    values.map(v => el("option", { value: v, selected: v === current }, words(v))));
}

// ------------------------------------------------------------------ the list
async function renderBidPackages(main, screen) {
  const pid = bpId();
  if (pid) return renderBidPackage(main, pid);
  const r = await api("GET", "/bid-packages");
  const parts = [el("div", { class: "page-head" }, el("h2", {}, screen.label), helpLink("bid_packages")),
    el("p", { class: "muted" }, "Public bids from agencies, schools and general contractors (RFP, RFQ, invitation to bid). " +
      "Start one here or with “Go after it” on a bid in the CRM. You download the documents from the official " +
      "site; the AI reads them into a checklist. You sign and submit.")];

  const f = {
    title: el("input", { id: "bp-new-title", maxlength: 200, required: true, placeholder: "e.g. City Hall window cleaning" }),
    agency: el("input", { id: "bp-new-agency", maxlength: 200, placeholder: "e.g. Volusia County" }),
    sol: el("input", { id: "bp-new-sol", maxlength: 80, placeholder: "e.g. ITB 27-001" }),
    url: el("input", { id: "bp-new-url", type: "url", maxlength: 1000, placeholder: "Paste the bid page's link" }),
    due: el("input", { id: "bp-new-due", type: "datetime-local" }),
    addr: el("input", { id: "bp-new-address", maxlength: 500, placeholder: "Job address (for licenses and permits)" }),
  };
  const btn = el("button", { class: "primary", type: "submit", id: "bp-new-start" }, "Start bid package");
  const form = el("form", { class: "card section", id: "bp-new" }, el("strong", {}, "New bid package"),
    el("div", { class: "row" }, el("label", {}, "Name", f.title), el("label", {}, "Agency", f.agency),
      el("label", {}, "Solicitation no.", f.sol)),
    el("div", { class: "row" }, el("label", {}, "Bid due", f.due), el("label", {}, "Address", f.addr),
      el("label", {}, "Link to the bid", f.url)),
    el("p", { class: "muted small" }, "This makes its own estimate, due 2 days before the bid."),
    el("div", { class: "row" }, btn));
  form.addEventListener("submit", async ev => {
    ev.preventDefault();
    btn.disabled = true;
    try {
      const out = await api("POST", "/bid-packages", { title: f.title.value, agency: f.agency.value,
        solicitation_no: f.sol.value, url: f.url.value, address: f.addr.value,
        due_at: f.due.value ? f.due.value.replace("T", " ") : "" });
      toast("Started " + out.title);
      go("#/bid_packages?id=" + out.id);
    } catch (e) { if (e.status !== 401) toast(e.message); }
    finally { btn.disabled = false; }
  });
  parts.push(form);

  const rows = r.packages || [];
  parts.push(rows.length ? el("table", { class: "list clickable", id: "bp-list" },
    el("thead", {}, el("tr", {}, el("th", {}, "Bid"), el("th", {}, "Agency"), el("th", {}, "Due"), el("th", {}, "Status"),
      el("th", {}, "Ready"))),
    el("tbody", {}, rows.map(p => el("tr", { "data-id": p.id, onclick: () => go("#/bid_packages?id=" + p.id) },
      el("td", {}, el("a", { href: "#/bid_packages?id=" + p.id }, p.title), p.solicitation_no ? el("span", { class: "muted small" }, " · " + p.solicitation_no) : null),
      el("td", {}, p.agency || "—"), el("td", {}, p.due_at || "—"),
      el("td", {}, el("span", { class: "status" }, BP_STATUS_WORDS[p.status] || words(p.status))),
      el("td", {}, p.ready ? "✅" : "—")))))
    : el("div", { class: "card empty", id: "bp-none" }, "No bid packages yet."));
  main.replaceChildren(...parts);
}

// ------------------------------------------------------------------ one package
async function renderBidPackage(main, pid) {
  const p = await api("GET", "/bid-packages/" + pid);
  const reload = () => { if (bpId() === pid) renderBidPackage(main, pid).catch(e => main.replaceChildren(errorBox(e))); };
  let trades = [];
  try {
    const e = await api("GET", "/estimates/" + p.estimate_id);
    trades = ((e.estimate || e).sections || []).map(s => s.module_id);
  } catch (e) { trades = []; }

  const facts = [["Agency", p.agency], ["Solicitation", p.solicitation_no], ["Bid due", p.due_at],
    ["Questions due", p.questions_due_at], ["Pre-bid meeting", p.prebid_at ? p.prebid_at + (p.prebid_mandatory ? " (mandatory)" : "") : ""],
    ["Deliver by", p.delivery_method], ["Awarded by", p.evaluation_method], ["Contract term", p.contract_term]]
    .filter(([, v]) => v);
  const parts = [
    el("p", {}, el("a", { href: "#/bid_packages" }, "← Public bids")),
    el("div", { class: "page-head" }, el("h2", { id: "bp-title" }, p.title),
      el("span", { class: "status big", id: "bp-status" }, BP_STATUS_WORDS[p.status] || words(p.status)), helpLink("bid_packages")),
    el("div", { class: "card section", id: "bp-facts" },
      el("ul", { class: "checklist" }, facts.map(([k, v]) => el("li", {}, el("strong", {}, k + ": "), v))),
      el("div", { class: "row" },
        el("a", { class: "button", href: "#/projects/" + p.estimate_id, id: "bp-open-estimate" }, "🧮 Open the estimate"),
        p.url ? el("a", { class: "button", href: p.url, target: "_blank", rel: "noopener noreferrer", id: "bp-open-url" }, "🔗 The bid page") : null),
      el("p", { class: "muted small" }, p.note || "The official solicitation and addenda always win over this summary.")),
  ];

  // Checklist
  const ck = p.checklist || { items: [] };
  parts.push(el("div", { class: "card section", id: "bp-checklist" },
    el("strong", {}, ck.ready ? "✅ Ready to sign and submit" : "Before you can submit"),
    el("ul", { class: "checklist" }, ck.items.map(i => el("li", { "data-done": i.done ? "1" : "0" },
      (i.done ? "✅ " : "⬜ ") + i.item, i.note ? el("span", { class: "muted small" }, " — " + i.note) : null)))));

  // Bid / no-bid
  const why = el("input", { id: "bp-nobid-why", maxlength: 500, placeholder: "Why not (needed for no-bid)" });
  const bidBtn = el("button", { class: p.bid_decision === "bid" ? "primary" : "button", type: "button", id: "bp-decide-bid" }, "✔ We'll bid");
  const noBtn = el("button", { class: "button", type: "button", id: "bp-decide-nobid" }, "✖ No bid");
  bidBtn.addEventListener("click", async () => { if (await bpDo("POST", "/bid-packages/" + pid + "/decide", { decision: "bid" })) reload(); });
  noBtn.addEventListener("click", async () => {
    if (!why.value.trim()) { toast("Say why it's a no-bid."); why.focus(); return; }
    if (await bpDo("POST", "/bid-packages/" + pid + "/decide", { decision: "no_bid", note: why.value })) reload();
  });
  parts.push(el("div", { class: "card section", id: "bp-decision" }, el("strong", {}, "Bid or no bid?"),
    p.bid_decision ? el("p", {}, "Decided: " + words(p.bid_decision) + (p.decision_note ? " — " + p.decision_note : "")) : null,
    el("div", { class: "row" }, bidBtn, why, noBtn)));

  parts.push(bpDocuments(p, pid, reload));

  const scope = (p.summary && p.summary.scope) || [];
  if (scope.length) parts.push(el("div", { class: "card section", id: "bp-scope" }, el("strong", {}, "Scope"),
    el("ul", { class: "checklist" }, scope.map(s => el("li", {}, s.text || "",
      el("span", { class: "muted small" }, [s.trade, s.page].filter(Boolean).map(x => " · " + x).join("")))))));

  parts.push(bpRequirements(p, pid, reload));
  parts.push(bpQuestions(p, pid, reload));
  parts.push(bpPrices(p, pid, trades, reload));
  parts.push(bpFill(pid));
  parts.push(bpResult(p, pid, reload));
  main.replaceChildren(...parts);
}

function bpDocuments(p, pid, reload) {
  const docs = p.documents || [];
  const file = el("input", { type: "file", id: "bp-doc-file", multiple: true });
  const kind = el("select", { id: "bp-doc-kind", "aria-label": "Kind" }, el("option", { value: "" }, "Sort it for me"),
    BP_DOC_KINDS.map(k => el("option", { value: k }, words(k))));
  const add = el("input", { id: "bp-doc-addendum", maxlength: 20, placeholder: "Addendum no.", size: 10 });
  const prog = el("span", { class: "muted small", id: "bp-doc-progress" });
  const up = el("button", { class: "primary", type: "button", id: "bp-doc-upload" }, "⬆ Add");
  up.addEventListener("click", async () => {
    const files = Array.from(file.files || []);
    if (!files.length) { toast("Choose the solicitation files first."); return; }
    up.disabled = true;
    try {
      for (const [i, f] of files.entries()) {
        await bpUpload(pid, f, kind.value, add.value.trim(), x => {
          prog.textContent = f.name + " " + Math.round(100 * x) + "% (" + (i + 1) + " of " + files.length + ")";
        });
      }
      toast(files.length + " file(s) added.");
      reload();
    } catch (e) { toast(e.message); }
    finally { up.disabled = false; }
  });
  const read = el("button", { class: docs.length ? "primary" : "button", type: "button", id: "bp-doc-read", disabled: !docs.length }, "🤖 Read the documents with AI");
  const readMsg = el("span", { class: "muted small", id: "bp-doc-read-msg" });
  read.addEventListener("click", async () => {
    read.disabled = true;
    readMsg.textContent = "Reading… this can take a minute.";
    const r = await bpDo("POST", "/bid-packages/" + pid + "/documents/read", {});
    read.disabled = false;
    readMsg.textContent = "";
    if (r) reload();
  });
  const missing = (p.summary && p.summary.missing_documents) || [];
  return el("div", { class: "card section", id: "bp-documents" }, el("strong", {}, "Documents"),
    el("p", { class: "muted small" }, "Download the solicitation, the bid form and every addendum from the official site, " +
      "then add them here. PDF, Word and text files are read; drawings and pictures are kept and listed."),
    docs.length ? el("table", { class: "list", id: "bp-doc-list" },
      el("thead", {}, el("tr", {}, el("th", {}, "File"), el("th", {}, "Kind"), el("th", {}, "Pages"), el("th", {}, ""))),
      el("tbody", {}, docs.map(d => {
        let act = null;
        if (d.kind === "addendum") {
          if (d.acknowledged) act = el("span", {}, "✅ acknowledged");
          else {
            act = el("button", { class: "button small", type: "button", "data-ack": d.id }, "Acknowledge");
            act.addEventListener("click", async () => {
              if (await bpDo("POST", "/bid-packages/" + pid + "/documents/" + d.id + "/acknowledge", {})) reload();
            });
          }
        }
        return el("tr", { "data-doc": d.id }, el("td", {}, d.name), el("td", {}, words(d.kind) + (d.addendum_no ? " " + d.addendum_no : "")),
          el("td", {}, d.pages || (d.text_chars ? "" : "not readable")), el("td", {}, act));
      })))
      : el("p", { class: "muted", id: "bp-doc-none" }, "No documents yet."),
    missing.length ? el("p", { class: "note warn", id: "bp-doc-missing" }, "Missing: " + missing.join(", ")) : null,
    el("div", { class: "row" }, file, kind, add, up, prog),
    el("div", { class: "row" }, read, readMsg));
}

function bpRequirements(p, pid, reload) {
  const reqs = p.requirements || [];
  const recheck = el("button", { class: "button", type: "button", id: "bp-req-recheck" }, "🔁 Check against my licenses, insurance and bonds");
  recheck.addEventListener("click", async () => { if (await bpDo("POST", "/bid-packages/" + pid + "/requirements/rescreen", {})) reload(); });
  const text = el("input", { id: "bp-req-text", maxlength: 500, placeholder: "Add a requirement or form" });
  const kind = bpSelect("bp-req-kind", BP_REQ_KINDS, "other", "Kind");
  const addBtn = el("button", { class: "button", type: "button", id: "bp-req-add" }, "+ Add");
  addBtn.addEventListener("click", async () => {
    if (!text.value.trim()) { text.focus(); return; }
    if (await bpDo("POST", "/bid-packages/" + pid + "/requirements", { text: text.value, kind: kind.value })) reload();
  });
  const metChip = m => el("span", { class: "chip", "data-met": m }, m === "yes" ? "✅ met" : m === "no" ? "❌ not met" : "❔ check");
  return el("div", { class: "card section", id: "bp-requirements" }, el("strong", {}, "Requirements and forms"),
    reqs.length ? el("table", { class: "list", id: "bp-req-list" },
      el("thead", {}, el("tr", {}, el("th", {}, "What"), el("th", {}, "Page"), el("th", {}, "You have it?"), el("th", {}, "Status"))),
      el("tbody", {}, reqs.map(r => {
        const st = bpSelect("bp-req-status-" + r.id, BP_REQ_STATUSES, r.status, "Status");
        st.addEventListener("change", async () => {
          if (await bpDo("POST", "/bid-packages/" + pid + "/requirements", { requirement_id: r.id, status: st.value })) reload();
        });
        let met = null;
        if (r.kind !== "form") {
          met = bpSelect("bp-req-met-" + r.id, ["unknown", "yes", "no"], r.met, "Met");
          met.addEventListener("change", async () => {
            if (await bpDo("POST", "/bid-packages/" + pid + "/requirements", { requirement_id: r.id, met: met.value })) reload();
          });
        }
        return el("tr", { "data-req": r.id }, el("td", {}, el("span", { class: "muted small" }, words(r.kind) + ": "), r.text,
            r.amount_cents ? el("span", { class: "muted small" }, " · " + money(r.amount_cents)) : null,
            r.note ? el("div", { class: "muted small" }, r.note) : null),
          el("td", {}, r.page_ref || ""), el("td", {}, r.kind === "form" ? "—" : metChip(r.met), " ", met), el("td", {}, st));
      })))
      : el("p", { class: "muted" }, "Nothing yet — read the documents, or add one."),
    el("div", { class: "row" }, recheck), el("div", { class: "row" }, text, kind, addBtn));
}

function bpQuestions(p, pid, reload) {
  const qs = p.questions || [];
  const text = el("input", { id: "bp-q-text", maxlength: 1000, placeholder: "A question for the agency" });
  const addBtn = el("button", { class: "button", type: "button", id: "bp-q-add" }, "+ Add");
  addBtn.addEventListener("click", async () => {
    if (!text.value.trim()) { text.focus(); return; }
    if (await bpDo("POST", "/bid-packages/" + pid + "/questions", { text: text.value })) reload();
  });
  return el("div", { class: "card section", id: "bp-questions" }, el("strong", {}, "Questions for the agency"),
    el("p", { class: "muted small" }, "You send these" + (p.questions_due_at ? " by " + p.questions_due_at : "") +
      ", the way the solicitation says. The answers usually come back as an addendum."),
    qs.length ? el("ul", { class: "checklist", id: "bp-q-list" }, qs.map(q => {
      const st = bpSelect("bp-q-status-" + q.id, BP_Q_STATUSES, q.status, "Status");
      const ans = el("input", { id: "bp-q-answer-" + q.id, maxlength: 2000, placeholder: "Their answer", value: q.answer || "" });
      const save = el("button", { class: "button small", type: "button" }, "Save");
      save.addEventListener("click", async () => {
        if (await bpDo("POST", "/bid-packages/" + pid + "/questions", { question_id: q.id, status: st.value, answer: ans.value })) reload();
      });
      return el("li", { "data-q": q.id }, q.text, q.page_refs ? el("span", { class: "muted small" }, " (" + q.page_refs + ")") : null,
        el("div", { class: "row" }, st, ans, save));
    })) : el("p", { class: "muted" }, "No questions."),
    el("div", { class: "row" }, text, addBtn));
}

function bpPrices(p, pid, trades, reload) {
  const lines = p.price_schedule || [];
  const total = lines.reduce((t, l) => t + (l.extended_cents || 0), 0);
  const fromEst = el("button", { class: "button", type: "button", id: "bp-price-from-estimate", disabled: !lines.length }, "🧮 Price the lines from the estimate");
  fromEst.addEventListener("click", async () => { if (await bpDo("POST", "/bid-packages/" + pid + "/price-lines/from-estimate", {})) reload(); });
  const nNo = el("input", { id: "bp-line-no", maxlength: 20, size: 4, placeholder: "No." });
  const nDesc = el("input", { id: "bp-line-desc", maxlength: 300, placeholder: "Description" });
  const nUnit = el("input", { id: "bp-line-unit", maxlength: 40, size: 8, placeholder: "Unit" });
  const nQty = el("input", { id: "bp-line-qty", maxlength: 40, size: 6, placeholder: "Qty" });
  const nAdd = el("button", { class: "button", type: "button", id: "bp-line-add" }, "+ Add line");
  nAdd.addEventListener("click", async () => {
    if (!nNo.value.trim() || !nDesc.value.trim()) { toast("A line needs the agency's number and its description."); return; }
    if (await bpDo("POST", "/bid-packages/" + pid + "/price-lines", { line_no: nNo.value, description: nDesc.value,
      unit: nUnit.value, quantity: nQty.value })) reload();
  });
  return el("div", { class: "card section", id: "bp-prices" }, el("strong", {}, "The agency's price lines"),
    el("p", { class: "muted small" }, "Match each line to a trade on the estimate, then price it from the estimate or type the price."),
    lines.length ? el("table", { class: "list", id: "bp-price-list" },
      el("thead", {}, el("tr", {}, el("th", {}, "No."), el("th", {}, "Description"), el("th", {}, "Qty"), el("th", {}, "Trade"),
        el("th", {}, "Unit price"), el("th", {}, "Extended"), el("th", {}, ""))),
      el("tbody", {}, lines.map(l => {
        const tr = el("select", { "aria-label": "Trade", id: "bp-line-trade-" + l.id }, el("option", { value: "" }, "—"),
          trades.map(t => el("option", { value: t, selected: t === l.module_id }, words(t))));
        const up = el("input", { "aria-label": "Unit price", id: "bp-line-price-" + l.id, size: 9,
          value: l.unit_price_cents == null ? "" : (l.unit_price_cents / 100).toFixed(2) });
        const save = el("button", { class: "button small", type: "button" }, "Save");
        save.addEventListener("click", async () => {
          const was = l.unit_price_cents == null ? "" : (l.unit_price_cents / 100).toFixed(2);
          const body = { line_no: l.agency_line_no, module_id: tr.value };
          if (up.value.trim() && up.value.trim() !== was) body.unit_price = up.value.trim();
          if (await bpDo("POST", "/bid-packages/" + pid + "/price-lines", body)) reload();
        });
        return el("tr", { "data-line": l.agency_line_no }, el("td", {}, l.agency_line_no),
          el("td", {}, l.description, l.note ? el("span", { class: "muted small" }, " (" + l.note + ")") : null),
          el("td", {}, [l.quantity, l.unit].filter(Boolean).join(" ")), el("td", {}, tr), el("td", {}, up),
          el("td", { class: "money" }, l.extended_cents == null ? "—" : money(l.extended_cents)), el("td", {}, save));
      })),
      el("tfoot", {}, el("tr", {}, el("td", { colspan: 5 }, el("strong", {}, "Total")),
        el("td", { class: "money", id: "bp-price-total" }, el("strong", {}, money(total))), el("td", {}))))
      : el("p", { class: "muted" }, "No price lines — read the documents, or add the agency's lines."),
    el("div", { class: "row" }, fromEst), el("div", { class: "row" }, nNo, nDesc, nUnit, nQty, nAdd));
}

function bpFill(pid) {
  const box = el("div", { id: "bp-fill-out" });
  const show = el("button", { class: "button", type: "button", id: "bp-fill-show" }, "📝 Show the fill sheet");
  const save = el("button", { class: "button", type: "button", id: "bp-fill-save" }, "💾 Save it as a file");
  const draw = f => box.replaceChildren(
    f.draft ? el("p", { class: "note warn", id: "bp-fill-draft" }, "DRAFT — approve the estimate before you use these values.") : null,
    el("table", { class: "list", id: "bp-fill-table" }, el("tbody", {}, f.fields.map(x =>
      el("tr", {}, el("td", {}, x.field), el("td", {}, el("strong", {}, x.value)))))),
    el("strong", {}, "For you to do"), el("ul", { class: "checklist" }, f.for_you.map(t => el("li", {}, t))),
    f.file ? el("p", { class: "muted small", id: "bp-fill-file" }, "Saved: " + f.file) : null);
  show.addEventListener("click", async () => {
    try { draw(await api("GET", "/bid-packages/" + pid + "/fill")); } catch (e) { if (e.status !== 401) toast(e.message); }
  });
  save.addEventListener("click", async () => {
    try { draw(await api("POST", "/bid-packages/" + pid + "/fill", { save: true })); toast("Saved."); }
    catch (e) { if (e.status !== 401) toast(e.message); }
  });
  return el("div", { class: "card section", id: "bp-fill" }, el("strong", {}, "Fill in the bid form"),
    el("p", { class: "muted small" }, "Every value to write on the agency's bid form, from the approved estimate. " +
      "You sign it and submit it — the app never does."),
    el("div", { class: "row" }, show, save), box);
}

function bpResult(p, pid, reload) {
  const r = p.result || {};
  const sub = el("button", { class: "button", type: "button", id: "bp-submitted", disabled: ["submitted", "won", "lost"].includes(p.status) }, "📮 I submitted it");
  sub.addEventListener("click", async () => { if (await bpDo("POST", "/bid-packages/" + pid + "/result", { submitted: true })) reload(); });
  const outcome = el("select", { id: "bp-res-outcome", "aria-label": "Outcome" }, el("option", { value: "" }, "Outcome…"),
    ["won", "lost", "no_award"].map(o => el("option", { value: o, selected: r.outcome === o }, words(o))));
  const ours = el("input", { id: "bp-res-ours", size: 10, placeholder: "Our price", value: r.our_price_cents == null ? "" : (r.our_price_cents / 100).toFixed(2) });
  const win = el("input", { id: "bp-res-win", size: 10, placeholder: "Winning price", value: r.winning_price_cents == null ? "" : (r.winning_price_cents / 100).toFixed(2) });
  const who = el("input", { id: "bp-res-winner", maxlength: 200, placeholder: "Winner", value: r.winner || "" });
  const rank = el("input", { id: "bp-res-rank", type: "number", min: 1, size: 4, placeholder: "Our rank", value: r.rank || "" });
  const n = el("input", { id: "bp-res-bidders", type: "number", min: 1, size: 4, placeholder: "Bidders", value: r.bidders || "" });
  const save = el("button", { class: "button", type: "button", id: "bp-res-save" }, "Save the result");
  save.addEventListener("click", async () => {
    if (await bpDo("POST", "/bid-packages/" + pid + "/result", { outcome: outcome.value, our_price: ours.value, winning_price: win.value,
      winner: who.value, rank: rank.value ? +rank.value : 0, bidders: n.value ? +n.value : 0 })) reload();
  });
  return el("div", { class: "card section", id: "bp-result" }, el("strong", {}, "Submitted and the bid opening"),
    el("div", { class: "row" }, sub),
    el("div", { class: "row" }, outcome, ours, win, who, rank, n, save),
    r.outcome === "won" ? el("p", { class: "ok" }, "Won — turn it into a job from the estimate's Bids page.") : null);
}

SCREENS.bid_packages = renderBidPackages;
