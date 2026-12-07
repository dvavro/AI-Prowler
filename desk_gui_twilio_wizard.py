"""desk_gui_twilio_wizard.py — the Twilio setup wizard window (2026-12-03, David).

Opened from Settings → 📱 SMS / Text Messaging → "🧙 Twilio setup wizard" (moved there from Service Desk → 📞 Phone
on 2026-12-03 — it sets up texting AND the phone assistant's calls). All the work is in desk_twilio_wizard.Wizard;
this file only draws it:
  • left: the nine steps with ✅ done / ▶ next / ⏳ waiting on Twilio / ✋ done in the Twilio Console / ○ later;
    step 9 lists what the Service Desk's calls and texts still need, each with its own Fix button;
  • Setup tab: what to do for the chosen step, with its buttons (anything that costs money asks first);
  • Documents tab: add, send to Twilio, open, remove;
  • Correspondence tab: paste or import Twilio's email, check the inbox, write to Twilio (the AI can draft it),
    save the whole thread;
  • Ask the AI tab: questions about Twilio setup, answered from the wizard's dated guide.
"Practice — no Twilio account" at the top runs everything against a pretend Twilio (nothing charged or saved).
"""
from __future__ import annotations

import threading
import webbrowser

import desk_twilio_wizard as tw

ICONS = {"done": "✅", "next": "▶", "waiting": "⏳", "manual": "✋", "todo": "○"}
LINKS = {
    "account": ("Open Twilio sign-up", "https://www.twilio.com/try-twilio"),
    "keys": ("Open the Twilio Console", "https://console.twilio.com/"),
    "upgrade": ("Open Twilio billing", "https://console.twilio.com/us1/billing/manage-billing/upgrade"),
    "voice": ("Open Voice settings", "https://console.twilio.com/us1/develop/voice/settings/privacy-and-security"),
    "desk": ("Open Voice geo permissions", "https://console.twilio.com/us1/develop/voice/settings/geo-permissions"),
}


def make_ai_fn(db: str, edition: str):
    """fn(system, user) -> (dict | None, why) using the agents' Agent API Key, or None when there's no key."""
    try:
        import desk_db
        import desk_voice_ai
        settings = desk_db.get_settings(db)
        ok, _why = desk_voice_ai.ready(settings, edition)
        if not ok:
            return None
        return lambda system, user: desk_voice_ai.ask_json(db, desk_db.get_settings(db), edition, system, user,
                                                           what="twilio wizard")
    except Exception:  # noqa: BLE001
        return None


def open_wizard(parent, db: str, edition: str, *, business: str = "", on_close=None):  # pragma: no cover - GUI
    """on_close(): called when the window closes (Settings reloads its SMS boxes — the wizard may have saved keys)."""
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    small = ("Arial", 8)
    win = tk.Toplevel(parent)
    win.title("🧙 Twilio setup wizard — your own Twilio account")
    win.geometry("1060x720")
    ai_fn = make_ai_fn(db, edition)
    box = {"w": tw.Wizard(ai_fn=ai_fn, db=db), "step": ""}

    def closing():
        try:
            if on_close:
                on_close()
        finally:
            win.destroy()
    win.protocol("WM_DELETE_WINDOW", closing)

    def W() -> tw.Wizard:
        return box["w"]

    def run(fn, done=None):
        """fn() in the background (it may call Twilio), then done(result) on screen."""
        status.set("Working…")

        def go():
            try:
                res = fn()
            except Exception as e:  # noqa: BLE001
                res = {"ok": False, "msg": f"Something went wrong: {e}"}
            win.after(0, lambda: finish(res))

        def finish(res):
            status.set(("✅ " if res.get("ok") else "⚠ ") + (res.get("msg") or "") if res.get("msg") else "")
            draw_steps()
            if done:
                done(res)
        threading.Thread(target=go, daemon=True).start()

    def ask_first(fn):
        """For anything that costs money or goes out: fn(confirm) → if it asks, show the question first."""
        res = fn(False)
        if res.get("confirm"):
            if messagebox.askyesno("Please confirm", res["confirm"], parent=win):
                run(lambda: fn(True), lambda r: show_step(box["step"]))
            return
        status.set(("✅ " if res.get("ok") else "⚠ ") + res.get("msg", ""))

    # ── top bar
    top = ttk.Frame(win, padding=(8, 6)); top.pack(fill="x")
    ttk.Label(top, text="Sets up a Twilio account in YOUR name — Twilio bills you directly. A step turns ✅ only "
                        "when AI-Prowler has checked it with Twilio.", font=small, foreground="gray").pack(side="left")
    practice = tk.BooleanVar(value=False)

    def toggle_practice():
        box["w"] = tw.Wizard(practice=practice.get(), ai_fn=ai_fn, db=db)
        win.title("🧙 Twilio setup wizard" + (" — PRACTICE (pretend Twilio, nothing charged or saved)"
                                              if practice.get() else " — your own Twilio account"))
        draw_steps(); draw_docs(); draw_mail()
        show_step(W().next_step() or "account")
        if practice.get():
            import desk_twilio_fake
            status.set(f"Practice: use Account SID {desk_twilio_fake.PRACTICE_SID} and token "
                       f"{desk_twilio_fake.PRACTICE_TOKEN}.")
    ttk.Checkbutton(top, text="Practice — no Twilio account", variable=practice,
                    command=toggle_practice).pack(side="right")
    ttk.Button(top, text="↻ Check everything with Twilio", command=lambda: run(W().refresh)).pack(side="right", padx=6)
    status = tk.StringVar()
    ttk.Label(win, textvariable=status, font=("Arial", 9), wraplength=1000, justify="left").pack(anchor="w", padx=8)

    body = ttk.Frame(win, padding=(8, 4)); body.pack(fill="both", expand=True)
    left = ttk.Frame(body, width=260); left.pack(side="left", fill="y")
    steps_box = ttk.Frame(left); steps_box.pack(fill="x")
    nb = ttk.Notebook(body); nb.pack(side="left", fill="both", expand=True, padx=(8, 0))
    setup = ttk.Frame(nb, padding=8); nb.add(setup, text="Setup")
    docs_tab = ttk.Frame(nb, padding=8); nb.add(docs_tab, text="Documents")
    mail_tab = ttk.Frame(nb, padding=8); nb.add(mail_tab, text="Correspondence")
    ai_tab = ttk.Frame(nb, padding=8); nb.add(ai_tab, text="Ask the AI")

    def draw_steps():
        for c in steps_box.winfo_children():
            c.destroy()
        for st in W().steps():
            b = ttk.Button(steps_box, text=f"{ICONS[st['state']]}  {st['title']}", width=34,
                           command=lambda s=st["id"]: show_step(s))
            b.pack(anchor="w", pady=1)
            ttk.Label(steps_box, text="      " + st["detail"], font=small, foreground="gray",
                      wraplength=240).pack(anchor="w")

    # ── Setup tab: one panel per step
    def clear(frame):
        for c in frame.winfo_children():
            c.destroy()

    def row(parent, label, width=28):
        r = ttk.Frame(parent); r.pack(fill="x", pady=2)
        ttk.Label(r, text=label, width=width, font=small).pack(side="left")
        return r

    def show_step(sid):
        box["step"] = sid
        nb.select(setup)
        clear(setup)
        title = dict(tw.STEPS)[sid]
        ttk.Label(setup, text=title, font=("Arial", 12, "bold")).pack(anchor="w")
        ttk.Label(setup, text=tw.GUIDE[sid], wraplength=720, justify="left").pack(anchor="w", pady=(4, 8))
        if sid in LINKS:
            ttk.Button(setup, text="🌐 " + LINKS[sid][0], command=lambda: webbrowser.open(LINKS[sid][1])).pack(anchor="w")
        st = W().state
        if sid in ("account", "keys"):
            sidv = tk.StringVar(value=st.get("account_sid", ""))
            ttk.Entry(row(setup, "Account SID (starts with AC)"), textvariable=sidv, width=44).pack(side="left")
            if sid == "account":
                ttk.Button(setup, text="Save", command=lambda: run(lambda: W().set_account_sid(sidv.get()),
                                                                   lambda r: r["ok"] and show_step("keys"))).pack(anchor="w")
            else:
                tok = tk.StringVar()
                ttk.Entry(row(setup, "Auth Token (hidden)"), textvariable=tok, width=44, show="•").pack(side="left")
                ttk.Button(setup, text="Test with Twilio and save",
                           command=lambda: run(lambda: W().save_keys(sidv.get(), tok.get()),
                                               lambda r: (tok.set(""), r["ok"] and show_step(W().next_step() or "upgrade")))
                           ).pack(anchor="w", pady=4)
        elif sid == "upgrade":
            ttk.Button(setup, text="Check", command=lambda: run(W().check_upgrade)).pack(anchor="w", pady=4)
        elif sid == "number":
            kind = tk.StringVar(value="toll_free")
            r = row(setup, "Kind of number")
            ttk.Radiobutton(r, text="Toll-free (recommended) — about $2.15 a month", value="toll_free",
                            variable=kind).pack(side="left")
            ttk.Radiobutton(r, text="Local — about $1.15 a month", value="local", variable=kind).pack(side="left", padx=8)
            area = tk.StringVar()
            r = row(setup, "Area code (local only)")
            ttk.Entry(r, textvariable=area, width=6).pack(side="left")
            found = []
            lb = tk.Listbox(setup, height=6, width=50)

            def got(res):
                found[:] = res.get("numbers") or []
                lb.delete(0, "end")
                for n in found:
                    lb.insert("end", f"{n['label']}   {n['place']}")

            ttk.Button(r, text="Search", command=lambda: run(lambda: W().find_numbers(kind.get(), area.get()), got)
                       ).pack(side="left", padx=6)
            lb.pack(anchor="w", pady=4)

            def buy():
                sel = lb.curselection()
                if not sel:
                    status.set("⚠ Pick a number in the list first.")
                    return
                n = found[sel[0]]["number"]
                ask_first(lambda ok: W().buy_number(n, kind.get(), confirm=ok))
            ttk.Button(setup, text="Buy this number…", command=buy).pack(anchor="w")
            if st.get("number"):
                ttk.Label(setup, text=f"You have {tw.pretty_number(st['number'])}.", foreground="green").pack(anchor="w")
        elif sid == "wiring":
            base = W().base_url()
            ttk.Label(setup, text=(f"Calls → {base}{tw.VOICE_PATH}\nTexts → {base}{tw.SMS_PATH}\n"
                                   f"Call status → {base}{tw.STATUS_PATH}" if base else
                                   "No public address yet — set up Remote Access first."), font=small).pack(anchor="w")
            ttk.Button(setup, text="Connect my number to AI-Prowler", command=lambda: run(W().wire)).pack(anchor="w", pady=4)
            ttk.Button(setup, text="Check", command=lambda: run(W().check_wiring)).pack(anchor="w")
        elif sid == "texting":
            texting_panel()
        elif sid == "voice":
            ttk.Button(setup, text="I've ticked the box and clicked Save",
                       command=lambda: run(W().confirm_voice_box)).pack(anchor="w", pady=4)
            ttk.Button(setup, text="Check Twilio's error log", command=lambda: run(W().check_voice)).pack(anchor="w")
        elif sid == "alert":
            amt = tk.StringVar(value=str(st.get("alert_amount") or 50))
            r = row(setup, "Tell me when a month reaches $")
            ttk.Entry(r, textvariable=amt, width=8).pack(side="left")
            ttk.Button(r, text="Set the alert", command=lambda: run(lambda: W().create_alert(amt.get()))
                       ).pack(side="left", padx=6)
        elif sid == "desk":
            desk_panel()

    def desk_panel():
        """Step 9: one line per requirement — ✅ / ⚠ needed / ℹ good to know — with a Fix button where AI-Prowler
        can do it. Checked in the background (it asks Twilio about the transfer number)."""
        rows = ttk.Frame(setup); rows.pack(fill="x", pady=(4, 4))
        ttk.Label(rows, text="Checking…", font=small, foreground="gray").pack(anchor="w")

        def fix(action):
            def after(r):
                if r.get("confirm"):            # e.g. texting goes through another provider now: ask first
                    if messagebox.askyesno("Please confirm", r["confirm"], parent=win):
                        run(lambda: W().fix_desk(action, confirm=True), lambda _r: show_step("desk"))
                    return
                show_step("desk")
            run(lambda: W().fix_desk(action), after)

        def draw(res):
            if box["step"] != "desk" or not rows.winfo_exists():
                return
            clear(rows)
            for c in res.get("checks") or []:
                icon = "✅" if c["ok"] else ("⚠" if c["need"] else "ℹ")
                line = ttk.Frame(rows); line.pack(fill="x", pady=1)
                ttk.Label(line, text=f"{icon}  {c['text']}", wraplength=600, justify="left",
                          foreground="black" if c["ok"] or not c["need"] else "#b45309").pack(side="left")
                if c.get("fix"):
                    ttk.Button(line, text="Fix", command=lambda a=c["fix"]: fix(a)).pack(side="left", padx=6)
        ttk.Button(setup, text="Check again", command=lambda: run(W().check_desk, draw)).pack(anchor="w")
        run(W().check_desk, draw)

    def texting_panel():
        w = W()
        d = w.default_details(business)
        v = w.state.get("verification") or {}
        local = w.state.get("number_kind") == "local"
        if local:                              # 10DLC: business (brand), then the texting campaign
            ph = w.tendlc_phase()
            ttk.Label(setup, text="Local number — status: " + (w.console_only_reason(d) or w.tendlc_words()),
                      wraplength=720, justify="left",
                      foreground="red" if ph in ("brand_again", "campaign_again") else
                      "green" if ph in ("done", "campaign") else "black").pack(anchor="w")
        elif v.get("status"):
            words = tw.STATUS_WORDS.get(v["status"], v["status"])
            if v.get("rejection_reason"):
                words += f" — {v['rejection_reason']}" + (f" (error {v['error_code']})" if v.get("error_code") else "")
            ttk.Label(setup, text="Status: " + words, foreground="red" if v["status"] == "TWILIO_REJECTED"
                      else "green" if v["status"] == "TWILIO_APPROVED" else "black").pack(anchor="w")
        canvas = tk.Canvas(setup, height=330, highlightthickness=0)
        sb = ttk.Scrollbar(setup, orient="vertical", command=canvas.yview)
        form = ttk.Frame(canvas)
        form.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=form, anchor="nw")
        canvas.configure(yscrollcommand=sb.set)
        canvas.pack(side="top", fill="both", expand=True)
        sb.place(in_=canvas, relx=1.0, rely=0, relheight=1.0, anchor="ne")
        getters = {}
        choices = {"business_type": tw.BUSINESS_TYPES, "opt_in_type": tw.OPT_IN_TYPES,
                   "volume": tuple((x, x) for x in tw.VOLUMES), "legal_form": tw.LEGAL_FORMS,
                   "industry": tw.INDUSTRIES, "rep_position": tuple((x, x) for x in tw.JOB_POSITIONS)}
        for key, label, required in tw.DETAIL_FIELDS + (tw.LOCAL_FIELDS if local else ()):
            r = row(form, label + ("" if required else " (optional)"), 40)
            if key in choices:
                pairs = choices[key]
                var = tk.StringVar(value=dict(pairs).get(d.get(key), pairs[0][1]))
                ttk.Combobox(r, textvariable=var, values=[l for _, l in pairs], state="readonly", width=44).pack(side="left")
                getters[key] = lambda var=var, pairs=pairs: {l: v_ for v_, l in pairs}.get(var.get(), "")
            elif key in ("use_case", "sample_message", "opt_in_urls", "sample_message_2"):
                t = tk.Text(r, height=2, width=60, wrap="word", font=("Arial", 9))
                val = d.get(key) or ""
                t.insert("1.0", "\n".join(val) if isinstance(val, list) else val)
                t.pack(side="left")
                getters[key] = lambda t=t: t.get("1.0", "end").strip()
            else:
                var = tk.StringVar(value=d.get(key) or "")
                ttk.Entry(r, textvariable=var, width=60).pack(side="left")
                getters[key] = var.get
        bar = ttk.Frame(setup); bar.pack(fill="x", pady=4)

        def save():
            return W().save_details({k: g() for k, g in getters.items()})
        ttk.Button(bar, text="Save details", command=lambda: status.set(
            ("✅ " if (r := save())["ok"] else "⚠ ") + r["msg"])).pack(side="left")
        submit_text = "Submit for approval…"
        if local:
            submit_text = {"brand": "Register my business…", "brand_again": "Resubmit my business…",
                           "campaign": "Submit the texting campaign…",
                           "campaign_again": "Resubmit the texting campaign…"}.get(w.tendlc_phase(), submit_text)
        ttk.Button(bar, text=submit_text, command=lambda: (save(), ask_first(
            lambda ok: W().submit_texting(confirm=ok)))).pack(side="left", padx=6)
        ttk.Button(bar, text="Check status", command=lambda: run(W().check_texting, lambda r: show_step("texting"))
                   ).pack(side="left")
        if local and w.tendlc_phase() in ("brand_again", "campaign_again"):
            ttk.Button(bar, text="Ask the AI what to fix", command=lambda: ai_ask(
                f"My local-number texting registration was rejected: {W().tendlc_words()}. What should I change?")
                       ).pack(side="left", padx=6)
        if v.get("status") == "TWILIO_REJECTED" and not local:
            ttk.Button(bar, text="Ask the AI what to fix", command=lambda: ai_ask(
                f"My toll-free verification was rejected: {v.get('rejection_reason')} (error {v.get('error_code')}). "
                "What should I change?")).pack(side="left", padx=6)

    # ── Documents tab
    ttk.Label(docs_tab, text="Papers Twilio may ask for. They're copied into AI-Prowler; business registration papers "
                             "can be sent to Twilio, and any of them can go with an email (Correspondence).",
              font=small, foreground="gray", wraplength=760, justify="left").pack(anchor="w")
    docs_tree = ttk.Treeview(docs_tab, columns=("kind", "twilio", "added"), height=12)
    for col, text, width in (("#0", "File", 260), ("kind", "What it is", 260), ("twilio", "Sent to Twilio", 120),
                             ("added", "Added", 140)):
        docs_tree.heading(col, text=text)
        docs_tree.column(col, width=width)
    docs_tree.pack(fill="both", expand=True, pady=4)
    kind_var = tk.StringVar(value=tw.DOC_KINDS[0][1])

    def draw_docs():
        docs_tree.delete(*docs_tree.get_children())
        for doc in W().documents():
            docs_tree.insert("", "end", iid=doc["id"], text=doc["name"], values=(
                dict(tw.DOC_KINDS).get(doc["kind"], doc["kind"]), doc.get("twilio_sid") or "—", doc["added_at"][:10]))

    def picked_doc():
        sel = docs_tree.selection()
        if not sel:
            status.set("⚠ Pick a document in the list first.")
        return sel[0] if sel else ""

    def add_doc():
        path = filedialog.askopenfilename(parent=win, title="Add a document for Twilio", filetypes=[
            ("Documents and pictures", "*.pdf *.png *.jpg *.jpeg *.gif *.doc *.docx *.txt *.eml"), ("All files", "*.*")])
        if path:
            kind = {l: k for k, l in tw.DOC_KINDS}.get(kind_var.get(), "other")
            res = W().add_document(path, kind)
            status.set(("✅ " if res["ok"] else "⚠ ") + res["msg"])
            draw_docs()

    def open_doc():
        did = picked_doc()
        doc = W()._doc(did) if did else None
        if doc:
            import os
            try:
                os.startfile(doc["path"])  # noqa: S606 - the user's own file, on their click
            except Exception as e:  # noqa: BLE001
                status.set(f"⚠ Couldn't open it: {e}")

    def remove_doc():
        did = picked_doc()
        if did and messagebox.askyesno("Remove document", "Take this document off the list? The file is kept in the "
                                                          "wizard's 'removed' folder.", parent=win):
            res = W().remove_document(did)
            status.set(("✅ " if res["ok"] else "⚠ ") + res["msg"])
            draw_docs()

    def send_doc():
        did = picked_doc()
        if did:
            ask_first(lambda ok: W().send_document_to_twilio(did, confirm=ok))
            win.after(1500, draw_docs)

    dbar = ttk.Frame(docs_tab); dbar.pack(fill="x")
    ttk.Label(dbar, text="Kind:", font=small).pack(side="left")
    ttk.Combobox(dbar, textvariable=kind_var, values=[l for _, l in tw.DOC_KINDS], state="readonly",
                 width=52).pack(side="left", padx=4)
    ttk.Button(dbar, text="Add a document…", command=add_doc).pack(side="left")
    ttk.Button(dbar, text="Open", command=open_doc).pack(side="left", padx=4)
    ttk.Button(dbar, text="Send to Twilio…", command=send_doc).pack(side="left")
    ttk.Button(dbar, text="Remove", command=remove_doc).pack(side="left", padx=4)

    # ── Correspondence tab
    ttk.Label(mail_tab, text="Everything between you and Twilio in one place. Nothing is sent without your yes.",
              font=small, foreground="gray").pack(anchor="w")
    pane = ttk.Frame(mail_tab); pane.pack(fill="both", expand=True, pady=4)
    mail_tree = ttk.Treeview(pane, columns=("who", "date"), height=8)
    for col, text, width in (("#0", "Subject", 420), ("who", "From / to", 220), ("date", "Date", 140)):
        mail_tree.heading(col, text=text)
        mail_tree.column(col, width=width)
    mail_tree.pack(fill="x")
    viewer = tk.Text(pane, height=12, wrap="word", font=("Arial", 9), state="disabled")
    viewer.pack(fill="both", expand=True, pady=(4, 0))

    def draw_mail():
        mail_tree.delete(*mail_tree.get_children())
        for m in W().mail():
            who = ("← " + m["from"]) if m["direction"] == "in" else ("→ " + m["to"])
            mail_tree.insert("", "end", iid=m["id"], text=m["subject"] or "(no subject)", values=(who, m["at"][:16]))

    def show_mail(_e=None):
        sel = mail_tree.selection()
        m = next((x for x in W().mail() if sel and x["id"] == sel[0]), None)
        viewer.configure(state="normal"); viewer.delete("1.0", "end")
        if m:
            names = [W()._doc(i)["name"] for i in m.get("attachments") or [] if W()._doc(i)]
            viewer.insert("1.0", m["body"] + ("\n\nAttachments: " + ", ".join(names) if names else ""))
        viewer.configure(state="disabled")
    mail_tree.bind("<<TreeviewSelect>>", show_mail)

    def paste_mail():
        d = tk.Toplevel(win); d.title("Paste a message from Twilio")
        t = tk.Text(d, height=18, width=90, wrap="word"); t.pack(padx=8, pady=8)

        def ok():
            res = W().add_mail_text(t.get("1.0", "end"))
            status.set(("✅ " if res["ok"] else "⚠ ") + res["msg"])
            if res["ok"]:
                d.destroy(); draw_mail()
        ttk.Button(d, text="Save", command=ok).pack(pady=(0, 8))

    def import_mail():
        path = filedialog.askopenfilename(parent=win, title="Import an email saved from your mail program",
                                          filetypes=[("Email", "*.eml"), ("Text", "*.txt"), ("All files", "*.*")])
        if path:
            res = W().import_mail_file(path)
            status.set(("✅ " if res["ok"] else "⚠ ") + res["msg"])
            draw_mail(); draw_docs()

    def save_thread():
        folder = filedialog.askdirectory(parent=win, title="Save the Twilio correspondence into…")
        if folder:
            res = W().export_mail(folder)
            status.set(("✅ " if res["ok"] else "⚠ ") + res["msg"])

    def write_mail():
        d = tk.Toplevel(win); d.title("Write to Twilio")
        to, subj = tk.StringVar(value=tw.SUPPORT_EMAIL), tk.StringVar()
        ttk.Entry(row(d, "To"), textvariable=to, width=60).pack(side="left")
        ttk.Label(d, text="Twilio support's address — change it if Twilio gave you another one.", font=small,
                  foreground="gray").pack(anchor="w", padx=8)
        ttk.Entry(row(d, "Subject"), textvariable=subj, width=80).pack(side="left")
        t = tk.Text(d, height=14, width=90, wrap="word"); t.pack(padx=8, pady=4)
        ttk.Label(d, text="Attach:", font=small).pack(anchor="w", padx=8)
        picks = {}
        for doc in W().documents():
            v = tk.BooleanVar()
            ttk.Checkbutton(d, text=doc["name"], variable=v).pack(anchor="w", padx=16)
            picks[doc["id"]] = v
        purpose = tk.StringVar()
        r = row(d, "What do you need? (for the draft)")
        ttk.Entry(r, textvariable=purpose, width=50).pack(side="left")

        def fill(res):
            dr = res.get("draft") or {}
            to.set(dr.get("to", to.get())); subj.set(dr.get("subject", ""))
            t.delete("1.0", "end"); t.insert("1.0", dr.get("body", ""))
        ttk.Button(r, text="✨ Draft it", command=lambda: run(lambda: W().draft_email(purpose.get()), fill)
                   ).pack(side="left", padx=6)

        def send():
            draft = {"to": to.get(), "subject": subj.get(), "body": t.get("1.0", "end"),
                     "attachments": [i for i, v in picks.items() if v.get()]}
            res = W().send_email(draft)
            if res.get("confirm") and messagebox.askyesno("Send email", res["confirm"], parent=d):
                run(lambda: W().send_email(draft, confirm=True),
                    lambda r2: (draw_mail(), r2["ok"] and d.destroy()))
            elif not res.get("confirm"):
                status.set("⚠ " + res["msg"])
        ttk.Button(d, text="Send…", command=send).pack(pady=8)
        fill(W().draft_email())

    mbar = ttk.Frame(mail_tab); mbar.pack(fill="x")
    ttk.Button(mbar, text="Paste a message…", command=paste_mail).pack(side="left")
    ttk.Button(mbar, text="Import an email file…", command=import_mail).pack(side="left", padx=4)
    ttk.Button(mbar, text="Check my inbox for Twilio mail",
               command=lambda: run(W().fetch_twilio_mail, lambda r: (draw_mail(), draw_docs()))).pack(side="left")
    ttk.Button(mbar, text="✉ Write to Twilio…", command=write_mail).pack(side="left", padx=4)
    ttk.Button(mbar, text="💾 Save the thread…", command=save_thread).pack(side="left")

    # ── Ask the AI tab
    ttk.Label(ai_tab, text=("Ask anything about setting up Twilio. Answers come from the wizard's guide (checked "
                            f"{tw.GUIDE_DATE}) and where your setup stands. Never paste your Auth Token here.")
              + ("" if ai_fn else "  No Agent API Key is set up, so you'll get the guide's own words."),
              font=small, foreground="gray", wraplength=760, justify="left").pack(anchor="w")
    chat = tk.Text(ai_tab, height=22, wrap="word", font=("Arial", 9), state="disabled")
    chat.pack(fill="both", expand=True, pady=4)
    history = []

    def say(who, text):
        chat.configure(state="normal"); chat.insert("end", f"{who}: {text}\n\n")
        chat.configure(state="disabled"); chat.see("end")

    def ai_ask(question=None):
        q = (question or asked.get()).strip()
        if not q:
            return
        asked.set("")
        nb.select(ai_tab)
        say("You", tw.hide_secrets(q))

        def answer(res):
            text = res.get("say") or res.get("msg", "")
            history.extend([("owner", q), ("guide", text)])
            say("Guide", text)
        run(lambda: W().ask(q, history), answer)

    abar = ttk.Frame(ai_tab); abar.pack(fill="x")
    asked = tk.StringVar()
    e = ttk.Entry(abar, textvariable=asked, width=90); e.pack(side="left")
    e.bind("<Return>", lambda _e: ai_ask())
    ttk.Button(abar, text="Ask", command=ai_ask).pack(side="left", padx=4)

    draw_steps(); draw_docs(); draw_mail()
    show_step(W().next_step() or "account")
    if W().state.get("keys_ok"):
        run(W().refresh)
    return win
