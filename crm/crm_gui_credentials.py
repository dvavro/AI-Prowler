"""
crm_gui_credentials.py - Small Business tab -> CRM: "Licenses, insurance & bonds" (2026-12-16, David: "That's a big
gap, we need to add that in the small biz tab in ai-prowler in the CRM section and state its needed/used for bid
search/matching compare information, add whats needed so the user can see/assess if he should bid or not").

A CRM setting only (2026-12-17, David: "the CRM app is where the user interface is, the AI-Prowler configuration is in
the AI-Prowler GUI"): what the business holds (compliance/credentials.py, the same table the crm_credentials tool and
the Estimator's bid package read). Add, edit, retire; expired / expiring soon flagged. "Can we bid?" - which bids
are ready or missing something - is on the CRM app's Public bids page (crm_pwa_bids.readiness).

Every change re-checks the bids (crm_compliance_tools.recheck_bids), so the CRM app's ✅ / ❌ and fit ranking use
what's on file right away. The plain functions here are tested without a window (crm/tests/test_crm_gui_credentials.py).
"""

from __future__ import annotations

import datetime
import os
import sys

_APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP not in sys.path:
    sys.path.append(_APP)

KIND_LABELS = (("license", "License"), ("insurance", "Insurance"), ("bond", "Bond"),
               ("registration", "Registration"), ("certification", "Certification"), ("other", "Other"))
ROLE_LABELS = (("", "-"), ("owner_qualifier", "Owner - qualifies the company"),
               ("primary_qualifier", "Primary qualifier"), ("secondary_qualifier", "Secondary qualifier"),
               ("financially_responsible_officer", "Financially responsible officer"),
               ("employee_not_qualifier", "Employee (not the qualifier)"), ("company", "The company itself"))
LEVEL_LABELS = (("", "-"), ("state_certified", "State certified"), ("state_registered", "State registered"),
                ("local", "Local (county / city)"), ("business_tax_receipt", "Business tax receipt"))
EXPIRING_DAYS = 30

WHY_TEXT = ("CRM setting. The CRM's Bid Scout reads what each public bid requires (licenses, insurance amounts, "
            "bonds) and compares it with what's listed here - ✅ met, ❌ not met, ❔ check. That comparison is 20 of a "
            "bid's 100 fit points, and anything missing takes 10 more off, so it decides how bids rank in the CRM "
            "app. The Estimator prints the ones marked \"Print on bids\" in your bid packages. Saving a change here "
            "re-checks your bids at once.")
SEE_TEXT = ("To see which bids you can go after, open the CRM app → Public bids: the \"Can we bid?\" card shows how "
            "many are ready ✅ or missing something ❌, and what they ask for that isn't listed here.")
AREA_HELP = ("Where it counts: FIPS codes, a ZIP code or an address, comma separated - e.g. 12 for all of "
             "Florida, 12127 for Volusia County. Blank for insurance and bonds.")


def _label(pairs, key: str) -> str:
    return dict(pairs).get(key or "", key or "")


def _key(pairs, label: str) -> str:
    return next((k for k, lab in pairs if lab == label), label if label in dict(pairs) else "")


def money(v) -> str:
    try:
        return f"${float(v):,.0f}" if v not in (None, "") else ""
    except (TypeError, ValueError):
        return str(v)


def expiry_status(expires_on, today: datetime.date | None = None) -> str:
    """'' / 'expires in N days' / 'EXPIRED' - an expired credential no longer counts for any bid."""
    if not expires_on:
        return ""
    today = today or datetime.date.today()
    try:
        d = datetime.date.fromisoformat(str(expires_on)[:10])
    except ValueError:
        return ""
    days = (d - today).days
    if days < 0:
        return "EXPIRED - not counted"
    return f"expires in {days} day{'s' if days != 1 else ''}" if days <= EXPIRING_DAYS else ""


def credential_row(c: dict, today: datetime.date | None = None) -> tuple:
    """(Kind, Name, Number / holder, Limits, Expires, Note) for the list."""
    who = " - ".join(x for x in (c.get("number"), c.get("holder_name")) if x)
    lim = " / ".join(x for x in (money(c.get("limit_each")), money(c.get("limit_total"))) if x)
    if c.get("license_category") and not lim:
        lim = c["license_category"]
    return (_label(KIND_LABELS, c.get("kind")), c.get("name") or "", who, lim, str(c.get("expires_on") or "")[:10],
            expiry_status(c.get("expires_on"), today))


def _date(v: str, label: str) -> str:
    v = (v or "").strip()
    if not v:
        return ""
    try:
        return datetime.date.fromisoformat(v).isoformat()
    except ValueError:
        raise ValueError(f"{label}: use YYYY-MM-DD, e.g. 2027-03-31") from None


def _limit(v: str, label: str):
    v = (v or "").strip()
    if not v:
        return None
    import crm_bids
    n = crm_bids._amount(v)
    if n is None:
        raise ValueError(f"{label}: give an amount, e.g. 1,000,000 or 1M")
    return n


def form_to_fields(form: dict, conn=None) -> dict:
    """What the Add / Edit window holds -> credential fields. Raises ValueError with plain words."""
    kind = _key(KIND_LABELS, form.get("kind", "")) or form.get("kind", "")
    name = (form.get("name") or "").strip()
    if kind not in dict(KIND_LABELS):
        raise ValueError("Pick what it is: license, insurance, bond...")
    if not name:
        raise ValueError("Give it a name, e.g. General liability or Certified roofing contractor.")
    f = {"kind": kind, "name": name}
    for k in ("number", "issuer", "holder_name", "license_category"):
        f[k] = (form.get(k) or "").strip()
    f["holder_role"] = _key(ROLE_LABELS, form.get("holder_role", ""))
    f["license_level"] = _key(LEVEL_LABELS, form.get("license_level", ""))
    f["limit_each"] = _limit(form.get("limit_each"), "Limit (each)")
    f["limit_total"] = _limit(form.get("limit_total"), "Limit (total)")
    f["starts_on"] = _date(form.get("starts_on"), "Starts")
    f["expires_on"] = _date(form.get("expires_on"), "Expires")
    f["print_on_bids"] = bool(form.get("print_on_bids"))
    area = [x.strip() for x in (form.get("valid_area") or "").split(",") if x.strip()]
    if area:
        codes = []
        for a in area:
            if a.isdigit() and len(a) in (2, 5, 7):
                codes.append(a)
            elif conn is not None:
                import crm_compliance_tools
                codes.append(crm_compliance_tools._fips_for(conn, a))
            else:
                raise ValueError(f"Where it counts: '{a}' is not a FIPS code")
        f["valid_area"] = codes
    else:
        f["valid_area"] = []
    return f


def credential_to_form(c: dict) -> dict:
    return {"kind": _label(KIND_LABELS, c.get("kind")), "name": c.get("name") or "", "number": c.get("number") or "",
            "issuer": c.get("issuer") or "", "holder_name": c.get("holder_name") or "",
            "holder_role": _label(ROLE_LABELS, c.get("holder_role") or ""),
            "license_level": _label(LEVEL_LABELS, c.get("license_level") or ""),
            "license_category": c.get("license_category") or "", "valid_area": ", ".join(c.get("valid_area") or []),
            "limit_each": f"{float(c['limit_each']):,.0f}" if c.get("limit_each") not in (None, "") else "",
            "limit_total": f"{float(c['limit_total']):,.0f}" if c.get("limit_total") not in (None, "") else "",
            "starts_on": str(c.get("starts_on") or "")[:10], "expires_on": str(c.get("expires_on") or "")[:10],
            "print_on_bids": bool(c.get("print_on_bids"))}


# -- data (no window) ----------------------------------------------------------------------------------

def _conn(db: str):
    from compliance import service
    return service.open_db(db)


def load_credentials(db: str) -> list:
    from compliance import credentials
    conn = _conn(db)
    try:
        return credentials.list_credentials(conn)
    finally:
        conn.close()


def save_credential(db: str, form: dict, credential_id: int | None = None, version: int | None = None) -> str:
    """Add or change one; then re-check the bids. Returns the message to show."""
    from compliance import credentials
    import crm_compliance_tools
    conn = _conn(db)
    try:
        f = form_to_fields(form, conn)
        if credential_id:
            credentials.update_credential(conn, credential_id, version=version, actor="owner", **f)
            text = f"Saved {f['name']}."
        else:
            credentials.add_credential(conn, actor="owner", **{k: v for k, v in f.items() if v not in ("", None, [])})
            text = f"Added {f['name']}."
    finally:
        conn.close()
    return text + crm_compliance_tools.recheck_bids(db)


def retire(db: str, credential_id: int) -> str:
    from compliance import credentials
    import crm_compliance_tools
    conn = _conn(db)
    try:
        credentials.retire_credential(conn, credential_id, actor="owner")
    finally:
        conn.close()
    return "Retired (kept for history)." + crm_compliance_tools.recheck_bids(db)



# -- the section ---------------------------------------------------------------------------------------

def build_section(app, parent, db: str | None = None) -> dict:
    """Build "📜 Licenses, insurance & bonds" in `parent` (the Small Business tab's CRM area). Returns the widgets
    and actions (for tests)."""
    import tkinter as tk
    from tkinter import messagebox, ttk
    import crm_gui_links

    out = {}
    lf = ttk.LabelFrame(parent, text="🤝 CRM — Licenses, insurance & bonds (for the Bid Scout's bid matching)",
                        padding=(8, 4))
    lf.pack(fill="x", pady=(8, 0))
    out["frame"] = lf
    ttk.Label(lf, text=WHY_TEXT, font=("Arial", 8), foreground="gray", wraplength=900,
              justify="left").pack(anchor="w", pady=(0, 4))
    msg = tk.StringVar(value="")
    out["message"] = msg

    def _db():
        if "db" not in out:
            out["db"] = crm_gui_links.db_path(db)
        return out["db"]

    # credentials list
    cols = ("kind", "name", "who", "limits", "expires", "note")
    heads = ("Kind", "Name", "Number / holder", "Limits or category", "Expires", "")
    widths = (90, 220, 200, 170, 85, 160)
    tf = ttk.Frame(lf)
    tf.pack(fill="x")
    tree = ttk.Treeview(tf, columns=cols, show="headings", height=5, selectmode="browse")
    for c, h, w in zip(cols, heads, widths):
        tree.heading(c, text=h)
        tree.column(c, width=w, anchor="w", stretch=c in ("name", "note"))
    tree.tag_configure("expired", foreground="#c62828")
    tree.tag_configure("soon", foreground="#e65100")
    sb = ttk.Scrollbar(tf, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    tree.pack(side="left", fill="x", expand=True)
    sb.pack(side="left", fill="y")
    out["tree"] = tree
    rows: dict = {}

    def refresh():
        try:
            creds = load_credentials(_db())
        except Exception as e:  # noqa: BLE001
            msg.set(f"Couldn't read the credentials: {e}")
            return
        tree.delete(*tree.get_children())
        rows.clear()
        for c in creds:
            r = credential_row(c)
            tag = ("expired",) if r[5].startswith("EXPIRED") else ("soon",) if r[5] else ()
            iid = str(c["credential_id"])
            tree.insert("", "end", iid=iid, values=r, tags=tag)
            rows[iid] = c
        if not creds:
            tree.insert("", "end", iid="empty", values=("", "Nothing on file yet - press ➕ Add", "", "", "", ""))

    # add / edit window
    def open_form(c: dict | None = None):
        win = tk.Toplevel(app.root)
        win.title("Edit credential" if c else "Add a license, insurance or bond")
        win.transient(app.root)
        body = ttk.Frame(win, padding=10)
        body.pack(fill="both", expand=True)
        start = credential_to_form(c) if c else {"kind": "Insurance", "print_on_bids": True}
        v = {k: tk.StringVar(value=start.get(k, "")) for k in
             ("kind", "name", "number", "issuer", "holder_name", "holder_role", "license_level", "license_category",
              "valid_area", "limit_each", "limit_total", "starts_on", "expires_on")}
        pob = tk.BooleanVar(value=bool(start.get("print_on_bids")))
        out["form_vars"], out["form_print"], out["form_win"] = v, pob, win

        def row(r, text, w, hint=""):
            ttk.Label(body, text=text, font=("Arial", 9)).grid(row=r, column=0, sticky="w", padx=(0, 8), pady=2)
            w.grid(row=r, column=1, sticky="w", pady=2)
            if hint:
                ttk.Label(body, text=hint, font=("Arial", 8), foreground="gray", wraplength=330,
                          justify="left").grid(row=r, column=2, sticky="w", padx=(8, 0))

        row(0, "What it is", ttk.Combobox(body, textvariable=v["kind"], state="readonly", width=30,
                                          values=[x[1] for x in KIND_LABELS]))
        row(1, "Name", ttk.Entry(body, textvariable=v["name"], width=34),
            "e.g. General liability, Performance bond capacity, Certified roofing contractor")
        row(2, "Number", ttk.Entry(body, textvariable=v["number"], width=34), "license or policy number")
        row(3, "Issued by", ttk.Entry(body, textvariable=v["issuer"], width=34), "state board, insurer, surety")
        row(4, "Limit (each)", ttk.Entry(body, textvariable=v["limit_each"], width=34),
            "insurance: per occurrence; bond: the most one bond can be. Bids asking more are ❌")
        row(5, "Limit (total)", ttk.Entry(body, textvariable=v["limit_total"], width=34),
            "insurance: aggregate; bond: total bonding capacity")
        row(6, "Holder", ttk.Entry(body, textvariable=v["holder_name"], width=34), "licenses: the person who holds it")
        row(7, "Holder's role", ttk.Combobox(body, textvariable=v["holder_role"], state="readonly", width=30,
                                             values=[x[1] for x in ROLE_LABELS]),
            "a license counts for bids only when its holder qualifies the company")
        row(8, "License level", ttk.Combobox(body, textvariable=v["license_level"], state="readonly", width=30,
                                             values=[x[1] for x in LEVEL_LABELS]))
        row(9, "Trade / category", ttk.Entry(body, textvariable=v["license_category"], width=34),
            "e.g. roofing, electrical, window cleaning - matched to the bid's words")
        row(10, "Where it counts", ttk.Entry(body, textvariable=v["valid_area"], width=34), AREA_HELP)
        row(11, "Starts", ttk.Entry(body, textvariable=v["starts_on"], width=14), "YYYY-MM-DD")
        row(12, "Expires", ttk.Entry(body, textvariable=v["expires_on"], width=14),
            "YYYY-MM-DD - after this it no longer counts for any bid")
        ttk.Checkbutton(body, text="Print on bids (the Estimator lists it in bid packages)",
                        variable=pob).grid(row=13, column=1, columnspan=2, sticky="w", pady=(4, 2))
        err = tk.StringVar(value="")
        ttk.Label(body, textvariable=err, foreground="#c62828", wraplength=560,
                  justify="left").grid(row=14, column=0, columnspan=3, sticky="w")

        def save():
            form = {k: x.get() for k, x in v.items()}
            form["print_on_bids"] = pob.get()
            try:
                text = save_credential(_db(), form, c["credential_id"] if c else None, c.get("version") if c else None)
            except Exception as e:  # noqa: BLE001 - bad input or someone else changed it: say so, keep the window
                err.set(str(e))
                return False
            msg.set("✓ " + text)
            win.destroy()
            refresh()
            return True

        bar = ttk.Frame(body)
        bar.grid(row=15, column=0, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Button(bar, text="💾 Save", command=save).pack(side="left")
        ttk.Button(bar, text="Cancel", command=win.destroy).pack(side="left", padx=(6, 0))
        out["form_save"], out["form_error"] = save, err
        return win

    def selected() -> dict | None:
        sel = tree.selection()
        return rows.get(sel[0]) if sel else None

    def edit():
        c = selected()
        if c:
            open_form(c)
        else:
            msg.set("Pick one in the list first.")

    def do_retire(ask: bool = True):
        c = selected()
        if not c:
            msg.set("Pick one in the list first.")
            return
        if ask and not messagebox.askyesno("Retire", f"Retire \"{c['name']}\"?\n\nIt stops counting for bids and is "
                                                     "kept for history (not deleted).", parent=app.root):
            return
        try:
            msg.set("✓ " + retire(_db(), c["credential_id"]))
        except Exception as e:  # noqa: BLE001
            msg.set(f"Couldn't retire it: {e}")
        refresh()

    tree.bind("<Double-1>", lambda _e: edit())
    bar = ttk.Frame(lf)
    bar.pack(fill="x", pady=(4, 2))
    ttk.Button(bar, text="➕ Add", command=open_form).pack(side="left")
    ttk.Button(bar, text="✏ Edit", command=edit).pack(side="left", padx=(6, 0))
    ttk.Button(bar, text="Retire", command=do_retire).pack(side="left", padx=(6, 0))

    def recheck():
        import crm_compliance_tools
        msg.set("✓" + (crm_compliance_tools.recheck_bids(_db()) or " No open bids to re-check."))

    rb = ttk.Button(bar, text="🔄 Re-check bids", command=recheck)
    rb.pack(side="left", padx=(6, 0))
    try:
        from desk_gui_agent import _tooltip
        _tooltip(rb, "Checks every open bid's requirements against what's listed here again and re-scores them. "
                     "Saving a change here already does this - use it if bids look out of date.")
    except Exception:  # noqa: BLE001
        pass
    ttk.Label(bar, textvariable=msg, font=("Arial", 8), foreground="#2e7d32", wraplength=640,
              justify="left").pack(side="left", padx=(10, 0))
    ttk.Label(lf, text=SEE_TEXT, font=("Arial", 8), foreground="gray", wraplength=900,
              justify="left").pack(anchor="w", pady=(2, 0))
    out.update(refresh=refresh, open_form=open_form, edit=edit, retire=do_retire, recheck=recheck)
    if db:
        out["db"] = db
    try:
        import crm_schema
        if db or os.path.isfile(crm_schema.default_db_path()):
            refresh()
    except Exception:  # noqa: BLE001 - the section still shows; it fills on the first action
        pass
    return out
