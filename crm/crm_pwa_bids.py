"""
crm_pwa_bids.py - Public bids in the CRM app (2026-12-09, David).

The bids the Bid Scout found (crm_bids), one bid with its requirements and
fit, and the hand-off to the Estimator: "Go after it" (a lead, a deal, an
Estimator job and its bid package) and "Start bid package" for a bid already
being pursued. crm_pwa_api.crm_app adds these ACTIONS to its own.

Nothing is sent or submitted from here: the person downloads the documents
from the official site and submits the bid themselves.
"""

import base64
import binascii
import datetime
import json
import threading

import crm_bid_docs
import crm_bid_mail
import crm_bids

MANAGER_ACTIONS = {"bid_pursue", "bid_package_start"}
ESTIMATOR_LINK = "/estimator/#/bid_packages?id={id}"
_OPEN = ("found", "reviewing", "pursuing", "estimating", "submitted")


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def _int(v, default=0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def closed(b: dict, now=None) -> bool:
    """2026-12-15 (David: "indicate when a bid is closed or not list closed bids"): past its due date and time (a due
    date with no time closes at the end of that day). The agency's local time is taken as this PC's."""
    due = _s(b.get("due_at")).replace("T", " ")
    if not due:
        return False
    now = now or datetime.datetime.now()
    try:
        if len(due) >= 16:
            return datetime.datetime.fromisoformat(due[:16]) <= now
        return datetime.date.fromisoformat(due[:10]) < now.date()
    except ValueError:
        return False


TIMELINE_RED_DAYS = 2        # 2 days or less left: red
TIMELINE_YELLOW_DAYS = 7     # a week or less: yellow; more: green; closed: grey


def _when(v):
    v = _s(v).replace("T", " ")
    try:
        return datetime.datetime.fromisoformat(v[:16]) if len(v) >= 16 else \
            datetime.datetime.combine(datetime.date.fromisoformat(v[:10]), datetime.time(23, 59))
    except ValueError:
        return None


def timeline(b: dict, now=None) -> dict:
    """2026-12-15 (David: "indicate open date, close date, timeline green/yellow/red line"): the bid's open date (when
    it was posted, or when the Bid Scout first found it), its close date, how far along it is and the colour by time
    left. {} when the bid has no due date."""
    now = now or datetime.datetime.now()
    close = _when(b.get("due_at"))
    if close is None:
        return {}
    opened = _when(b.get("posted_at")) or _when(b.get("found_at"))
    if opened is not None and _s(b.get("posted_at")) and len(_s(b.get("posted_at"))) < 16:
        opened = opened.replace(hour=0, minute=0)
    left = (close - now).total_seconds() / 86400
    if opened is None or opened >= close:
        pct = 100 if left <= 0 else 0
    else:
        pct = max(0, min(100, round(100 * (now - opened).total_seconds() / (close - opened).total_seconds())))
    if left <= 0:
        color, words = "grey", "closed"
    else:
        color = "red" if left <= TIMELINE_RED_DAYS else "yellow" if left <= TIMELINE_YELLOW_DAYS else "green"
        hours = left * 24
        words = (f"{int(hours)} hour(s) left" if hours < 24 else f"{int(left)} day(s) left")
    return {"opened": opened.strftime("%Y-%m-%d") if opened else "", "posted": bool(_s(b.get("posted_at"))),
            "pct": pct, "color": color, "left": words}


def bid_number(b: dict) -> str:
    """2026-12-17 (David: the bid site opens on its search, which needs the bid number or name - "there is not bid
    number in bid card"): the solicitation / bid number to search the bid site with. external_ref falls back to the
    bid's link or its title when the alert gave no number (crm_bid_mail / crm_bid_scout), and those aren't numbers:
    "" then, and the app offers the title to search with instead."""
    ref = _s(b.get("external_ref"))
    if not ref or "://" in ref or ref.lower().startswith("www.") or ref == _s(b.get("title")) or len(ref) > 60:
        return ""
    return ref


def _card(b: dict, doc_count=None, origin=None) -> dict:
    out = {k: b.get(k) for k in ("bid_id", "title", "agency", "external_ref", "url", "due_at", "status",
                                 "area_status", "area_reason", "distance_miles", "fit_score", "fit_reason",
                                 "estimate_id", "estimator_bid_id", "changed_at", "version", "doc_status")}
    # 2026-12-15 (David: "add status indicators to the right like Docs Uploaded, Analyzed, interested/not interested"):
    # how many documents the bid has and, once read, how well they match your work.
    rv = crm_bid_docs.review_of(b) or {}
    out["doc_match"] = rv.get("trade_match") or ""
    if doc_count is not None:
        out["doc_count"] = int(doc_count)
    reqs = b.get("requirements") or []
    out["missing"] = sum(1 for r in reqs if r.get("met") == "no")
    out["verdict"] = crm_bids.verdict(b)          # 2026-12-17: ✅ ready / ❌ missing / ❔ check / none, for "Can we bid?"
    out["bid_number"] = bid_number(b)
    out["package_link"] = ESTIMATOR_LINK.format(id=b["estimator_bid_id"]) if b.get("estimator_bid_id") else ""
    # 2026-12-15 (David: "indicate where the bid came from email alert or web site")
    o = origin or {}
    out["found_on_site"], out["found_in_email"] = bool(o.get("site")), bool(o.get("email"))
    out["closed"] = closed(b)
    out["timeline"] = timeline(b)
    return out


def _not_for_you(b: dict, s: dict) -> bool:
    """A bid not yet being worked on that your settings leave out - the same rules as Today (2026-12-12, David: the
    tab listed E-Rate cabling bids with no worksite although "no worksite: skip" was set): outside the work area, no
    worksite or an unknown place when set to skip, or a fit under your minimum."""
    if b["status"] not in crm_bids.OPEN_STATUSES:
        return False
    if closed(b):                                             # past its due date and time (2026-12-15: the time counts too)
        return True
    area = b.get("area_status")
    if area == "outside" or (area == "no_site" and s["no_site"] == "skip") or \
            (area == "unknown" and s["unknown_location"] == "skip"):
        return True
    return area == "inside" and (b.get("fit_score") or 0) < int(float(s["min_fit"] or 60))


def bids(db: str, status="open", search="", **_) -> dict:
    """status: open (default: found, reviewing, pursuing, estimating, submitted), all, or one status. Open and found
    leave out bids your settings skip (outside the area, no worksite, low fit); All shows every bid."""
    st = _s(status) or "open"
    try:                                                      # 2026-12-15: the daily clean-up (once a day at most)
        import crm_bid_cleanup
        crm_bid_cleanup.cleanup(db)
    except Exception:  # noqa: BLE001 - housekeeping; the list still shows
        pass
    try:                                                      # copies of one solicitation (David: "We still have
        crm_bids.merge_duplicates(db)                         # duplicate bids") - every time the list opens, not only
    except Exception:  # noqa: BLE001                         # when the Bid Scout searches
        pass
    s = crm_bids.get_settings(db)
    if st == "open":
        rows = [b for b in crm_bids.list_bids(db, search=_s(search), limit=300) if b["status"] in _OPEN]
    else:
        rows = crm_bids.list_bids(db, status="" if st == "all" else st, search=_s(search), limit=300)
        if st == "all":                                           # removed bids only under Removed (2026-12-15)
            rows = [b for b in rows if b["status"] != "removed"]
    hidden = 0
    if st != "all":
        kept = [b for b in rows if not _not_for_you(b, s)]
        hidden, rows = len(rows) - len(kept), kept
    counts = crm_bid_docs.doc_counts(db)
    orig = crm_bid_mail.origins(db)
    return {"bids": [_card(b, counts.get(b["bid_id"], 0), orig.get(b["bid_id"])) for b in rows], "status": st,
            "hidden": hidden, "readiness": readiness(db, rows)}


CREDENTIALS_WHERE = "AI-Prowler on the PC: Small Business tab → CRM → Licenses, insurance & bonds"


def readiness(db: str, rows: list) -> dict:
    """2026-12-17 (David: "if you want to add Can we bid section to the CRM app you can add it in the bids page"): the
    bids this list shows that are still open (not closed, not removed) against the licenses, insurance and bonds on
    file - how many are ready / missing something / to check, and the gaps most of them have, in plain words."""
    live = [b for b in rows if b["status"] in _OPEN and not closed(b)]
    try:
        r = crm_bids.readiness_of(db, live)
    except Exception:  # noqa: BLE001 - the list still shows without the summary
        return {}
    return {"totals": r["totals"], "count": len(live), "credentials": r["credentials"],
            "gaps": [crm_bids.gap_line(g) for g in r["gaps"][:5]], "where": CREDENTIALS_WHERE}


def _package(package_id: int) -> dict:
    """The Estimator's checklist for the bid's package, or {} when the Estimator can't say."""
    try:
        tools = crm_bids._est_tools()
        out = json.loads(tools.bid_package_checklist(int(package_id)))
        if out.get("ok") is False:
            return {}
        return {"ready": out.get("ready"), "items": out.get("items") or []}
    except Exception:  # noqa: BLE001 - the bid still shows; the package is a link
        return {}


def bid(db: str, bid_id=0, **_) -> dict:
    b = crm_bids.get_bid(db, _int(bid_id))
    card = _card(b, origin=crm_bid_mail.origins(db, b["bid_id"]).get(b["bid_id"]))
    src = {}
    if b.get("source_id"):
        try:
            src = crm_bids.get_source(db, b["source_id"])
        except crm_bids.CRMError:
            src = {}
    card["source_name"], card["source_url"] = src.get("name") or "", src.get("url") or ""
    card["emails"] = crm_bid_mail.copies(db, b["bid_id"])
    card.update({k: b.get(k) for k in ("scope", "location", "prebid_at", "prebid_mandatory", "posted_at",
                                       "site_address", "site_city", "site_state", "site_zip", "no_bid_reason",
                                       "lead_id", "deal_id")})
    card["contact"] = b.get("contact") or {}
    card["requirements"] = b.get("requirements") or []
    card["package"] = _package(b["estimator_bid_id"]) if b.get("estimator_bid_id") else None
    card.update(_docs(db, b))
    return {"bid": card}


# -- the bid's documents (2026-12-13, David: "if a match is high, the scout can read and download the bid") ----------

# 2026-12-18 (David: getting and reading a bid's documents took ~5 minutes, and meanwhile the CRM app on his phone was a
# white screen and couldn't sign in - "can this run in the background to support another active user"): the documents
# are got and read on a background thread, one job per bid. The app's button comes back at once; the bid shows
# "⏳ working" and the app looks again every few seconds until it's done. doc_status "working" left behind by a restart
# (no job alive) is shown as stopped, so it never spins forever.
WORKING = "working"
WORKING_WORDS = {"fetch": "⏳ Getting the documents from the bid page and reading them - you can keep working.",
                 "read": "⏳ The AI is reading the documents - you can keep working."}
STOPPED_WORDS = "The last reading stopped before it finished (AI-Prowler was restarted). Try it again."
BACKGROUND = True                  # tests: False runs the job right away (same code, no thread)
_JOBS: dict = {}
_JOBS_LOCK = threading.Lock()


def docs_busy(db: str, bid_id: int) -> bool:
    with _JOBS_LOCK:
        t = _JOBS.get((db, int(bid_id)))
        return bool(t and t.is_alive())


def _docs_job(db: str, bid_id: int, kind: str, user: str) -> str:
    """Get and/or read the documents; every outcome is saved on the bid (doc_status / doc_note). Returns its words."""
    try:
        if kind == "fetch":
            got = crm_bid_docs.fetch_documents(db, bid_id)
            if got["status"]:                        # the site wants a sign-in, no documents... - already saved
                return got["note"]
            msg = crm_bid_docs.read_documents(db, bid_id, actor=user or "owner")["message"]
            return (f"Got {got['saved']} document(s). " if got["saved"] else "") + msg
        return crm_bid_docs.read_documents(db, bid_id, actor=user or "owner")["message"]
    except crm_bid_docs.DocError as e:               # the files are kept; they're read when the AI can
        note = f"Not read yet: {e}"
        crm_bid_docs._set_status(db, bid_id, "unreadable", note)
        return note
    except Exception as e:  # noqa: BLE001 - a background job must say what went wrong on the bid
        note = f"Couldn't finish: {e}"
        crm_bid_docs._set_status(db, bid_id, "error", note)
        return note
    finally:
        with _JOBS_LOCK:
            _JOBS.pop((db, int(bid_id)), None)


def start_docs_job(db: str, bid_id: int, kind: str, user: str = "") -> tuple:
    """Start getting (fetch) and/or reading (read) the bid's documents in the background. (started, words): started
    False when a job for the bid is already running; words is the outcome only when BACKGROUND is off (tests)."""
    bid_id = int(bid_id)
    with _JOBS_LOCK:
        t = _JOBS.get((db, bid_id))
        if t and t.is_alive():
            return False, None
        crm_bid_docs._set_status(db, bid_id, WORKING, WORKING_WORDS[kind])
        if not BACKGROUND:
            t = None
        else:
            t = threading.Thread(target=_docs_job, args=(db, bid_id, kind, user), daemon=True,
                                 name=f"crm-bid-docs-{bid_id}")
            _JOBS[(db, bid_id)] = t
    if t is None:
        return True, _docs_job(db, bid_id, kind, user)
    t.start()
    return True, None


def wait_for_docs(timeout: float = 30) -> None:
    """Tests: wait for every background documents job to finish."""
    with _JOBS_LOCK:
        jobs = list(_JOBS.values())
    for t in jobs:
        t.join(timeout)


def _docs(db: str, b: dict) -> dict:
    st = b.get("doc_status") or ""
    if st == WORKING and not docs_busy(db, b["bid_id"]):
        st, b = "error", {**b, "doc_note": STOPPED_WORDS}
    return {"documents": [{k: d[k] for k in ("doc_id", "name", "bytes", "added_by", "added_at")}
                          for d in crm_bid_docs.list_documents(db, b["bid_id"])],
            "doc_status": st, "doc_words": crm_bid_docs.STATUS_WORDS.get(st, ""), "doc_note": b.get("doc_note") or "",
            "doc_review": crm_bid_docs.review_of(b), "doc_working": st == WORKING}


def bid_doc_add(db: str, bid_id=0, name="", data="", read=True, user="", **_) -> dict:
    """Owner / manager: 📎 Add the documents - one file (base64) the person downloaded from the bid site. read: the AI
    reads every document of the bid right after (the default)."""
    bid_id = _int(bid_id)
    try:
        raw = base64.b64decode(_s(data).split(",", 1)[-1], validate=False)
    except (binascii.Error, ValueError):
        raise crm_bids.CRMError("That file didn't come through - try adding it again.") from None
    d = crm_bid_docs.add_document(db, bid_id, _s(name), raw, added_by=user or "owner")
    msg = f"Added {d['name']}."
    if read in (True, 1, "1", "true", "yes"):        # read in the background (2026-12-18)
        ok, words = start_docs_job(db, bid_id, "read", user)
        msg = (msg + " " + words) if words and words.startswith("Not read yet") else (words or msg + " " + _started(ok))
    return {"message": msg, "bid": bid(db, bid_id)["bid"]}


def _started(ok: bool, words=None, fetch: bool = False) -> str:
    if words:                                         # it ran right away (tests)
        return words
    if not ok:
        return "The documents are already being read - the bid updates when it's done."
    return (("Getting the documents and reading them" if fetch else "Reading them") +
            " in the background - you can keep working; the bid updates when it's done.")


def bid_doc_remove(db: str, bid_id=0, doc_id=0, **_) -> dict:
    """Owner / manager: remove one document from the bid (the reading already done stays until it's read again)."""
    crm_bid_docs.remove_document(db, _int(bid_id), _int(doc_id))
    return {"message": "Document removed.", "bid": bid(db, _int(bid_id))["bid"]}


def bid_docs_read(db: str, bid_id=0, user="", **_) -> dict:
    """Owner / manager: read the bid's documents again (after adding or removing some) - in the background."""
    if not crm_bid_docs.list_documents(db, _int(bid_id)):     # nothing to read: say so now (it's instant)
        crm_bid_docs.read_documents(db, _int(bid_id), actor=user or "owner")
    ok, words = start_docs_job(db, _int(bid_id), "read", user)
    return {"message": _started(ok, words), "started": ok, "bid": bid(db, _int(bid_id))["bid"]}


def bid_docs_fetch(db: str, bid_id=0, user="", **_) -> dict:
    """Owner / manager: 🔎 Get the documents - from the bid's own public link only (never signs in or passes a human
    check), then the AI reads them - in the background. A site that wants a sign-in says so on the bid."""
    ok, words = start_docs_job(db, _int(bid_id), "fetch", user)
    return {"message": _started(ok, words, fetch=True), "started": ok, "bid": bid(db, _int(bid_id))["bid"]}


def bid_status(db: str, bid_id=0, status="", reason="", remind_days=0, version=0, user="", **_) -> dict:
    st = _s(status)
    if st not in ("reviewing", "no_bid", "remind", "submitted", "won", "lost", "removed", "found"):
        raise crm_bids.CRMError("Pick reviewing, not for us, remind me, submitted, won, lost, removed or put back.")
    if st in ("removed", "found"):                            # 🗑 / ↩ Put back (2026-12-15)
        b = crm_bids.remove_bid(db, _int(bid_id), actor=user or "owner") if st == "removed" else \
            crm_bids.restore_bid(db, _int(bid_id), actor=user or "owner")
        return {"message": "Removed - it won't be listed again, even if the Bid Scout finds it again." if st == "removed"
                else f"Put back ({_s(b['status'])}).", "bid": _card(b)}
    b = crm_bids.set_status(db, _int(bid_id), st, reason=_s(reason), remind_days=_int(remind_days, 3), actor=user,
                            expected_version=_int(version) or None)
    words = {"reviewing": "Marked interested.", "no_bid": "Marked not interested.",
             "remind": f"I'll remind you on {b.get('remind_at')}.", "submitted": "Marked submitted.",
             "won": "Marked won.", "lost": "Marked lost.",
             "removed": "Removed - it won't be listed again, even if the Bid Scout finds it again.",
             "found": "Put back on the list."}
    return {"message": words[st], "bid": _card(b)}


def bid_pursue(db: str, bid_id=0, confirm=False, user="", **_) -> dict:
    out = crm_bids.pursue(db, _int(bid_id), confirm=bool(confirm), actor=user or "owner")
    if out.get("confirm_needed"):
        return {"confirm_needed": True, "question": out["say"].replace(" Say yes with confirm=true.", "")}
    link = ESTIMATOR_LINK.format(id=out["package_id"]) if out.get("package_id") else ""
    return {"message": out["say"], "package_id": out.get("package_id"), "package_link": link}


def bid_package_start(db: str, bid_id=0, user="", **_) -> dict:
    out = crm_bids.start_package(db, _int(bid_id), actor=user or "owner")
    return {"message": out["say"], "package_id": out["package_id"],
            "package_link": ESTIMATOR_LINK.format(id=out["package_id"])}


def _mailbox(db: str) -> dict:
    """The business's bid email (2026-12-12) - the only mailbox bid alerts are read from."""
    try:
        import crm_bid_mail
        return crm_bid_mail.mailbox_info(db)
    except Exception:  # noqa: BLE001 - the tab still shows
        return {"from": "none", "user": "", "host": "", "has_password": False, "after": "read"}


def _scout(db: str) -> dict:
    import crm_bid_scout
    s = crm_bids.get_settings(db)
    last = crm_bid_scout.last_search(db)
    runs = crm_bid_scout.runs(db, limit=1)
    lr = runs[0] if runs else None
    run = crm_bid_scout.running(db)
    h = crm_bids.home(db, s)
    return {"on": s["on"], "schedule": s["schedule"], "run_day": crm_bids._run_day(s), "words": crm_bids.schedule_words(s),
            "doc_read_fit": s["doc_read_fit"],
            "next_search": crm_bids.next_search(s, last), "last_search": last[:10],
            "home_zip": s["home_zip"], "radius_miles": s["radius_miles"], "states": s["states"],
            "trades": s["trades"], "trades_list": crm_bids.chosen_trades(s), "keywords": s["keywords"],
            "running": bool(run), "running_kind": (run or {}).get("kind") or "",
            "progress": crm_bid_scout.progress(db) if run else "",
            "home_found": bool(h.get("lat")), "home_zip_used": h.get("zip") or "",
            "home_place": " ".join(x for x in (h.get("place_name"), h.get("state_code")) if x),
            "sites_to_approve": len(crm_bids.list_sources(db, status="proposed")),
            "sites_searched": len(crm_bids.list_sources(db, status="approved")),
            "mailbox": _mailbox(db),
            "email_sites": sum(1 for x in crm_bids.list_sources(db, status="approved") if x["read_method"] == "email_alert"),
            "last_run": {k: lr.get(k) for k in ("kind", "status", "started_at", "finished_at", "sources_checked",
                                                "bids_found", "bids_new", "ai_cost", "note")} if lr else None}


def bid_scout_run(db: str, **_) -> dict:
    """Owner / manager: the Run now button - search the approved bid sites now (in the background)."""
    import crm_bid_scout
    out = crm_bid_scout.run_now(db)
    return {"message": out["message"], "started": out["started"], "scout": _scout(db)}


def bid_scout(db: str, **_) -> dict:
    """The Bid Scout's on / off and its search schedule (2026-12-09), with the next search date."""
    return {"scout": _scout(db)}


def bid_scout_save(db: str, on="", schedule="", run_day="", doc_read_fit="", **_) -> dict:
    """Owner / manager: turn the Bid Scout on or off, set how often it searches, and the fit at which it reads a bid's
    documents itself (doc_read_fit: 1-100 or off)."""
    changes = {k: _s(v) for k, v in (("on", on), ("schedule", schedule), ("run_day", run_day),
                                      ("doc_read_fit", doc_read_fit)) if _s(v)}
    if not changes:
        raise crm_bids.CRMError("Nothing to change.")
    crm_bids.save_settings(db, **changes)
    sc = _scout(db)
    msg = (f"Bid Scout is on: it searches {sc['words']}" + (f", next on {sc['next_search']}." if sc["next_search"] else ".")
           if sc["on"] == "on" else "Bid Scout is off: it won't search by itself.")
    return {"message": msg, "scout": sc}


# -- Bid sites (2026-12-09, David: "the bid scout is only as good as the bid sites it can find") --------------------

LEVEL_WORDS = {"federal": "Federal", "state": "State", "county": "County", "city": "City", "school": "School district",
               "college": "College / university", "district": "Special district / authority", "utility": "Utility",
               "company": "Company supplier portal", "contractor": "General contractor", "private": "Other private buyer"}
READ_WORDS = {"api": "Read by the agent (API)", "page": "Read by the agent (web page)",
              "email_alert": "Bid alert emails - sign up on the site with your bid email", "manual": "You check it (needs a sign-in)"}


def _site(r: dict, db: str = "") -> dict:
    out = {k: r.get(k) for k in ("source_id", "name", "level", "url", "read_method", "area", "why", "status",
                                 "last_checked_at", "last_error", "found_count", "created_by", "login_user",
                                 "login_note", "has_password", "has_api_key")}
    out["level_words"] = LEVEL_WORDS.get(r.get("level"), r.get("level"))
    out["read_words"] = READ_WORDS.get(r.get("read_method"), r.get("read_method"))
    out["alert_from"], out["sign_up_with"] = [], ""
    if r.get("read_method") == "email_alert" and db:      # 2026-12-12: whose emails count, and the address to sign up with
        try:
            import crm_bid_mail
            out["alert_from"] = crm_bid_mail.alert_senders(db, r)
            mb = crm_bid_mail.mailbox_info(db)
            out["sign_up_with"] = mb["signup"]
            # 2026-12-13 (David: VendorLink refused aiprowlerllc+bids@gmail.com): the plain address, and whether the
            # Bid Scout moves this site's alerts into the sub-folder itself
            out["plain_signup"] = mb["user"] if "+" in (mb["signup"] or "") else ""
            out["moves_alerts"], out["bid_folder"] = mb.get("move", False), (mb["folder"] if mb["folder"] != "INBOX" else "")
            out["signup"] = crm_bid_mail.signup_info(db, r)
        except Exception:  # noqa: BLE001
            pass
    return out


def bid_sites(db: str, **_) -> dict:
    """Every bid site, grouped by status, with the words to show; the levels and read methods for the add form."""
    rows = [_site(r, db) for r in crm_bids.list_sources(db)]
    by = {st: [r for r in rows if r["status"] == st] for st in crm_bids.SOURCE_STATUSES}
    return {"sites": by, "counts": {k: len(v) for k, v in by.items()},
            "levels": [[k, LEVEL_WORDS[k]] for k in crm_bids.LEVELS],
            "read_methods": [[k, READ_WORDS[k]] for k in crm_bids.READ_METHODS]}


def bid_site_add(db: str, name="", url="", level="county", read_method="page", area="", why="", login_user="",
                 password="", api_key="", user="", **_) -> dict:
    """Owner / manager: a bid site you know (approved at once - you picked it), with its account user name and API key
    if it has one (2026-12-09, David: "store user bid site URLs and API passkeys in the CRM tab"). No password
    (2026-12-12): the Bid Scout never signs in to sites, so none is kept."""
    if password:
        crm_bids.set_source_login(db, 0, password=password)        # refuses with the reason (before adding anything)
    r = crm_bids.add_source(db, _s(name), _s(url), level=_s(level) or "county", read_method=_s(read_method) or "page",
                            area=_s(area), why=_s(why), status="approved", actor=user or "owner")
    already = r.get("already")
    if _s(login_user) or _s(api_key):
        r = crm_bids.set_source_login(db, r["source_id"], login_user=_s(login_user) or None,
                                      api_key=_s(api_key) or None, actor=user or "owner")
    if already:
        return {"message": f"{r['name']} is already on the list ({r['status']})"
                           + ("; account details saved." if _s(login_user) or _s(api_key) else "."), "site": _site(r)}
    return {"message": f"Added {r['name']}" + (" with its API key (kept encrypted)" if r.get("has_api_key") else "")
                       + ". The Bid Scout searches it from the next run.", "site": _site(r)}


def bid_site_status(db: str, source_id=0, status="", read_method="", user="", **_) -> dict:
    """Owner / manager: approve, pause, retire or bring back a site (and, optionally, change how it is read)."""
    st = _s(status)
    r = crm_bids.set_source_status(db, _int(source_id), st, actor=user or "owner", read_method=_s(read_method))
    words = {"approved": "searched from the next run", "paused": "paused - not searched until you resume it",
             "retired": "retired - off the list", "proposed": "back on the list to approve"}
    return {"message": f"{r['name']}: {words.get(st, st)}.", "site": _site(r)}


def bid_site_checked(db: str, source_id=0, **_) -> dict:
    """A site you check yourself (it needs a sign-in): you looked at it today."""
    import crm_bid_scout
    r = crm_bid_scout.mark_checked(db, _int(source_id))
    return {"message": f"Noted - {r['name']} checked today.", "site": _site(r)}


def bid_sites_find(db: str, **_) -> dict:
    """Owner / manager: have the Bid Scout look for more bid sites now (public and private buyers), in the background."""
    import crm_bid_scout
    out = crm_bid_scout.run_now(db, find_sites=True)
    return {"message": out["message"], "started": out["started"], "scout": _scout(db)}


def bid_area_save(db: str, home_zip=None, radius_miles=None, states=None, **_) -> dict:
    """Owner / manager: the search area right on the Public bids tab (2026-12-09, David) - home ZIP, miles and states.
    Saved bids not yet being pursued are re-checked against the new area."""
    changes = {k: _s(v) for k, v in (("home_zip", home_zip), ("radius_miles", radius_miles), ("states", states))
               if v is not None}
    if not changes:
        raise crm_bids.CRMError("Nothing to change.")
    crm_bids.save_settings(db, **changes)
    sc = _scout(db)
    if not sc["home_found"]:
        return {"message": "Saved, but that ZIP code couldn't be found - check it.", "scout": sc}
    msg = f"Searching within {sc['radius_miles']} miles of {sc['home_zip_used']}"
    msg += f" ({sc['home_place']})." if sc["home_place"] else "."
    if sc["sites_searched"] + sc["sites_to_approve"] < 5:
        msg += " Tap 🔎 Find sites so the Bid Scout looks for the bid sites in this area."
    return {"message": msg, "scout": sc}


def trades(db: str, **_) -> dict:
    """The business's trades and services (CRM Settings tab > Trades & services, 2026-12-09): the ones picked, the
    list to pick from, and the extra keywords. Everyone can look; owners and managers change them."""
    s = crm_bids.get_settings(db)
    picked = crm_bids.chosen_trades(s)
    return {"picked": picked, "keywords": s["keywords"], "max": crm_bids.MAX_TRADES,
            "choices": [{"name": n, "words": list(w)} for n, w, _ in crm_bids.TRADE_CATALOG],
            "own": [t for t in picked if t.lower() not in crm_bids._CATALOG]}


def trades_save(db: str, picked=None, keywords=None, **_) -> dict:
    """Owner / manager: save the trades and services (as many as you like, up to 25; your own allowed) and keywords.
    Open bids are scored again; the Bid Scout looks for sites and bids for each one."""
    changes = {}
    if picked is not None:
        changes["trades"] = ", ".join(picked) if isinstance(picked, (list, tuple)) else _s(picked)
    if keywords is not None:
        changes["keywords"] = _s(keywords)
    if not changes:
        raise crm_bids.CRMError("Nothing to change.")
    crm_bids.save_settings(db, **changes)
    out = trades(db)
    n = len(out["picked"])
    msg = (f"Saved {n} trade{'s' if n != 1 else ''} and services. The Bid Scout looks for bids for each one; open bids "
           "were scored again." if n else "No trades picked - the Bid Scout won't look for sites until you pick some.")
    return {"message": msg, **out}


def bid_site_login(db: str, source_id=0, **_) -> dict:
    """Owner / manager: a site's sign-in with the password and API key shown (for the 👁 Show button)."""
    return {"login": crm_bids.source_login(db, _int(source_id))}


def bid_site_login_save(db: str, source_id=0, login_user=None, password=None, api_key=None, login_note=None,
                        clear_password=False, clear_api_key=False, user="", **_) -> dict:
    """Owner / manager: save a site's user name, password, API key and note. Blank password / key = keep what's saved."""
    r = crm_bids.set_source_login(db, _int(source_id), login_user=login_user, password=password or None,
                                  api_key=api_key or None, login_note=login_note,
                                  clear_password=bool(clear_password), clear_api_key=bool(clear_api_key),
                                  actor=user or "owner")
    return {"message": f"Saved the account details for {r['name']} (the API key is kept encrypted).", "site": _site(r)}


def bid_site_signup(db: str, source_id=0, signed=True, days=None, **_) -> dict:
    """Owner / manager: I signed up (or renewed) for this site's bid alerts today; days = how long it lasts (0 = doesn't
    expire). signed=false clears it. (2026-12-12, David: some lists are only active for 90 days.)"""
    import crm_bid_mail
    on = str(signed).lower() not in ("false", "0", "no", "")
    si = crm_bid_mail.set_signup(db, _int(source_id), signed=on, days=days)
    r = crm_bids.get_source(db, _int(source_id))
    msg = (f"Marked as not signed up for {r['name']}." if not on else
           f"Signed up for {r['name']}'s bid alerts" + (f" - renew by {si['renew_by']} (Today will remind you)."
                                                       if si["renew_by"] else " (it doesn't expire)."))
    return {"message": msg, "site": _site(r, db)}


_AFTER_WORDS = {"read": "each alert is marked read once handled",
                "others": "alerts with a bid for you are flagged and left unread; the rest are marked read",
                "leave": "alerts are left unread"}


def bid_mailbox_test(db: str, **_) -> dict:
    """Owner / manager: 🔌 Test the saved bid email (2026-12-13: it is set up in AI-Prowler on the PC - Small Business
    tab > CRM settings > Scout bid email setup - not in the app). Opens the mailbox and counts the last 2 weeks'
    messages and those from your bid sites; reads and changes nothing."""
    import crm_bid_mail
    return crm_bid_mail.check_mailbox(db)


def bid_delete(db: str, bid_id=0, **_) -> dict:
    """Owner / manager: "Delete for good" under 🗑 Removed - by hand only (2026-12-15)."""
    import crm_bid_cleanup
    crm_bid_cleanup.delete_bid(db, _int(bid_id))
    return {"message": "Deleted for good."}


MANAGER_ACTIONS = MANAGER_ACTIONS | {"bid_delete", "bid_scout_save", "bid_scout_run", "bid_site_add", "bid_site_status",
                                     "bid_sites_find", "bid_area_save", "bid_site_login", "bid_site_login_save",
                                     "trades_save", "bid_site_signup",
                                     "bid_doc_add", "bid_doc_remove", "bid_docs_read", "bid_docs_fetch",
                                     "bid_mailbox_test"}
ACTIONS = {"bids": bids, "bid": bid, "bid_status": bid_status, "bid_delete": bid_delete, "bid_pursue": bid_pursue,
           "bid_package_start": bid_package_start, "bid_scout": bid_scout, "bid_scout_save": bid_scout_save,
           "bid_scout_run": bid_scout_run, "bid_sites": bid_sites, "bid_site_add": bid_site_add,
           "bid_site_status": bid_site_status, "bid_site_checked": bid_site_checked, "bid_sites_find": bid_sites_find,
           "bid_area_save": bid_area_save, "bid_site_login": bid_site_login, "bid_site_login_save": bid_site_login_save,
           "trades": trades, "trades_save": trades_save,
           "bid_site_signup": bid_site_signup, "bid_doc_add": bid_doc_add, "bid_doc_remove": bid_doc_remove,
           "bid_docs_read": bid_docs_read, "bid_docs_fetch": bid_docs_fetch,
           "bid_mailbox_test": bid_mailbox_test}
