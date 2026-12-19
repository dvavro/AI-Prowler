"""Reading a bid's own documents (crm_bid_docs, 2026-12-13, David: "if a match is high, the scout can read and download
the bid to get a better assessment"): 📎 Add the documents, the AI's reading put on the bid (requirements, official
dates, a new fit), the Bid Scout getting public documents itself for strong matches, and never going past a sign-in,
a human check or SAM.gov. No network, no AI: the web and the AI are faked."""

import base64
import datetime
import json
import os

import pytest

import crm_bid_docs
import crm_bid_scout
import crm_bids
import crm_pwa_api as api
import crm_pwa_bids
from compliance import ai, geo

from test_crm_pwa_bids import fake_fetch

TODAY = datetime.date.today()
SPECS = ("SECTION 1 - SCOPE OF WORK. The Contractor shall clean all exterior windows of City Hall, 4 floors, twice a year "
         "(spring and fall). Lifts and rope access by the contractor. Insurance: general liability $1,000,000. "
         "Bids are due at 2:00 PM on the due date in the Purchasing office. A non-mandatory pre-bid meeting is held on site.")
READING = {"summary": "Clean City Hall's outside windows twice a year.", "scope": "Exterior window cleaning, 4 floors.",
           "work_items": ["Exterior windows, 4 floors", "Spring and fall cleaning"], "trade_match": "strong",
           "trade_why": "exterior commercial window cleaning", "due_at": None, "prebid_at": None, "prebid_mandatory": False,
           "size_estimate": None, "requirements": [{"item": "General liability insurance $1,000,000", "kind": "insurance",
                                                    "amount": "1000000"}],
           "red_flags": [], "questions": ["Is a lift provided on site?"]}


def day(n):
    return (TODAY + datetime.timedelta(days=n)).isoformat()


@pytest.fixture
def db(db_path, monkeypatch, tmp_path):
    monkeypatch.setattr(geo, "FETCH", fake_fetch)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "agent.db"))
    monkeypatch.setattr(crm_bid_docs, "FETCH", lambda url: pytest.fail(f"no web read expected: {url}"))
    monkeypatch.setattr(crm_pwa_bids, "BACKGROUND", False)       # these tests read the outcome; see test_*_background
    crm_bids.save_settings(db_path, home_zip="32168", radius_miles="50", trades="window cleaning")
    return db_path


@pytest.fixture
def the_ai(monkeypatch):
    seen = []

    def ask(system, user, web):
        seen.append(user)
        return json.dumps(seen_answer[0]), {"input": 100, "output": 50}, "m"
    seen_answer = [dict(READING)]
    monkeypatch.setattr(ai, "ASK", ask)
    return {"prompts": seen, "answer": seen_answer}


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


def _bid(db, ref="ITB-1", url="https://deland.example/bids/ITB-1", **extra):
    raw = {"title": "City Hall window cleaning", "external_ref": ref, "agency": "City of DeLand", "url": url,
           "due_at": day(20), "site_zip": "32720", "scope": "Exterior window cleaning, twice a year", **extra}
    return crm_bids.save_bid(db, None, raw)["bid_id"]


# -- in the background (2026-12-18, David: a 5-minute read left the CRM app a white screen for everyone else) ---------

def test_reading_runs_in_the_background_and_others_keep_working(db, the_ai, monkeypatch):
    import threading
    import time
    monkeypatch.setattr(crm_pwa_bids, "BACKGROUND", True)
    go, started = threading.Event(), threading.Event()
    real = ai.ASK

    def slow_ask(system, user, web):                              # the AI takes "minutes"
        started.set()
        assert go.wait(20)
        return real(system, user, web)
    monkeypatch.setattr(ai, "ASK", slow_ask)
    bid_id = _bid(db)
    crm_bid_docs.add_document(db, bid_id, "ITB-1 Specifications.txt", SPECS.encode())
    t0 = time.time()
    out = call("bid_docs_read", bid_id=bid_id)["data"]
    assert time.time() - t0 < 5 and out["started"] and "in the background" in out["message"]
    assert started.wait(10)
    b = call("bid", bid_id=bid_id)["data"]["bid"]                   # another user, while it reads
    assert b["doc_working"] and b["doc_status"] == "working" and "keep working" in b["doc_note"]
    assert call("bids")["ok"]
    again = call("bid_docs_read", bid_id=bid_id)["data"]
    assert not again["started"] and "already being read" in again["message"]       # one job per bid
    go.set()
    crm_pwa_bids.wait_for_docs()
    b = call("bid", bid_id=bid_id)["data"]["bid"]
    assert not b["doc_working"] and b["doc_status"] == "read" and b["doc_review"]["summary"].startswith("Clean City Hall")


def test_a_job_stopped_by_a_restart_never_spins_forever(db):
    bid_id = _bid(db)
    crm_bid_docs._set_status(db, bid_id, crm_pwa_bids.WORKING, crm_pwa_bids.WORKING_WORDS["read"])   # no job alive
    b = call("bid", bid_id=bid_id)["data"]["bid"]
    assert not b["doc_working"] and b["doc_status"] == "error" and "restarted" in b["doc_note"]


def test_the_pwa_api_runs_tools_off_the_event_loop():
    """Both modes' /pwa-api run a plain tool on a worker thread (asyncio.to_thread), never on the event loop."""
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                            "ai_prowler_mcp.py"), encoding="utf-8").read()
    assert "_srv_pa_result = await _srv_pa_aio.to_thread(_srv_pa_fn, **_srv_pa_kw)" in src
    assert "_result = await _asyncio3.to_thread(_fn, **_args)" in src
    assert "_srv_pa_result = _srv_pa_fn(**_srv_pa_kw)" not in src and "                                _result = _fn(**_args)\n" not in src
    # 2026-12-18 (David: "check all the other apps for this same blocking"): the HR API, the public sign-up / request
    # forms and the photo uploads (both modes) also work off the event loop.
    assert "await _hrsrv_aio.to_thread(\n                        _hr_api_route," in src
    assert "await _hrsrv_aio.to_thread(\n                        _hr_handle_document_upload," in src
    assert "await _cs_aio.to_thread(_cs_page.handle_json, _body, _visitor)" in src
    assert "await _srv_p_aio.to_thread(_out_path4.write_bytes, _img_bytes4)" in src
    assert "await _p4_aio.to_thread(_out_path4.write_bytes, _img_bytes4)" in src
    assert "_out_path4.write_bytes(_img_bytes4)\n" not in src.replace("to_thread(_out_path4.write_bytes, _img_bytes4)", "")
    hooks = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "crm_webhooks.py"),
                 encoding="utf-8").read()
    assert "await asyncio.to_thread(process, db, provider, body)" in hooks


# -- 📎 Add the documents --------------------------------------------------------------------------------------------

def test_add_documents_and_the_ai_reading_goes_on_the_bid(db, the_ai):
    bid_id = _bid(db)
    before = crm_bids.get_bid(db, bid_id)
    assert before["fit_score"] >= 75 and before["doc_status"] is None
    the_ai["answer"][0] = {**READING, "due_at": day(25) + " 14:00", "prebid_at": day(5), "prebid_mandatory": False}
    data = base64.b64encode(SPECS.encode()).decode()
    out = call("bid_doc_add", bid_id=bid_id, name="ITB-1 Specifications.txt", data="data:text/plain;base64," + data)
    assert out["ok"], out
    msg, b = out["data"]["message"], out["data"]["bid"]
    assert "Read 1 document(s): strong match" in msg and "due date changed" in msg
    assert b["doc_status"] == "read" and [d["name"] for d in b["documents"]] == ["ITB-1 Specifications.txt"]
    assert b["doc_review"]["summary"].startswith("Clean City Hall") and b["doc_review"]["questions"]
    assert b["due_at"].startswith(day(25)) and b["prebid_at"] == day(5)            # the official solicitation wins
    assert any(r["item"].startswith("General liability") for r in b["requirements"])  # screened against credentials
    assert b["fit_reason"].startswith("documents read - strong match")
    assert "SCOPE OF WORK" in the_ai["prompts"][0] and "window cleaning" in the_ai["prompts"][0]   # the trades go along
    saved = crm_bid_docs.docs_dir(db, bid_id) / "ITB-1 Specifications.txt"
    assert saved.read_text() == SPECS
    # the bids list marks it, and the MCP bid card says what the documents said
    row = next(x for x in call("bids")["data"]["bids"] if x["bid_id"] == bid_id)
    assert row["doc_status"] == "read"
    import crm_leads_bids_tools as tools
    monkey_db = tools._db
    tools._db = lambda: db
    try:
        card = tools.crm_bids(bid_id=bid_id)
    finally:
        tools._db = monkey_db
    assert "Documents read (ITB-1 Specifications.txt): Clean City Hall" in card and "ask the buyer" in card


def test_not_your_work_and_red_flags_lower_the_fit(db, the_ai):
    bid_id = _bid(db)
    crm_bid_docs.add_document(db, bid_id, "specs.txt", SPECS.encode())
    the_ai["answer"][0] = {**READING, "trade_match": "none", "trade_why": "it is a roof replacement",
                           "red_flags": ["$50,000 performance bond", "prevailing wage"]}
    before = crm_bids.get_bid(db, bid_id)["fit_score"]
    out = crm_bid_docs.read_documents(db, bid_id)
    b = out["bid"]
    assert b["fit_score"] <= before - 40 and "none match" in b["fit_reason"] and "performance bond" in b["fit_reason"]
    assert "2 red flag(s)" in out["message"]


@pytest.mark.parametrize("name,data,why", [
    ("specs.exe", b"MZ....", "can't be read"),
    ("specs.txt", b"", "is empty"),
    ("short.txt", b"too short", "no text to read"),
    ("scan.pdf", b"%PDF-1.4 broken", "couldn't be opened"),
])
def test_files_that_cant_be_read_are_refused(db, name, data, why):
    bid_id = _bid(db)
    with pytest.raises(crm_bid_docs.DocError, match=why):
        crm_bid_docs.add_document(db, bid_id, name, data)
    assert crm_bid_docs.list_documents(db, bid_id) == []


def test_a_word_document_is_read(db):
    docx = pytest.importorskip("docx")
    d = docx.Document()
    d.add_paragraph(SPECS)
    t = d.add_table(rows=1, cols=2)
    t.rows[0].cells[0].text, t.rows[0].cells[1].text = "Bid bond", "5%"
    import io
    buf = io.BytesIO()
    d.save(buf)
    bid_id = _bid(db)
    out = crm_bid_docs.add_document(db, bid_id, "..\\..\\Bid Form.docx", buf.getvalue())
    assert out["name"] == "Bid Form.docx" and out["chars"] > 100                 # no folder tricks in the name
    assert "Bid bond | 5%" in crm_bid_docs.doc_text("Bid Form.docx", buf.getvalue())


def test_remove_and_staff_cannot_add(db, the_ai):
    bid_id = _bid(db)
    data = base64.b64encode(SPECS.encode()).decode()
    assert call("bid_doc_add", role="staff", bid_id=bid_id, name="s.txt", data=data)["ok"] is False   # owners / managers
    assert call("bid", role="staff", bid_id=bid_id)["ok"]                                            # staff can look
    out = call("bid_doc_add", bid_id=bid_id, name="s.txt", data=data, read=False)
    assert out["data"]["message"] == "Added s.txt." and the_ai["prompts"] == []
    doc_id = out["data"]["bid"]["documents"][0]["doc_id"]
    out = call("bid_doc_remove", bid_id=bid_id, doc_id=doc_id)
    assert out["ok"] and out["data"]["bid"]["documents"] == []
    assert not (crm_bid_docs.docs_dir(db, bid_id) / "s.txt").exists()
    assert "Add the bid's documents first" in call("bid_docs_read", bid_id=bid_id)["error"]


def test_added_document_is_kept_when_the_ai_cant_read_now(db, monkeypatch):
    monkeypatch.setattr(ai, "ready", lambda: (False, "no agent API key is saved"))
    bid_id = _bid(db)
    out = call("bid_doc_add", bid_id=bid_id, name="s.txt", data=base64.b64encode(SPECS.encode()).decode())
    assert out["ok"] and "Not read yet" in out["data"]["message"] and "API key" in out["data"]["message"]
    assert len(out["data"]["bid"]["documents"]) == 1


# -- the Bid Scout gets public documents itself ------------------------------------------------------------------

PAGE = ('<html><body><a href="/login">Sign in</a><h1>ITB-1 City Hall window cleaning</h1>'
        '<a href="/files/ITB-1%20Specifications.txt">Specifications</a> <a href="/files/map.png">Map</a>'
        '<a href="https://cdn.example/bid/ITB-1-addendum-1.txt">Addendum 1</a></body></html>')


def _web(pages):
    seen = []

    def fetch(url):
        seen.append(url)
        if url not in pages:
            return {"status": 404, "ctype": "", "data": b"", "url": url}
        p = pages[url]
        return {"status": p.get("status", 200), "ctype": p.get("ctype", "text/plain"), "data": p.get("data", b""),
                "url": p.get("url", url)}
    return fetch, seen


def test_scout_reads_public_documents_of_strong_matches(db, the_ai, monkeypatch):
    fetch, seen = _web({"https://deland.example/bids/ITB-1": {"ctype": "text/html", "data": PAGE.encode()},
                        "https://deland.example/files/ITB-1%20Specifications.txt": {"data": SPECS.encode()},
                        "https://cdn.example/bid/ITB-1-addendum-1.txt": {"data": (SPECS + " Addendum one.").encode()}})
    monkeypatch.setattr(crm_bid_docs, "FETCH", fetch)
    strong = _bid(db)
    weak = _bid(db, ref="ITB-2", url="https://deland.example/bids/ITB-2", title="Parking garage sweeping",
                scope="Sweep the garage")                                            # no trade words: low fit
    assert crm_bids.get_bid(db, weak)["fit_score"] < 75
    out = crm_bid_scout.search(db)
    assert "documents read for 1 strong match(es)" in out["note"], out
    b = crm_bids.get_bid(db, strong)
    assert b["doc_status"] == "read"
    names = sorted(d["name"] for d in crm_bid_docs.list_documents(db, strong))
    assert names == ["ITB-1 Specifications.txt", "ITB-1-addendum-1.txt"]               # the map image is skipped
    assert all(d["added_by"] == "bid_scout" for d in crm_bid_docs.list_documents(db, strong))
    assert crm_bids.get_bid(db, weak)["doc_status"] is None and not any("ITB-2" in u for u in seen)
    # a second run doesn't read them again
    seen.clear()
    crm_bid_scout.search(db)
    assert seen == [] and len(the_ai["prompts"]) == 1


def test_scout_reading_off_or_higher_bar(db, the_ai, monkeypatch):
    monkeypatch.setattr(crm_bid_docs, "FETCH", lambda url: pytest.fail("reading is off"))
    _bid(db)
    crm_bids.save_settings(db, doc_read_fit="off")
    assert "documents" not in crm_bid_scout.search(db)["note"]
    crm_bids.save_settings(db, doc_read_fit="95")
    crm_bid_scout.search(db)
    with pytest.raises(crm_bids.CRMError, match="1 to 100"):
        crm_bids.save_settings(db, doc_read_fit="150")
    r = call("bid_scout_save", doc_read_fit="80")
    assert r["ok"] and r["data"]["scout"]["doc_read_fit"] == "80"
    assert the_ai["prompts"] == []


@pytest.mark.parametrize("page,why", [
    ({"status": 403}, "HTTP 403"),
    ({"status": 429}, "HTTP 429"),
    ({"ctype": "text/html", "data": b"<html><title>Just a moment...</title>cf-challenge</html>"}, "CAPTCHA"),
    ({"ctype": "text/html", "data": b'<html><form>Vendor login <input type="password"></form></html>'}, "sign-in"),
    ({"ctype": "text/html", "data": b"<html>x</html>", "url": "https://deland.example/account/login?next=/bids"},
     "sign-in page"),
])
def test_never_past_a_sign_in_or_a_human_check(db, the_ai, monkeypatch, page, why):
    fetch, seen = _web({"https://deland.example/bids/ITB-1": page})
    monkeypatch.setattr(crm_bid_docs, "FETCH", fetch)
    bid_id = _bid(db)
    out = call("bid_docs_fetch", bid_id=bid_id)
    assert out["ok"] and why in out["data"]["message"] and "add them here" in out["data"]["message"]
    b = out["data"]["bid"]
    assert b["doc_status"] == "needs_you" and b["documents"] == [] and the_ai["prompts"] == []
    assert seen == ["https://deland.example/bids/ITB-1"]                               # one look, nothing more
    row = next(x for x in call("bids")["data"]["bids"] if x["bid_id"] == bid_id)
    assert row["doc_status"] == "needs_you"


def test_sam_gov_documents_are_never_downloaded(db, the_ai, monkeypatch):
    monkeypatch.setattr(crm_bid_docs, "FETCH", lambda url: pytest.fail("SAM.gov is read only through its API"))
    bid_id = _bid(db, url="https://sam.gov/opp/abc123/view")
    out = crm_bid_docs.fetch_documents(db, bid_id)
    assert out["status"] == "needs_you" and "SAM.gov" in out["note"]
    # a public page linking to a SAM.gov file: that link is skipped
    assert crm_bid_docs._doc_links("https://city.example/bid", '<a href="https://sam.gov/api/f/x.pdf">specs</a>') == []


def test_a_page_with_no_documents_and_a_direct_document_link(db, the_ai, monkeypatch):
    fetch, _ = _web({"https://deland.example/bids/ITB-1": {"ctype": "text/html", "data": b"<html><p>See the clerk.</p></html>"},
                     "https://deland.example/ITB-3.txt": {"data": SPECS.encode()}})
    monkeypatch.setattr(crm_bid_docs, "FETCH", fetch)
    a = _bid(db)
    out = call("bid_docs_fetch", bid_id=a)
    assert out["data"]["bid"]["doc_status"] == "no_docs" and "links to no documents" in out["data"]["message"]
    b = _bid(db, ref="ITB-3", url="https://deland.example/ITB-3.txt")                # the link is the document
    out = call("bid_docs_fetch", bid_id=b)
    assert out["ok"] and out["data"]["message"].startswith("Got 1 document(s). Read 1 document(s)")
    assert out["data"]["bid"]["doc_status"] == "read"


def test_schema_has_the_documents_table(db):
    import crm_schema
    assert crm_schema.CRM_SCHEMA_VERSION >= 12 and "crm_bid_docs" in crm_schema.CRM_TABLES
    from crm_db import reading
    with reading(db) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(crm_bids)")}
    assert {"doc_status", "doc_note", "doc_review", "doc_read_at"} <= cols
    assert os.path.basename(str(crm_bid_docs.docs_dir(db, 7))) == "7"
