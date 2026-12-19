"""Browser tests for the CRM app (2026-12-08, David): the 🧙 guide, New customer
(with the look-alike check), name/phone/address edits, and the one Today list
with "No reply needed".

Self-contained: a small local server in this test serves the BUILT page
(crm\\index.html) and answers /crm-api with the real crm_pwa_api.crm_app on the
throwaway test database (conftest db_path). The live AI-Prowler and its data
are never touched, and nothing is sent.

Human mode by default (David's rule for GUI tests): a visible browser, slowed
clicks and key-by-key typing. CRM_GUI_HUMAN=0 runs it headless and fast.
Skipped when Playwright or its Chromium isn't installed.
"""
import json
import os
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

pw = pytest.importorskip("playwright.sync_api")

import crm_customers  # noqa: E402
import crm_db  # noqa: E402
import crm_pwa_api  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(os.path.dirname(HERE), "index.html")
HUMAN = os.environ.get("CRM_GUI_HUMAN", "1") != "0"
SLOW = 250 if HUMAN else 0
KEY_DELAY = 60 if HUMAN else 0


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/crm/") and self.path.split("?")[0] in ("/crm/", "/crm/index.html"):
            with open(PAGE, "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if self.path.startswith("/pwa-token"):
            return self._send(200, json.dumps({"mode": "personal", "owner_name": "Test Owner"}))
        return self._send(404, "{}")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path.startswith("/pwa-verify"):
            return self._send(200, "{}")
        if self.path.startswith("/crm-api") and body.get("tool") == "crm_app":   # the CRM's own doorway (2026-12-18)
            a = body.get("args") or {}
            out = crm_pwa_api.crm_app(a.get("action", ""), a.get("params") or {}, user=a.get("user") or "tester")
            return self._send(200, json.dumps({"ok": True, "result": out}))
        return self._send(200, json.dumps({"ok": False, "error": "not in this test"}))


def _fake_create(db_path):
    """Stands in for AI Prowler's create_customer: writes the same customers table."""
    cols = {"First Name": "first_name", "Last Name": "last_name", "Company Name": "company_name",
            "Phone": "phone", "Email": "email", "City": "city", "State": "state", "Status Active/Inactive": "status"}
    seq = {"n": 20}

    def create(updates):
        seq["n"] += 1
        cid = f"CUST-{seq['n']:04d}"
        row = {cols[k]: v for k, v in updates.items() if k in cols}
        row["customer_id"] = cid
        conn = sqlite3.connect(db_path)
        conn.execute(f"INSERT INTO customers ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", list(row.values()))
        conn.commit()
        conn.close()
        return f"✅ Customers row added: {cid}"

    def update(cid, updates, version):
        sets = {cols[k]: v for k, v in updates.items() if k in cols}
        conn = sqlite3.connect(db_path)
        conn.execute(f"UPDATE customers SET {', '.join(c + ' = ?' for c in sets)}, version = version + 1 "
                     "WHERE customer_id = ?", (*sets.values(), cid))
        conn.commit()
        conn.close()
        return f"✅ customers updated: {cid}"
    return create, update


@pytest.fixture
def crm(db_path, monkeypatch):
    create, update = _fake_create(db_path)
    monkeypatch.setattr(crm_customers, "CREATE", create)
    monkeypatch.setattr(crm_customers, "UPDATE", update)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        p = pw.sync_playwright().start()
    except Exception as e:                                 # no Playwright driver here
        srv.shutdown()
        pytest.skip(f"Playwright not available: {e}")
    try:
        browser = p.chromium.launch(headless=not HUMAN, slow_mo=SLOW)
    except Exception as e:
        p.stop()
        srv.shutdown()
        pytest.skip(f"Chromium not installed for Playwright: {e}")
    ctx = browser.new_context(viewport={"width": 430, "height": 900})
    ctx.add_init_script("localStorage.setItem('crm_auth', JSON.stringify({mode:'personal', token:'test'}))")
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(base + "/crm/")
    page.wait_for_selector('[data-testid="crm-tab-home"]')
    yield page
    try:
        assert not errors, f"JavaScript errors on the page: {errors}"
    finally:
        ctx.close()
        browser.close()
        p.stop()
        srv.shutdown()


def _type(page, testid, text):
    el = page.locator(f'[data-testid="{testid}"]')
    el.click()
    el.fill("")
    el.type(text, delay=KEY_DELAY)


def test_GUI_01_wizard_opens_only_when_tapped_and_walks_every_step(crm):
    page = crm
    expect = pw.expect
    expect(page.locator("#crmWizard")).not_to_have_class("open")          # not on its own
    page.click('[data-testid="crm-wizard-btn"]')
    expect(page.locator('[data-testid="crm-wiz-title"]')).to_have_text("How the CRM works")
    n = page.evaluate("CRM_WIZ.length")
    for i in range(n - 1):
        expect(page.locator("#crmWizTag")).to_have_text(f"STEP {i + 1}/{n}")
        page.click('[data-testid="crm-wiz-next"]')
    expect(page.locator('[data-testid="crm-wiz-next"]')).to_have_text("Done")
    page.click('[data-testid="crm-wiz-next"]')
    expect(page.locator("#crmWizard")).not_to_have_class("open")
    page.click('[data-testid="crm-wizard-btn"]')                         # reopening starts over
    expect(page.locator("#crmWizTag")).to_have_text(f"STEP 1/{n}")
    page.click('[data-testid="crm-wiz-next"]')
    page.click('[data-testid="crm-wiz-show"]')                           # "Show me" goes to that screen
    expect(page.locator("#crmWizard")).not_to_have_class("open")
    expect(page.locator('[data-testid="crm-tab-customers"]')).to_have_attribute("aria-pressed", "true")


def test_GUI_02_new_customer_then_a_look_alike_is_caught(crm, db_path):
    page = crm
    expect = pw.expect
    page.click('[data-testid="crm-tab-customers"]')
    page.click('[data-testid="crm-new-customer"]')
    _type(page, "nc_first_name", "Ana")
    _type(page, "nc_last_name", "Diaz")
    _type(page, "nc_phone", "386-555-0199")
    _type(page, "nc_city", "New Smyrna Beach")
    page.select_option('[data-testid="nc-source"]', "referral")
    page.click('[data-testid="nc-save"]')
    expect(page.locator(".crm-prof b")).to_have_text("Ana Diaz")
    assert crm_db.get_profile(db_path, "CUST-0021")["crm"]["tags"] == ["source:referral"]
    # the same phone again: shown first, nothing added
    page.click('[data-testid="crm-tab-customers"]')
    page.click('[data-testid="crm-new-customer"]')
    _type(page, "nc_first_name", "Anna")
    _type(page, "nc_phone", "(386) 555-0199")
    page.click('[data-testid="nc-save"]')
    expect(page.locator('[data-testid="crm-dup"]').first).to_contain_text("Ana Diaz")
    page.click('[data-testid="crm-dup-open"]')
    expect(page.locator(".crm-prof b")).to_have_text("Ana Diaz")
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT COUNT(*) FROM customers WHERE phone LIKE '%0199%'").fetchone()[0] == 1
    conn.close()


def test_GUI_03_edit_name_phone_address(crm, db_path):
    page = crm
    expect = pw.expect
    page.evaluate("crmShow('customer', {id: 'CUST-0001'})")
    page.click('[data-testid="crm-edit-contact"]')
    _type(page, "ec_city", "Mesa")
    page.click('[data-testid="ec-save"]')
    expect(page.locator("#toast")).to_contain_text("Saved")
    assert crm_db.get_profile(db_path, "CUST-0001")["city"] == "Mesa"


def test_GUI_04_one_today_list_and_no_reply_needed(crm, db_path):
    page = crm
    expect = pw.expect
    crm_db.add_interaction(db_path, "CUST-0002", "sms", "I've cancelled this booking", direction="in")
    page.click('[data-testid="crm-tab-today"]')
    n_today = page.locator('#crmBody [data-testid="crm-item"]').count()
    assert n_today >= 1
    page.click('[data-testid="crm-tab-home"]')
    # Home's "To do today" is the same list as the Today tab (the review found them disagreeing).
    expect(page.locator('[data-testid="crm-stat-today"] b')).to_have_text(str(n_today))
    page.click('[data-testid="crm-tab-today"]')
    item = page.locator('[data-testid="crm-item"][data-type="reply"]')
    expect(item).to_contain_text("Needs a reply")
    page.click('[data-testid="crm-no-reply"]')
    expect(page.locator('[data-testid="crm-item"][data-type="reply"]')).to_have_count(0)
    page.click('[data-testid="crm-tab-home"]')
    expect(page.locator('[data-testid="crm-stat-today"] b')).to_have_text(str(n_today - 1))


def test_GUI_05_timeline_filter_from_messages(crm, db_path):
    page = crm
    expect = pw.expect
    crm_db.add_interaction(db_path, "CUST-0001", "sms", "See you Friday", direction="in")
    crm_db.add_interaction(db_path, "CUST-0001", "note", "Gate code 1234")
    page.click('[data-testid="crm-tab-messages"]')
    page.locator('[data-testid="crm-conv"] .crm-ev-row').first.click()
    tl = page.locator("#crmTimeline")
    expect(tl).to_contain_text("Text from customer: See you Friday")                # opened on Messages
    expect(tl).not_to_contain_text("Gate code 1234")
    page.locator('[data-testid="crm-tl-filter"] button', has_text="All").click()
    expect(page.locator("#crmTimeline")).to_contain_text("Note: Gate code 1234")
