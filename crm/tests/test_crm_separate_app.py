"""The CRM is its own app (2026-12-18, David: "I want the CRM app to be a separate app ... it should still work as
intended [without the Jobs app] ... You can remove the CRM tab in the jobs app").

- The Jobs app has no CRM tab, screen or code; the CRM page is built only from files in crm\\.
- The CRM app signs in with /crm-login, keeps its own saved sign-in (crm_auth) and calls /crm-api, which follow the
  CRM's switch - not the Jobs app's - in both modes.
- With the Jobs app never used, the CRM makes AI-Prowler's customer list itself (test_crm_schema).
"""
import os

import build_crm_app
import crm_gui_links

HERE = os.path.dirname(os.path.abspath(__file__))
CRM = os.path.dirname(HERE)
APP = os.path.dirname(CRM)


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


def test_the_jobs_app_has_no_crm():
    jobs = read(APP, "jobs", "index.html")
    for name in ("navCRM", "nav-crm", "screen-crm", "crmInit", "crmLoad", "crmApi", "crm_app", "_crgBids",
                 build_crm_app.CRM_START):
        assert name not in jobs, name
    assert "showScreen('crm'" not in jobs


def test_the_crm_page_is_built_only_from_the_crm_folder():
    assert read(CRM, "index.html") == build_crm_app.build(), "run crm\\build_crm_app.py"
    src = read(CRM, "build_crm_app.py")
    assert "jobs" not in src.split('"""', 2)[2].lower()            # no code path reads the Jobs app
    for f in (build_crm_app.SHELL, build_crm_app.CSS, build_crm_app.BADGE, build_crm_app.SCREENS):
        assert os.path.dirname(f) == CRM and os.path.isfile(f), f


def test_the_crm_app_has_its_own_sign_in_and_doorway():
    shell = read(CRM, "crm_app_shell.html")
    assert "const MCP_URL = window.location.origin + '/crm-api';" in shell
    assert "'/crm-login'" in shell and "'/crm-logout'" in shell and "/pwa-api" not in shell
    assert "'ap_auth'" not in shell                                       # signing out leaves the Jobs app signed in
    assert shell.count("localStorage.getItem('crm_auth')") == 1 and shell.count("localStorage.setItem('crm_auth'") == 2
    assert "Jobs app" not in shell.split("-->", 1)[1]                     # no "use the Jobs app" wording on screen
    page = read(CRM, "index.html")
    assert "'/crm-api'" in page and "'/pwa-api'" not in page


def test_the_server_answers_crm_on_its_own_switch():
    src = read(APP, "ai_prowler_mcp.py")
    # server mode: sign-in and API
    assert 'if path in ("/pwa-login", "/crm-login") and method == "POST":' in src
    assert ('if path == "/crm-login":\n                    if _crm_turned_off():\n'
            '                        await _send_json(send, 403, {"ok": False, "error": _CRM_OFF_MESSAGE})') in src
    assert 'if path in ("/pwa-api", "/crm-api") and method == "POST":' in src
    assert "_srv_pa_off = _CRM_OFF_MESSAGE if _crm_turned_off() else None" in src
    assert "_srv_pa_ok_tool = _srv_pa_tool in _CRM_PWA_TOOLS" in src           # /crm-api answers crm_app only
    assert 'if path in ("/pwa-logout", "/crm-logout") and method == "POST":' in src
    # PC (personal) mode
    assert 'if path in ("/pwa-api", "/crm-api"):' in src
    assert "_pa_off = _CRM_OFF_MESSAGE if _crm_turned_off() else None" in src
    assert "_pa_ok_tool = _tool in _CRM_PWA_TOOLS" in src
    assert '_note_app_seen("crm_app" if _pa_is_crm else "jobs_app", scope)' in src


def test_the_estimator_and_the_crm_are_separate():
    """2026-12-18 (David: "make sure the estimate app and the CRM app is separate"): neither app's code is inside the
    other; the CRM only hands a bid over (Go after it / Start bid package) and opens the Estimator in its own tab."""
    import glob
    for path in glob.glob(os.path.join(APP, "estimator", "**", "*.*"), recursive=True):
        if path.endswith((".py", ".html", ".js")) and ".bak" not in path:
            text = read(path)
            for name in ("import crm", "from crm", "crm_app", "crmApi", "/crm-api", "/crm/"):
                assert name not in text, (path, name)
    screens = read(CRM, "crm_screens.html")
    assert "await fetch('/estimator-api/health'" in screens            # Start an estimate checks the Estimator is on
    assert "estimator/" not in read(CRM, "crm_app_shell.html")


def test_go_after_it_with_the_estimator_switched_off(db_path, monkeypatch):
    """With the Estimator off the CRM never starts work inside it: Go after it still makes the lead and the deal and
    says why there's no estimate; Start bid package says so."""
    import crm_bids
    from compliance import geo
    from test_crm_pwa_bids import fake_fetch
    monkeypatch.setattr(geo, "FETCH", fake_fetch)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    monkeypatch.setattr(crm_bids, "estimator_on", lambda: False)
    called = []
    monkeypatch.setattr(crm_bids, "ESTIMATOR_START", None)
    monkeypatch.setattr(crm_bids, "ESTIMATOR_PACKAGE", None)
    import estimator.mcp_tools as emt                                  # must never be reached
    monkeypatch.setattr(emt, "est_tools", type("T", (), {"__getattr__": lambda s, n: called.append(n)})(),
                        raising=False)
    crm_bids.save_settings(db_path, home_zip="32168", radius_miles="50", trades="window cleaning")
    bid = crm_bids.save_bid(db_path, None, {"title": "City Hall window cleaning", "external_ref": "ITB-9",
                                            "agency": "City of DeLand", "due_at": "2099-01-20", "site_zip": "32720"})["bid_id"]
    out = crm_bids.pursue(db_path, bid, confirm=True)
    assert out["lead_id"] and out["deal_id"] and not out["estimate_id"] and not out["package_id"]
    assert "Estimator is turned off" in out["say"] and called == []
    assert crm_bids.get_bid(db_path, bid)["status"] == "pursuing"
    import pytest
    with pytest.raises(crm_bids.CRMError, match="Estimator is turned off"):
        crm_bids.start_package(db_path, bid)
    assert called == []


def test_the_pc_section_no_longer_asks_for_the_jobs_app(monkeypatch):
    monkeypatch.setattr(crm_gui_links, "crm_url", lambda cfg=None: "https://x.example/crm/")
    assert crm_gui_links.notes() == []
    assert not hasattr(crm_gui_links, "jobs_app_on")
