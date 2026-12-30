"""A company server started again (as after an update): Lexi is still signed in and stays on top of the HR app and the Estimator (2026-12-29)."""
import json
import os
import subprocess
import sys
import time

import pytest

from conftest import SRC, TOKEN_OF, _start, _stop, http
from test_lexi_every_page_e2e import _home
from test_lexi_stays_in_estimator_e2e import IPHONE, WATCH

pytestmark = pytest.mark.e2e


def _start_again(s, env):
    _stop(s)
    port = s.base.rsplit(":", 1)[1]
    s.proc = subprocess.Popen([sys.executable, str(SRC / "ai_prowler_mcp.py"), "--transport", "http", "--port", port, "--public-base", s.base], cwd=str(SRC),
                              env=dict(os.environ, AIPROWLER_TEST_STATE_DIR=str(s.state), DESK_E2E_OUTBOX=str(s.outbox), PYTHONIOENCODING="utf-8",
                                       CRM_DB_PATH=str(s.state / "jobs_database" / "ai_prowler_jobs.db"), **env),
                              stdout=open(s.state / "server2.log", "w", encoding="utf-8"), stderr=subprocess.STDOUT)
    for _ in range(90):
        if http("GET", s.base + "/health", timeout=3)[0] == 200:
            return
        time.sleep(1)
    raise AssertionError((s.state / "server2.log").read_text(encoding="utf-8", errors="replace")[-3000:])


def _lexi(s, name):
    st, d = http("POST", s.base + "/lexi-login", {"name": name, "token": TOKEN_OF[name]})
    assert st == 200
    return d["access_token"]


def _asks(s, tok):
    return http("POST", s.base + "/lexi-api/session", {"device_class": "phone"}, token=tok)


def test_after_a_restart(tmp_path_factory, browser):
    env = _home(tmp_path_factory, "lexi_again")
    s = _start("business", tmp_path_factory, also_on=("crm", "job_tracker", "hr"), extra_env=env)
    try:
        olive, cris, out, dee = _lexi(s, "Olive Owner"), _lexi(s, "Cris Crew"), _lexi(s, "Olive Owner"), _lexi(s, "Dee Crew")
        assert http("POST", s.base + "/lexi-logout", token=out)[0] == 200
        users = json.loads((s.state / "users.json").read_text(encoding="utf-8"))
        users["users"]["another-password-for-dee"] = users["users"].pop(TOKEN_OF["Dee Crew"])
        (s.state / "users.json").write_text(json.dumps(users), encoding="utf-8")
        _start_again(s, env)
        assert _asks(s, olive)[0] == 200 and _asks(s, cris)[0] == 200                        # still signed in, each as themselves
        assert _asks(s, out)[0] == 401 and _asks(s, dee)[0] == 401 and _asks(s, "made-up")[0] == 401          # signed out, password changed, never was
        who = http("GET", s.base + "/estimator-api/me", token=olive)
        assert who[0] == 200 and "Olive Owner" in json.dumps(who[1])
        ctx = browser.new_context(user_agent=IPHONE, has_touch=True, viewport={"width": 390, "height": 844})
        ctx.add_init_script("window.__icon = true;" + WATCH + f"""
          localStorage.setItem('hr_portal_session', JSON.stringify({{session: {{employee_id: 'EMP-1', name: 'x', email: 'aiprowler:cris-crew', sig: 's'}}}}));
          localStorage.setItem('hr_portal_lexi', {json.dumps(cris)});""")
        page = ctx.new_page()
        page.goto(s.base + "/hr_portal/")                                                   # from its own icon: Lexi's app was never opened there
        page.wait_for_timeout(8000)
        seen = [x[1] for x in page.evaluate("() => __seen")]
        assert seen[-1].startswith("lexi") and seen.count("none") <= 1, seen
        ctx.close()
    finally:
        _stop(s)
