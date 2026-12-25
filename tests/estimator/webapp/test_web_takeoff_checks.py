"""The check section of the takeoff report, and marking a check OK (2026-12-24, David: "we need check section to the report and a way to waive them ok if
its not an issue")."""
import json

import pytest

from estimator.context import personal_context
from estimator.drawing_model import store
from estimator.estimating import service
from estimator.takeoff import measurements as ms, takeoff_checks as tc, takeoff_report as tr

API = "/estimator-api"
CTX = personal_context()
LINE_D = "⚠ Line D adds up to 708 ft but its stations say 743.42: please check it on the drawing. No label was read for D-P2: it may be on the drawing without one"


@pytest.fixture
def job(db, tmp_path):
    from pypdf import PdfWriter
    est = service.create_estimate(db, CTX, "School drainage")["id"]
    ids = {}
    for no, title in (("73", "STORM SEWER PROFILE - LINE D"), ("74", "STORM SEWER PROFILE - LINE D"), ("76", "WATER PLAN 3 OF 6"), ("77", "WATER PLAN 4 OF 6")):
        w = PdfWriter()
        w.add_blank_page(width=100 + len(ids), height=100)
        w.write(str(tmp_path / f"{no}.pdf"))
        ps = store.upload(db, CTX, est, str(tmp_path / f"{no}.pdf"), confirm=True)["plan_set_id"]
        store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": no, "title": title, "discipline": "civil", "units": "paper_in", "width": 36, "height": 24, "viewports": [{"key": "p"}],
                                                     "objects": []}]}, "fake")
        ids[no] = db.execute("SELECT id FROM sheets WHERE plan_set_id = ?", (ps,)).fetchone()[0]

    def add(no, label, feeds, qty, how, unit="lf", kind="length"):
        mid = ms.manual(db, CTX, est, "civil", feeds=feeds, qty=str(qty), unit=unit, kind=kind, label=label, confirm=True)["measurement"]["id"]
        db.execute("UPDATE measurements SET sheet_id = ?, calc_json = ? WHERE id = ?", (ids[no], json.dumps({"how": how}), mid))
        return mid
    a = add("73", "Line D: 30 in HDPE storm drain", "storm_30_pl_lf", 198, "198 ft, as written on sheet 73. " + LINE_D)
    b = add("74", "Line D: 18 in HDPE storm drain", "storm_18_pl_lf", 230, "43 (?) + 187 ft. " + LINE_D + ". ⚠ (?) wasn't read for sure: please look at it")
    ms.confirm_measurements(db, CTX, [a, b], confirm=True)
    add("76", "Tie-ins to existing", "tie_ins", 3, "3 x connect to existing", unit="ea", kind="count")          # waiting
    db.commit()
    return est


def texts(cs):
    return [tc.line(c) for c in cs]


def test_what_there_is_to_check(db, job):
    got = tc.checks(db, CTX, job)
    said = texts(got["open"])
    assert "Water plan: 1-2, 5-6 of 6 are missing, so its quantities are most likely too low" in said
    assert any(t.startswith("Sheet 73, 74: Line D adds up to 708 ft") for t in said) and sum("Line D adds up" in t for t in said) == 1        # said once for the whole line
    assert any(t.startswith("Sheet 74: Line D: 18 in HDPE storm drain: (?) wasn't read for sure") for t in said)
    assert any("aren't approved yet" in t for t in said) and any("Not here: 75. Check that nothing on it" in t for t in said)
    assert not tc.checks(db, CTX, service.create_estimate(db, CTX, "Empty")["id"])["open"]


def test_an_ok_stays_until_the_check_says_something_else(db, job):
    k = next(c["key"] for c in tc.checks(db, CTX, job)["open"] if "Line D adds up" in c["text"])
    got = tc.waive(db, CTX, job, [k], "36 ft of 30 in added by hand")
    assert k not in [c["key"] for c in got["open"]] and got["passed"][0]["reason"] == "36 ft of 30 in added by hand"
    db.execute("UPDATE measurements SET calc_json = calc_json || ' '")                                         # read again, the same found
    assert [c["key"] for c in tc.checks(db, CTX, job)["passed"]] == [k]
    db.execute("UPDATE measurements SET calc_json = replace(calc_json, '708', '690')")                         # now it says something else
    got = tc.checks(db, CTX, job)
    assert not got["passed"] and any("690 ft" in c["text"] for c in got["open"])
    db.execute("UPDATE measurements SET calc_json = replace(calc_json, '690', '708')")
    assert len(tc.unwaive(db, CTX, job, k)["passed"]) == 0
    assert [r[0] for r in db.execute("SELECT action FROM estimate_events WHERE action LIKE 'takeoff_check%' ORDER BY id")] == ["takeoff_check_ok", "takeoff_check_reopened"]


def test_on_the_report(db, job):
    k = next(c["key"] for c in tc.checks(db, CTX, job)["open"] if "Water plan" in c["text"])
    tc.waive(db, CTX, job, [k], "Storm only")
    data = {**tr.gather(db, CTX, job), "checks": tc.printed(tc.checks(db, CTX, job))}
    page = tr.report_html(data, "s", snapshots=False)
    assert page.index("Check before you rely on this") < page.index("Totals (approved") and "Looked at, and OK" in page and "Storm only" in page
    assert "sample" not in page.split("Totals (approved")[0]                                                   # the company's own prices aren't printed
    assert "Check before you rely on this" not in tr.report_html({**data, "checks": None}, "s", snapshots=False)
    assert tr.export(db, CTX, job, "xlsx")["ok"] and tr.export(db, CTX, job, "html", include_checks=False)["ok"]


def test_the_api(call, db, job, session_for):
    r = call("GET", f"{API}/reports/takeoff/{job}/checks").json()
    k = r["open"][0]["key"]
    assert r["can_ok"] and r["groups"][0]["id"] == "sheets"
    r = call("POST", f"{API}/reports/takeoff/{job}/checks/ok", {"keys": [k], "reason": "not our work"}).json()
    assert r["ok"] is True and r["passed"][0]["key"] == k
    assert call("POST", f"{API}/reports/takeoff/{job}/checks/ok", {"keys": ["nope"]}).status == 400
    assert call("POST", f"{API}/reports/takeoff/{job}/checks/undo", {"key": k}).json()["passed"] == []
    assert call("POST", f"{API}/reports/takeoff/{job}/checks/ok", {"keys": [k]}, headers=session_for("field")).status == 403
    service.set_status(db, CTX, job, service.get_estimate(db, CTX, job)["rev"], "archived")                    # it's about the report, so it works whatever the estimate's status
    assert call("POST", f"{API}/reports/takeoff/{job}/checks/ok", {"keys": [k]}).status == 200


def test_an_estimate_behind_the_approved_quantities_is_said_so(call, db):
    """2026-12-24: this case gave an error page instead of the list."""
    from estimator.modules import get_registry
    from estimator.estimating import quick
    est = service.create_estimate(db, CTX, "Shed slab")
    quick.answer(db, CTX, est["id"], "concrete", {"area_sqft": 400, "thickness_in": 4}, est["rev"], get_registry())
    mid = ms.manual(db, CTX, est["id"], "concrete", feeds="area_sqft", qty="450", unit="sqft", kind="area", label="Slab", confirm=True)["measurement"]["id"]
    ms.confirm_measurements(db, CTX, [mid], confirm=True)
    db.commit()
    r = call("GET", f"{API}/reports/takeoff/{est['id']}/checks")
    assert r.status == 200
    mine = [c for c in r.json()["open"] if "doesn't use the latest approved quantities" in c["text"]]
    assert len(mine) == 1 and mine[0]["group"] == "inside"
    assert not any("latest approved" in tc.line(c) for c in tc.printed(tc.checks(db, CTX, est["id"]))["open"])
