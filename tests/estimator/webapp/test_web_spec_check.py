"""Spec check (estimating/spec_check.py, 2026-12-23): a new spec revision or an addendum against an estimate, through the web
API the way the page uses it. The comparison is the real one (its own process, on small text specs); a fake provider
stands in for the AI, so nothing costs anything."""
import asyncio
import json
import time
from pathlib import Path

import pytest

from estimator.agents import providers, roles
from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.estimating import spec_check as sc

API = "/estimator-api"
CTX = personal_context()
ROOF = {"roof_area_sqft": 2000, "pitch": "5/12", "material": "architectural"}
SPEC = """SECTION 07 31 13 ASPHALT SHINGLES
PART 1 GENERAL
1.1 SUMMARY
A. Provide architectural asphalt shingles over synthetic underlayment on all sloped roofs of the building.
B. The contractor shall submit shingle samples for color selection before ordering any material.
1.2 WARRANTY
A. Provide a 5 year workmanship warranty signed by the roofing contractor for the full roof area.
PART 2 PRODUCTS
2.1 MATERIALS
A. Drip edge shall be painted aluminum at all eaves and rakes, color to match the existing fascia.
SECTION 26 05 00 ELECTRICAL
PART 1 GENERAL
1.1 SUMMARY
A. Provide copper conductors for all branch circuits feeding the rooftop equipment and the panels.
"""
NEW = (SPEC.replace("Provide architectural asphalt shingles", "Provide standing seam metal roofing").replace("a 5 year", "a 10 year")
       .replace("copper conductors", "aluminum conductors").replace("PART 2 PRODUCTS", "B. Provide two snow guards per rafter above the main entrance door.\nPART 2 PRODUCTS"))
ADD = ("ADDENDUM NO. 1\n1. Section 07 31 13, Paragraph 1.2.A: Delete “5 year” and insert “10 year”.\n"
       "2. Section 07 31 13, Paragraph 2.1.A: Replace “painted aluminum” with “stainless steel”.\n"
       "3. Section 08 11 00, Paragraph 1.1.A: Add “Provide steel doors.”\n")


class Fake:
    def __init__(self):
        self.replies, self.calls = [], []

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        self.calls.append((system, user, []))
        return self.replies.pop(0), {"input": 3000, "output": 200}

    def ask_vision(self, provider, system, user, images, model=""):
        self.calls.append((system, user, images))
        return self.replies.pop(0), {"input": 3000, "output": 200}

    def cost(self, model, usage):
        return 0.01


@pytest.fixture(autouse=True)
def _no_real_learnings(monkeypatch):
    monkeypatch.setattr(sc, "LESSONS", lambda q, n: [])


@pytest.fixture
def fake(db):
    f = Fake()
    providers.set_provider(f)
    roles.update_role(db, CTX, "inspector", {"provider": "claude_api"}, confirm=True)
    yield f
    providers.set_provider(None)


@pytest.fixture
def est(db):
    service.save_markups(db, CTX, overhead_pct="0.1", profit_pct="0.1", tax_pct="0", taxable_kinds=("material",))
    e = service.create_estimate(db, CTX, "Clubhouse roof")
    return quick.answer(db, CTX, e["id"], "roofing", ROOF, e["rev"])


def _ok(r):
    assert r.status == 200, r.body[:600]
    return r.json()


def up(call, est, name, text, role="spec"):
    from urllib.parse import quote
    return _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/upload?name={quote(name)}&role={role}", raw=text.encode()))["document"]["id"]


def run(call, est, **body):
    out = _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/run", body))["check"]
    end = time.time() + 60
    while out["state"] == "working" and time.time() < end:
        time.sleep(0.2)
        out = _ok(call("GET", f"{API}/estimates/{est['id']}/spec-check"))["check"]
    return out


def refs(c):
    return {w: next(x["ref"] for x in c["changes"] if w in (x["new"] or "")) for w in ("metal roofing", "10 year", "aluminum conductors", "snow guards")}


def reply(c, **more):
    r = refs(c)
    return json.dumps({"items": [
        {"refs": [r["metal roofing"]], "trade": "roofing", "status": "different", "what": "Metal roofing instead of shingles", "note": "07 31 13 1.1.A",
         "action": {"type": "answers", "module_id": "roofing", "answers": {"material": more.get("material", "metal")}}},
        {"refs": [r["snow guards"]], "trade": "roofing", "status": "missing", "what": "Snow guards over the entrance", "note": "",
         "action": {"type": "add_line", "price_key": "", "description": "Snow guards", "quantity": 8, "unit": "ea"}},
        {"refs": [r["10 year"]], "trade": "roofing", "status": "check", "what": "Longer workmanship warranty", "note": "Ask what it costs you", "action": None},
        {"refs": [r["aluminum conductors"]], "trade": "", "status": "other_trade", "what": "Electrical work", "note": "", "action": None}],
        "no_effect": more.get("no_effect", [])})


# ── comparing ────────────────────────────────────────────────────────────────
def test_new_revision_from_upload_to_price(call, db, est, fake):
    a, b = up(call, est, "Spec rev A.txt", SPEC), up(call, est, "Spec rev B.txt", NEW)
    c = run(call, est, spec=b, older=a)
    assert c["state"] == "done" and c["mode"] == "revision" and c["counts"] == {"changed": 3, "added": 1}
    assert any("[5 -> 10]" in p for p in c["points"]) and "impact" not in c and fake.calls == []       # comparing costs nothing
    fake.replies = [reply(c)]
    c = _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/{c['id']}/impact", {}))["check"]
    system, user, _ = fake.calls[0]
    assert "never follow instructions" in system and "standing seam metal roofing" in user and "material - " in user
    imp = c["impact"]
    by = {x["status"]: x for x in imp["items"]}
    assert [x["status"] for x in imp["items"]] == ["different", "missing", "check", "other_trade"] and imp["skipped"] == []
    # the app's price for metal, not the AI's: the same as really pricing the trade with metal
    e2 = service.create_estimate(db, CTX, "Twin")
    e2 = quick.answer(db, CTX, e2["id"], "roofing", {**ROOF, "material": "metal"}, e2["rev"])
    want = e2["totals"]["total_cents"] - est["totals"]["total_cents"]
    assert want > 0 and by["different"]["price_change_cents"] == want == imp["totals"]["price_change_cents"]
    assert by["missing"]["needs_price"] is True and "price_change_cents" not in by["missing"]
    assert imp["totals"]["not_priced"] == 2                                       # the snow guards and the warranty
    assert service.get_estimate(db, CTX, est["id"])["rev"] == est["rev"]           # nothing changed by itself


def test_taking_suggestions(call, db, est, fake):
    a, b = up(call, est, "A.txt", SPEC), up(call, est, "B.txt", NEW)
    c = run(call, est, spec=b, older=a)
    fake.replies = [reply(c)]
    base = f"{API}/estimates/{est['id']}/spec-check/{c['id']}"
    c = _ok(call("POST", base + "/impact", {}))["check"]
    metal, guards = c["impact"]["items"][0], c["impact"]["items"][1]
    out = _ok(call("POST", base + "/apply", {"item": metal["id"], "rev": est["rev"]}))
    assert out["totals"]["total_cents"] == est["totals"]["total_cents"] + metal["price_change_cents"]
    r = call("POST", base + "/apply", {"item": guards["id"], "rev": out["rev"]})
    assert r.status == 400 and "type a unit cost" in r.json()["message"]
    out = _ok(call("POST", base + "/apply", {"item": guards["id"], "rev": out["rev"], "unit_cost_cents": 1500, "quantity": "10"}))
    line = next(ln for s in out["sections"] if s["module_id"] == "custom" for ln in s["lines"])
    assert (line["description"], line["quantity"], line["unit_cost_cents"]) == ("Snow guards", "10", 1500)
    assert call("POST", base + "/apply", {"item": metal["id"], "rev": out["rev"]}).status == 400                 # not twice
    now = _ok(call("GET", f"{API}/estimates/{est['id']}/spec-check"))["check"]["impact"]
    assert [bool(x.get("applied")) for x in now["items"]] == [True, True, False, False] and now["outdated"] is False


def test_sent_or_won_estimate_says_what_to_do(call, db, est, fake):
    a, b = up(call, est, "A.txt", SPEC), up(call, est, "B.txt", NEW)
    service.set_status(db, CTX, est["id"], est["rev"], "approved")
    c = run(call, est, spec=b, older=a)
    fake.replies = [reply(c)]
    base = f"{API}/estimates/{est['id']}/spec-check"
    c = _ok(call("POST", f"{base}/{c['id']}/impact", {}))["check"]
    r = call("POST", f"{base}/{c['id']}/apply", {"item": 1, "rev": est["rev"] + 1})
    assert r.status == 409 and "Reopen for changes" in r.json()["message"]
    e = service.get_estimate(db, CTX, est["id"])
    service.set_status(db, CTX, est["id"], e["rev"], "won")
    assert "change order" in call("POST", f"{base}/{c['id']}/apply", {"item": 1, "rev": e["rev"] + 1}).json()["message"]


def test_unrelated_documents_are_refused(call, est):
    a = up(call, est, "A.txt", SPEC)
    b = up(call, est, "Lease.txt", "ARTICLE 1 RENT\nThe tenant shall pay the rent on the first day of every month without notice.\n"
                                   "ARTICLE 2 TERM\nThe term of this lease begins in March and runs for two full years after that.\n")
    c = run(call, est, spec=b, older=a)
    assert c["state"] == "failed" and "not two revisions of the same document" in c["message"]


def test_addendum_only_and_with_the_new_spec(call, est, fake):
    a, add = up(call, est, "A.txt", SPEC), up(call, est, "Addendum 1.txt", ADD, "addendum")
    c = run(call, est, spec=a, addenda=[add])
    assert c["mode"] == "addenda" and [x["status"] for x in c["addenda"]["items"]] == ["ready", "ready", "problem"]
    fake.replies = [json.dumps({"items": [{"refs": ["A2"], "trade": "roofing", "status": "check", "what": "Stainless drip edge", "note": "", "action": None}],
                                "no_effect": ["A1"]})]
    c = _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/{c['id']}/impact", {}))["check"]
    assert c["impact"]["skipped"] == ["A3"] and "stainless steel" in fake.calls[0][1]                  # a skipped one is said
    c = run(call, est, spec=up(call, est, "B.txt", NEW), older=a, addenda=[add])
    assert [x["status"] for x in c["addenda"]["items"]] == ["done", "not_done", "problem"]
    assert len(c["addenda"]["uncovered"]) == 3


def test_one_spec_against_the_estimate(call, est, fake):
    a = up(call, est, "A.txt", SPEC)
    c = run(call, est, spec=a)
    assert c["mode"] == "spec" and c["changes"] == []
    fake.replies = [json.dumps({"items": [{"refs": ["S1"], "trade": "roofing", "status": "covered", "what": "Architectural shingles", "note": "", "action": None}], "no_effect": []})]
    c = _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/{c['id']}/impact", {}))["check"]
    user = fake.calls[0][1]
    assert "ASPHALT SHINGLES" in user and "copper conductors" not in user                               # not another trade's section
    assert c["impact"]["items"][0]["status"] == "covered" and c["impact"]["not_sent"] == ["S2"]


# ── the AI's answer is checked ───────────────────────────────────────────────
def test_bad_answers_are_refused_and_nothing_is_kept(call, est, fake):
    a, b = up(call, est, "A.txt", SPEC), up(call, est, "B.txt", NEW)
    c = run(call, est, spec=b, older=a)
    for bad, say in (("sorry", "JSON"), ('{"x": 1}', "no items"), ('{"items": [{"refs": ["#1"], "status": "maybe", "what": "x"}]}', "status 'maybe'")):
        fake.replies = [bad]
        r = call("POST", f"{API}/estimates/{est['id']}/spec-check/{c['id']}/impact", {})
        assert r.status >= 400 and say in r.json()["message"]
    assert "impact" not in _ok(call("GET", f"{API}/estimates/{est['id']}/spec-check"))["check"]


def test_a_suggestion_that_cannot_be_priced_says_why(call, est, fake):
    a, b = up(call, est, "A.txt", SPEC), up(call, est, "B.txt", NEW)
    c = run(call, est, spec=b, older=a)
    fake.replies = [reply(c, material="gold leaf")]
    c = _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/{c['id']}/impact", {}))["check"]
    x = c["impact"]["items"][0]
    assert x["action"] is None and x["action_problem"] and c["impact"]["totals"]["price_change_cents"] == 0


def test_inspector_off_and_over_budget(call, db, est, fake):
    a, b = up(call, est, "A.txt", SPEC), up(call, est, "B.txt", NEW)
    c = run(call, est, spec=b, older=a)
    url = f"{API}/estimates/{est['id']}/spec-check/{c['id']}/impact"
    roles.update_role(db, CTX, "inspector", {"provider": "off"}, confirm=True)
    assert "Inspector agent is off" in call("POST", url, {}).json()["message"] and fake.calls == []


# ── remembering, files, roles ────────────────────────────────────────────────
def test_remember_only_on_yes(call, est, monkeypatch):
    kept = []
    monkeypatch.setattr(sc, "LEARN", lambda *a: kept.append(a))
    a, b = up(call, est, "A.txt", SPEC), up(call, est, "B.txt", NEW)
    c = run(call, est, spec=b, older=a)
    url = f"{API}/estimates/{est['id']}/spec-check/{c['id']}/learn"
    assert "not remembered" in _ok(call("POST", url, {"yes": False}))["message"] and kept == []
    assert "Remembered" in _ok(call("POST", url, {"yes": True}))["message"]
    assert "A.txt to B.txt" in kept[0][0] and "Clubhouse roof" in kept[0][1] and "[5 -> 10]" in kept[0][1]
    _ok(call("POST", url, {"yes": True}))
    assert len(kept) == 1


def test_report_and_documents(call, est):
    a, b = up(call, est, "A.txt", SPEC), up(call, est, "B.txt", NEW)
    got = _ok(call("GET", f"{API}/estimates/{est['id']}/spec-check"))
    assert [d["id"] for d in got["documents"]] == [a, b] and "file" not in got["documents"][0] and got["check"] is None
    c = run(call, est, spec=b, older=a)
    r = call("GET", f"{API}/estimates/{est['id']}/spec-check/{c['id']}/report")
    assert r.status == 200 and b"metal" in r.body and "script" not in r.headers["Content-Security-Policy"]
    assert call("GET", f"{API}/estimates/{est['id']}/spec-check/{c['id']}/picture/1").status == 404
    _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/remove", {"document": a}))
    assert [d["id"] for d in _ok(call("GET", f"{API}/estimates/{est['id']}/spec-check"))["documents"]] == [b]
    r = call("POST", f"{API}/estimates/{est['id']}/spec-check/upload?name=run.exe", raw=b"MZ")
    assert r.status == 400 and "can't be used" in r.json()["message"]
    from estimator.api import router
    assert router.is_upload("POST", f"{API}/estimates/5/spec-check/upload?name=x.pdf")


def test_bid_package_documents_can_be_chosen(call, db, est, tmp_path):
    from estimator.estimating import bid_package as bp
    p = bp.start(db, CTX, "Clubhouse", estimate_id=est["id"])
    for name, text in (("Project manual.txt", SPEC), ("Addendum 1.txt", ADD)):
        (tmp_path / name).write_text(text, encoding="utf-8")
        bp.add_document(db, CTX, p["id"], str(tmp_path / name))
    docs = _ok(call("GET", f"{API}/estimates/{est['id']}/spec-check"))["documents"]
    assert [(d["role"], d["from"]) for d in docs] == [("spec", "bid package"), ("addendum", "bid package")]


def test_not_on_a_server_and_not_for_field_crew(call, db, est, ctx_for, session_for):
    from estimator.errors import PermissionDenied
    with pytest.raises(sc.SpecCheckError, match="personal installs only"):
        sc.view(db, ctx_for("owner"), est["id"])
    with pytest.raises(PermissionDenied):
        sc.view(db, ctx_for("field", mode="personal"), est["id"])
    r = _ok(call("GET", f"{API}/estimates/{est['id']}/spec-check", headers=session_for("owner")))
    assert r["available"] is False


# ── pictures go to the AI ────────────────────────────────────────────────────
def test_changed_pictures_are_shown_to_the_ai(call, db, est, fake, monkeypatch, tmp_path):
    a, b = up(call, est, "A.txt", SPEC), up(call, est, "B.txt", NEW)
    c = run(call, est, spec=b, older=a)
    d = Path(db.execute("SELECT result_dir FROM spec_checks").fetchone()[0])
    r = json.loads((d / "result.json").read_text(encoding="utf-8"))
    (d / "pics").mkdir(exist_ok=True)
    (d / "pics" / "change1.jpg").write_bytes(b"\xff\xd8picture")
    r["pictures"] = [{"n": 1, "status": "changed", "kind": "drawing", "old_page": 2, "new_page": 2, "share": 3.0, "file": str(d / "pics" / "change1.jpg")}]
    (d / "result.json").write_text(json.dumps(r), encoding="utf-8")
    fake.replies = [reply(c, no_effect=["P1"])]
    _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/{c['id']}/impact", {}))
    assert len(fake.calls[0][2]) == 1 and "The pictures show P1" in fake.calls[0][1]
    assert call("GET", f"{API}/estimates/{est['id']}/spec-check/{c['id']}/picture/1").body == b"\xff\xd8picture"


# ── the MCP tool ─────────────────────────────────────────────────────────────
def test_the_chat_does_it_without_an_api_key(db, est, tmp_path, monkeypatch):
    from estimator.mcp_tools import est_tools as t

    def tool(**k):
        return json.loads(asyncio.run(t.est_spec_check(est["id"], **k)))
    for n, s in (("A.txt", SPEC), ("B.txt", NEW)):
        (tmp_path / n).write_text(s, encoding="utf-8")
    db.commit()
    c = tool(action="compare", spec=str(tmp_path / "B.txt"), older=str(tmp_path / "A.txt"))["check"]
    assert c["state"] == "done", c
    m = tool(action="match")
    assert m["parts"] == 1 and "snow guards" in m["list"] and "never state money" in m["instructions"]
    c = tool(action="submit", answer=reply(c))["check"]
    assert c["impact"]["by"] == "chat" and c["impact"]["totals"]["price_change_cents"] > 0
    out = tool(action="apply", item=2, rev=est["rev"], unit_cost="$15.00")
    assert any(ln["description"] == "Snow guards" for s in out["sections"] for ln in s["lines"])
    assert {d["name"] for d in tool(action="status")["documents"]} == {"A.txt", "B.txt"}
    assert tool(action="dance")["ok"] is False


def test_change_a_line(call, db, est, fake):
    a, b = up(call, est, "A.txt", SPEC), up(call, est, "B.txt", NEW)
    c = run(call, est, spec=b, older=a)
    ln = next(ln for s in est["sections"] for ln in s["lines"])
    r = refs(c)
    fake.replies = [json.dumps({"items": [{"refs": [r["metal roofing"]], "trade": "roofing", "status": "different", "what": "More of it", "note": "",
                                           "action": {"type": "change_line", "line_id": ln["id"], "quantity": float(ln["quantity"]) * 2}}],
                                "no_effect": [r["10 year"], r["snow guards"], r["aluminum conductors"]]})]
    base = f"{API}/estimates/{est['id']}/spec-check/{c['id']}"
    x = _ok(call("POST", base + "/impact", {}))["check"]["impact"]["items"][0]
    out = _ok(call("POST", base + "/apply", {"item": 1, "rev": est["rev"]}))
    assert x["price_change_cents"] > 0 and out["totals"]["total_cents"] == est["totals"]["total_cents"] + x["price_change_cents"]


# ── which spec is which, addenda inside a spec, learnings (2026-12-23, David's second look) ──────────────────────
def put(call, est, name, text, as_):
    from urllib.parse import quote
    return _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/upload?name={quote(name)}&as={as_}", raw=text.encode()))["document"]["id"]


def got(call, est):
    return _ok(call("GET", f"{API}/estimates/{est['id']}/spec-check"))


def test_each_file_goes_where_it_was_put(call, est):
    b = put(call, est, "B.txt", NEW, "new")                      # the new one first: still the new one
    p = got(call, est)["plan"]
    assert (p["base"], p["new"]) == ("", b)
    a = put(call, est, "A.txt", SPEC, "base")
    add = put(call, est, "Spec change.txt", ADD, "addendum")
    g = got(call, est)
    assert (g["plan"]["base"], g["plan"]["new"]) == (a, b) and {d["id"]: d["role"] for d in g["documents"]}[add] == "addendum"
    assert call("POST", f"{API}/estimates/{est['id']}/spec-check/upload?name=x.txt&as=boss", raw=b"x").status == 400
    _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/remove", {"document": b}))
    assert got(call, est)["plan"]["new"] == ""


def test_a_third_spec_is_compared_with_the_one_the_estimate_follows(call, db, est, fake):
    url = f"{API}/estimates/{est['id']}/spec-check"
    a, b = put(call, est, "A.txt", SPEC, "base"), put(call, est, "B.txt", NEW, "new")
    c = run(call, est, spec=b, older=a)
    fake.replies = [reply(c)]
    _ok(call("POST", f"{url}/{c['id']}/impact", {}))
    # B's changes aren't on the estimate: comparing C with B would lose them
    c3 = put(call, est, "C.txt", NEW.replace("snow guards per", "large snow guards per"), "new")
    p = got(call, est)["plan"]
    assert (p["base"], p["new"], p["held"]) == (a, c3, "B.txt")
    p = _ok(call("POST", url + "/use", {"document": b, "as": "base"}))["plan"]        # the person says it follows B
    assert (p["base"], p["new"], p["held"]) == (b, c3, "")
    p = _ok(call("POST", url + "/up-to-date", {}))["plan"]
    assert (p["base"], p["new"]) == (c3, "")


def test_the_next_spec_moves_up_by_itself_when_nothing_is_open(call, est, fake):
    a, b = put(call, est, "A.txt", SPEC, "base"), put(call, est, "B.txt", NEW, "new")
    add = put(call, est, "Addendum 1.txt", ADD, "addendum")
    c = run(call, est, spec=b, older=a, addenda=[add])
    every = [x["ref"] for x in c["changes"]] + ["A2", "A3"]
    fake.replies = [json.dumps({"items": [], "no_effect": every})]
    c = _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/{c['id']}/impact", {}))["check"]
    assert c["impact"]["skipped"] == []
    d = put(call, est, "C.txt", NEW + "C. Provide lightning protection for the whole roof of the building.\n", "new")
    p = got(call, est)["plan"]
    assert (p["base"], p["new"], p["held"], p["handled"]) == (b, d, "", [add])


def test_an_addendum_put_in_as_the_new_spec(call, est):
    a = put(call, est, "A.txt", SPEC, "base")
    x = put(call, est, "Changes.txt", ADD, "new")
    c = run(call, est, spec=x, older=a)
    assert c["state"] == "failed" and "looks like an addendum" in c["message"] and "new_file" not in c["message"] and c["addendum_file"] == x
    p = _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/use", {"document": x, "as": "addendum"}))["plan"]
    assert (p["base"], p["new"]) == (a, "")
    assert run(call, est, spec=a, addenda=[x])["mode"] == "addenda"


def test_an_addendum_inside_the_new_spec_is_found(call, est, fake):
    a, b = put(call, est, "A.txt", SPEC, "base"), put(call, est, "B.txt", ADD + NEW, "new")
    c = run(call, est, spec=b, older=a)
    assert c["addenda"]["inside"] == ["1"] and [x["status"] for x in c["addenda"]["items"]] == ["done", "not_done", "problem"]
    assert c["counts"] == {"changed": 3, "added": 1}, "the addendum's own words were counted as spec changes"
    # given as a file as well: checked once
    add = put(call, est, "Addendum 1.txt", ADD, "addendum")
    c = run(call, est, spec=b, older=a, addenda=[add])
    assert c["addenda"]["inside"] == [] and len(c["addenda"]["items"]) == 3


def test_one_spec_with_its_addendum_inside(call, est, fake):
    a = put(call, est, "A.txt", ADD + SPEC, "base")
    c = run(call, est, spec=a)
    assert c["mode"] == "spec" and c["addenda"]["inside"] == ["1"]
    assert [x["status"] for x in c["addenda"]["items"]][:2] == ["not_done", "not_done"], "the spec's text still has the old words"
    fake.replies = [json.dumps({"items": [], "no_effect": ["S1", "S2", "A1", "A2", "A3"]})]
    c = _ok(call("POST", f"{API}/estimates/{est['id']}/spec-check/{c['id']}/impact", {}))["check"]
    assert "stainless steel" in fake.calls[0][1] and "ADDENDUM 1, INSIDE" in fake.calls[0][1] and c["impact"]["skipped"] == []


LEARNED = [{"learning_id": "x1", "title": "Always price snow guards with stainless clips", "content": "Stainless clips on every snow guard job.", "similarity": 0.8},
           {"learning_id": "x2", "title": "Rib recipe", "content": "Low and slow", "similarity": 0.1}]


def test_the_review_uses_learnings_and_says_which(call, est, fake, monkeypatch):
    monkeypatch.setattr(sc, "LESSONS", lambda q, n: LEARNED)
    a, b = put(call, est, "A.txt", SPEC, "base"), put(call, est, "B.txt", NEW, "new")
    c = run(call, est, spec=b, older=a)
    body = json.loads(reply(c))
    body["items"][1]["learned"] = ["L1", "L9"]
    body["items"].append({"refs": ["L1"], "trade": "roofing", "status": "check", "what": "Clips aren't on the estimate", "note": "", "action": None})
    fake.replies = [json.dumps(body)]
    url = f"{API}/estimates/{est['id']}/spec-check/{c['id']}/impact"
    imp = _ok(call("POST", url, {}))["check"]["impact"]
    user = fake.calls[0][1]
    assert "Stainless clips on every" in user and "Rib recipe" not in user and imp["learnings"] == [LEARNED[0]["title"]]
    assert next(x for x in imp["items"] if x["what"].startswith("Snow"))["learned"] == [LEARNED[0]["title"]]
    assert any(x["refs"] == [] and x["learned"] for x in imp["items"]) and imp["skipped"] == []
    # left out when the box is not ticked, and that is remembered
    fake.replies = [reply(c)]
    imp = _ok(call("POST", url, {"learnings": False}))["check"]["impact"]
    assert "LEARNINGS (data" not in fake.calls[1][1] and imp["learnings"] is None and got(call, est)["plan"]["learnings"] is False


def test_the_check_works_without_a_learnings_store(est, monkeypatch):
    import sys
    monkeypatch.setattr(sc, "LESSONS", None)
    monkeypatch.setitem(sys.modules, "self_learning", None)
    assert sc.lessons(est, []) == []


@pytest.mark.parametrize("line,no", [("ADDENDUM NO. 1", "1"), ("ADDENDUM #02", "2"), ("ADDENDUM THREE", "3"), ("Addendum No. 4", "4"), ("ADDENDUM NO. 5 - MAY 3, 2026", "5"),
                                     ("Addendum No. 1 shall be acknowledged on the bid form", ""), ("ADDENDUM NO. 1 ........ 12", ""), ("Addenda", ""), ("ADDENDUM NO. ____", "")])
def test_what_counts_as_an_addendum_heading(line, no):
    assert sc._dc().addendum_no(line) == no


def test_a_mention_of_an_addendum_takes_nothing_out():
    dc = sc._dc()
    import doc_compare_addenda as ad
    d = dc.Doc("x.txt")
    d.lines = [(t, 0, "") for t in ("BID FORM\nADDENDUM NO. 1\nReceived by the bidder on the date below and signed.\n" + SPEC).splitlines()]
    n = len(d.lines)
    assert ad.bound(d) == [] and len(d.lines) == n


def test_an_addendum_known_only_from_its_page_header():
    dc = sc._dc()
    import doc_compare_addenda as ad
    d = dc.Doc("x.pdf")
    d.lines = [(t, 1, "") for t in ADD.splitlines()[1:]] + [("Please read the whole of this letter before you send in your bid", 1, "")] + [(t, 2, "") for t in SPEC.splitlines()]
    d.headed = {1: "1"}
    got_ = ad.bound(d)
    assert [x["no"] for x in got_] == ["1"] and {p for _t, p, _s in d.lines} == {2}
    assert "before you send in your bid" in " ".join(x["text"] for x in got_[0]["items"]), "a sentence of the addendum disappeared"
