"""Service jobs by picture (2026-12-28, the owner): the aerial map, the pictures kept with an estimate, the AI asked with words only or with
measured numbers, and an AI drawing with a size off the page that no longer loses the AI's answers. Nothing goes out: the map is a stand-in."""
import base64
import io
import json
import random
import urllib.parse

import pytest
from PIL import Image

from estimator import project_sync
from estimator.agents import providers, roles
from estimator.context import RequestContext, personal_context
from estimator.design import describe
from estimator.director import engine
from estimator.errors import InvalidInput, NotAvailable, NotFound, PermissionDenied
from estimator.estimating import aerial, job_pictures, naip, photo_fill, service

CTX = personal_context()


@pytest.fixture(autouse=True)
def no_photo_files(monkeypatch):
    """The photo files (naip.py) have their own tests: here they aren't there, and nothing goes out."""
    def gone(*a, **k):
        raise naip.Missing("a test")
    monkeypatch.setattr(naip, "fetch", gone)
    monkeypatch.setattr(naip, "AHEAD", False)
    naip.clear()


def shot(w=300, h=200, color=(90, 140, 80), kind="PNG") -> str:
    out = io.BytesIO()
    Image.new("RGB", (w, h), color).save(out, kind)
    return f"data:image/{kind.lower()};base64," + base64.b64encode(out.getvalue()).decode()


def ground(w, h, flat=False) -> bytes:
    rnd, im = random.Random(2), Image.new("RGB", (w, h), (200, 200, 200))
    if not flat:
        im.putdata([(rnd.randrange(255),) * 3 for _ in range(w * h)])
    out = io.BytesIO()
    im.save(out, "JPEG")
    return out.getvalue()


@pytest.fixture
def est(db):
    e = service.create_estimate(db, CTX, "Sidewalks")
    e = service.add_trade(db, CTX, e["id"], "pressure_washing", e["rev"])
    db.commit()
    return e


# ---- the map
OSM = [{"lat": "29.1231584", "lon": "-81.0067604", "display_name": "941 Village Trail"}]
CENSUS = {"result": {"addressMatches": [{"coordinates": {"x": -81.0, "y": 29.1}, "matchedAddress": "941 VILLAGE TRL"}]}}


def test_an_address_is_found_and_the_census_steps_in(monkeypatch):
    seen = []

    def fetch(url, timeout=20):
        seen.append(url)
        return "application/json", json.dumps(answers["osm" if "nominatim" in url else "census"]).encode()
    monkeypatch.setattr(aerial, "fetch", fetch)
    answers = {"osm": OSM, "census": CENSUS}
    p = aerial.find("  941 Village Trail,  Port Orange ")
    assert p["name"] == "941 Village Trail" and p["x"] == pytest.approx(-9017631.3, abs=1) and p["y"] == pytest.approx(3391330.7, abs=1)
    assert len(seen) == 1 and "941+Village+Trail%2C+Port+Orange" in seen[0]
    answers["osm"] = []
    assert aerial.find("941 Village Trail")["name"] == "941 VILLAGE TRL"
    answers["census"] = {"result": {"addressMatches": []}}
    with pytest.raises(NotFound, match="wasn't found"):
        aerial.find("941 Village Trail")
    with pytest.raises(InvalidInput):
        aerial.find("x")

    def down(url, timeout=20):
        raise OSError("no line")
    monkeypatch.setattr(aerial, "fetch", down)
    with pytest.raises(NotAvailable, match="internet"):
        aerial.find("941 Village Trail")


def test_the_sharp_picture_is_asked_twice_and_the_rough_one_is_the_quick_source(monkeypatch):
    seen, first = [], {"kind": "image/jpeg", "data": ground(400, 300)}

    def fetch(url, timeout=20):
        seen.append(url)
        return (first["kind"], first["data"]) if len(seen) == 1 else ("image/jpeg", ground(400, 300))
    monkeypatch.setattr(aerial, "fetch", fetch)
    box = (-9017700, 3391300, -9017600, 3391375)
    with Image.open(io.BytesIO(aerial.picture(*box, 400, 300))) as im:
        assert im.size == (400, 300) and im.format == "JPEG"
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(seen[0]).query)
    assert q["bbox"] == ["-9017700.00,3391300.00,-9017600.00,3391375.00"] and q["bboxSR"] == ["3857"] and len(seen) == 1 and "NAIPPlus" in seen[0]
    seen.clear()
    assert aerial.picture(*box, 400, 300, rough=True) and "ImageryOnly" in seen[0] and len(seen) == 1
    for kind, data in (("text/html", b"error"), ("image/jpeg", b"not one"), ("image/jpeg", ground(400, 300, flat=True))):
        seen.clear()
        first.update(kind=kind, data=data)
        assert aerial.picture(*box, 400, 300) and len(seen) == 2 and seen[0] == seen[1]
    monkeypatch.setattr(aerial, "fetch", lambda u, timeout=20: ("image/jpeg", ground(400, 300, flat=True)))
    with pytest.raises(NotFound, match="no aerial picture"):
        aerial.picture(*box, 400, 300)
    for bad in ((0, 0, 0, 0, 400, 300), ("a", 0, 1, 1, 400, 300), (0, 0, 90000, 90000, 400, 300), (0, 0, 100, 100, 9000, 300), (0, 0, "nan", 100, 400, 300)):
        with pytest.raises(InvalidInput):
            aerial.picture(*bad)


# ---- the pictures
def test_kept_marked_removed_and_who_may(db, est):
    p = job_pictures.add(db, CTX, est["id"], shot(), name=" Front  walk ", source="screenshot", info={"a": 1})
    assert p["name"] == "Front walk" and p["source"] == "screenshot" and not p["has_marked"] and p["info"] == {"a": 1}
    plain = job_pictures.data(db, CTX, est["id"], p["id"])
    assert plain[:2] == b"\xff\xd8" and job_pictures.data(db, CTX, est["id"], p["id"], marked=True) == plain
    m = job_pictures.mark(db, CTX, est["id"], p["id"], marked=shot(color=(255, 255, 0)), marks=[{"t": "strip"}], info={"totals": []})
    assert m["has_marked"] and m["marks"] == [{"t": "strip"}]
    assert job_pictures.data(db, CTX, est["id"], p["id"], marked=True) != plain == job_pictures.data(db, CTX, est["id"], p["id"])
    moved = job_pictures.mark(db, CTX, est["id"], p["id"], image=shot(320, 200), info={"totals": [1]})       # another picture: the highlights stay until the new ones come
    assert moved["has_marked"] and moved["marks"] == [{"t": "strip"}] and job_pictures.data(db, CTX, est["id"], p["id"]) != plain
    assert not job_pictures.mark(db, CTX, est["id"], p["id"], marked=None)["has_marked"]        # everything cleared again
    other = RequestContext(company_id="acme", user_id="x", role="owner")
    for call in (lambda: job_pictures.listing(db, other, est["id"]), lambda: job_pictures.data(db, other, est["id"], p["id"])):
        with pytest.raises(NotFound):
            call()
    viewer = RequestContext(company_id=CTX.company_id, user_id="v", role="viewer")
    with pytest.raises(PermissionDenied):
        job_pictures.add(db, viewer, est["id"], shot())
    for bad in ("", "data:text/plain;base64,aGk=", "data:image/png;base64,aGk="):
        with pytest.raises(InvalidInput):
            job_pictures.add(db, CTX, est["id"], bad)
    job_pictures.remove(db, CTX, est["id"], p["id"])
    assert job_pictures.listing(db, CTX, est["id"]) == []


def test_a_new_version_and_the_server_get_them(db, est):
    p = job_pictures.add(db, CTX, est["id"], shot())
    job_pictures.mark(db, CTX, est["id"], p["id"], marked=shot(color=(255, 255, 0)), marks=[{"t": "area"}], info={"totals": [{"value": 5}]})
    db.commit()
    built = project_sync.build_bundle(db, CTX, est["id"])
    server = RequestContext(company_id="acme", user_id="boss", role="owner")
    got = project_sync.receive_bundle(db, server, built["path"])
    there = job_pictures.listing(db, server, got["estimate_id"])
    assert len(there) == 1 and there[0]["info"] == {"totals": [{"value": 5}]} and there[0]["marks"] == [{"t": "area"}]
    for marked in (False, True):
        assert job_pictures.data(db, server, got["estimate_id"], there[0]["id"], marked) == job_pictures.data(db, CTX, est["id"], p["id"], marked)
    db.execute("UPDATE estimates SET status = 'sent' WHERE id = ?", (est["id"],))
    new = service.create_revision(db, CTX, est["id"], "one more walk")["id"]
    assert len(job_pictures.listing(db, CTX, new)) == 1 == len(job_pictures.listing(db, CTX, est["id"]))


def test_service_jobs_are_told_apart(db, est):
    assert [s["id"] for s in engine.service_trades(db, CTX, est["id"])] == ["pressure_washing"]
    mixed = service.add_trade(db, CTX, est["id"], "fencing", service.get_estimate(db, CTX, est["id"])["rev"])
    assert engine.service_trades(db, CTX, mixed["id"]) == []
    assert engine.service_trades(db, CTX, service.create_estimate(db, CTX, "Nothing picked")["id"]) == []


# ---- the AI
class Fake:
    def __init__(self):
        self.calls, self.reply = [], "{}"

    def ready(self, p):
        return True, ""

    def model_for(self, p):
        return "claude-sonnet-5-5"

    def ask(self, p, system, user, model=""):
        self.calls.append((user, None))
        return self.reply, {"input": 1, "output": 1}

    def ask_vision(self, p, system, user, images, model=""):
        self.calls.append((user, images))
        return self.reply, {"input": 1, "output": 1}

    def cost(self, m, u):
        return 0.001


@pytest.fixture
def ai(db):
    f = Fake()
    providers.set_provider(f)
    roles.update_role(db, CTX, "llm_takeoff", {"provider": "claude_api"}, confirm=True)
    yield f
    providers.set_provider(None)


def test_words_alone_or_with_what_was_measured(db, ai):
    ai.reply = json.dumps({"answers": {"driveway_sqft": {"value": 600, "why": "said so"}}})
    r = photo_fill.fill(db, CTX, "pressure_washing", [], note="Wash a 20 x 30 ft driveway")
    assert r["answers"] == {"driveway_sqft": 600} and ai.calls[0][1] is None and "20 x 30" in ai.calls[0][0]
    photo_fill.fill(db, CTX, "pressure_washing", [shot()], facts="Picture 1: Driveway (driveway_sqft) = 1234 sq ft")
    assert len(ai.calls[1][1]) == 1 and "= 1234 sq ft" in ai.calls[1][0]
    with pytest.raises(InvalidInput):
        photo_fill.fill(db, CTX, "pressure_washing", [], note="wash")
    assert len(ai.calls) == 2


def test_a_size_off_the_page_does_not_lose_the_answers():
    """His own case: "the last design didn't finish: concrete area 1 point x (2500) is out of range", with "Draw the plans" off."""
    text = json.dumps({"summary": "Sidewalks, 2,500 ft long", "trade_answers": {"pressure_washing": {"driveway_sqft": 10000}},
                       "flatwork": [{"kind": "sidewalk", "points": [[0, 0], [2500, 0], [2500, 4], [0, 4]]}]})
    d = describe.parse_design(text, drawing=False)
    assert d["summary"].startswith("Sidewalks") and d["trade_answers"]["pressure_washing"]["driveway_sqft"] == 10000 and not d.get("flatwork")
    with pytest.raises(describe.DesignError, match="main sizes"):          # asked to draw: it says what to do about it
        describe.parse_design(text)
