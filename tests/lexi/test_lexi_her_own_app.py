"""2026-12-29, the owner on his phone, on the server: "I asked lexi to go to the lexi app and it did not recognize that app exist ... Then it said it can go
to the AI-Prowler, but that is not possible on a cell phone"."""
import pytest
from test_lexi_go_anywhere import at  # noqa: F401
from test_lexi_howto import CREW, HR_OWNER, OWNER, lexi, say  # noqa: F401

from lexi import gui_bridge

BOTH = pytest.mark.parametrize("who", [OWNER, HR_OWNER, CREW], ids=["personal", "server owner", "server crew"])


def phone(s, kind="widget"):
    app = "" if kind == "phone_pwa" else s.location["app"]
    s.sid = s.register_surface(kind=kind, app=app, device_class="phone", client_surface_id="ph" + kind, location=dict(s.location))["surface_id"]
    return s


@BOTH
@pytest.mark.parametrize("text", ["go to the lexi app", "Go to the Lexi app.", "open Lexi", "Lexi, take me back to Lexi", "open full Lexi", "switch to Lexi's page",
                                  "can you go to the Lexie app please?", "go to the Lexi app on my phone", "open the full Lexi page"])
def test_she_knows_her_own_app(at, who, text):
    for s in (at("jobs", who), phone(at("estimator", who))):
        said, card = say(s, text)
        assert said == "Opening the Lexi app." and card["type"] == "navigation" and card["route"] == card["intent"]["route"] == "/lexi/?intent=here"
        assert card["intent"]["surface_id"] == s.sid and gui_bridge.claim() == []


def test_already_in_it(at):
    s = phone(at("jobs", HR_OWNER), "phone_pwa")
    assert say(s, "go to the Lexi app")[0] == "You're in the Lexi app already."


def test_the_rest_is_done_there(at):
    s = at("jobs")
    said, card = say(s, "go to the Lexi app and tell me what's pending")
    token = card["route"].split("lexi_then=")[1]
    assert said == "Opening the Lexi app." and s.after[token]["text"] == "tell me what's pending"


def asks_for(s, place):
    return s._local_reply({"local": "go_to", "args": {"place": place}}, "x", s.sid) and s.turns[-1]["text"]


@BOTH
def test_the_window_is_not_offered_on_a_phone(at, who):
    said = asks_for(phone(at("jobs", who)), "the moon")
    assert "don't know a page called the moon" in said and "Lexi app" in said and "window" not in said


def test_and_is_on_a_computer_for_who_uses_it(at):
    assert "AI-Prowler window" in asks_for(at("jobs", HR_OWNER), "the moon") and "AI-Prowler window" in asks_for(at("jobs", OWNER), "the moon")
    assert "window" not in asks_for(at("jobs", CREW), "the moon")


def test_the_ai_is_told_the_same(at):
    s = phone(at("jobs", HR_OWNER))
    s.active_surface_id = s.sid
    told = s.operate_engine._system(s)
    assert "take them to any app, any of its tabs, or my own Lexi app, and nowhere else" in told
    s = at("jobs", HR_OWNER)
    s.active_surface_id = s.sid
    assert "or the AI-Prowler window, and nowhere else" in s.operate_engine._system(s)


def test_asked_for_on_a_phone_she_says_where_it_is(at):
    said, card = say(phone(at("jobs", HR_OWNER)), "go to AI-Prowler")
    assert "on the server PC" in said and "can't show it on this phone" in said and card is None and gui_bridge.claim() == []


def test_in_a_browser_on_the_server_pc_it_comes_to_the_front(at):
    assert "to the front" in say(at("jobs", HR_OWNER), "go to AI-Prowler")[0] and gui_bridge.claim()[0]["front"] is True
