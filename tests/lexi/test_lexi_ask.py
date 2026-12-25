"""Ask Lexi from a phone voice assistant (2026-12-21).

iPhone Siri Shortcut / Android HTTP Shortcuts -> POST /lexi-api/ask with a revocable
Lexi assistant key. One question in, one spoken answer ("say") out; same conversation
and safety rules as the app. No live install, model, or real key store is touched
(conftest points LEXI_ASSISTANT_KEYS at a temp file).
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import assistant_keys  # noqa: E402
from lexi import panel as web  # noqa: E402
from lexi import session as lexi_session  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}


@pytest.fixture(autouse=True)
def _fresh():
    lexi_session.reset_sessions_for_tests()
    web.reset_rate_limits_for_tests()
    yield
    lexi_session.reset_sessions_for_tests()


@pytest.fixture
def store(tmp_path):
    st = SettingsStore(tmp_path / "s.json")
    for dc in ("phone", "browser"):
        st.update("owner", dc, {"mode": "both", "enabled": True})
    return st


def _ask(text, store, key_id="k_test", identity=None, **extra):
    ident = dict(identity or OWNER, assistant_key_id=key_id)
    return web.api_response("/lexi-api/ask", "POST",
                            json.dumps({"text": text, **extra}).encode(), ident, store=store)


# ---- keys -------------------------------------------------------------------
def test_key_shown_once_stored_hashed_and_revocable():
    rec, secret = assistant_keys.create("owner", "Owner", "David's iPhone")
    assert secret.startswith("lxa_") and len(secret) > 40
    raw = assistant_keys.store_path().read_text(encoding="utf-8")
    assert secret not in raw                                    # only the hash is kept
    assert rec["label"] == "David's iPhone" and "hash" not in rec
    got = assistant_keys.verify(secret)
    assert got["user_id"] == "owner" and got["id"] == rec["id"]
    assert [k["id"] for k in assistant_keys.list_for("owner")] == [rec["id"]]
    assert assistant_keys.list_for("someone-else") == []
    assert assistant_keys.revoke("someone-else", rec["id"]) is False   # not theirs
    assert assistant_keys.revoke("owner", rec["id"]) is True
    assert assistant_keys.verify(secret) is None
    assert assistant_keys.list_for("owner") == []


@pytest.mark.parametrize("bad", ["", "lxa_", "lxa_short", "Bearer lxa_x", "abc" * 20,
                                 "lxa_" + "A" * 43 + "'; drop"])
def test_bad_keys_rejected(bad):
    assistant_keys.create("owner")
    assert assistant_keys.verify(bad) is None


def test_key_limit_per_user():
    for i in range(assistant_keys.MAX_KEYS_PER_USER):
        assistant_keys.create("owner", label=f"p{i}")
    with pytest.raises(ValueError):
        assistant_keys.create("owner")


def test_keys_endpoint_create_list_revoke(store):
    st, obj = web.api_response("/lexi-api/assistant-keys", "POST",
                               json.dumps({"action": "create", "label": "Car phone"}).encode(),
                               OWNER, store=store)
    assert st == 200 and obj["secret"].startswith("lxa_")
    kid = obj["key"]["id"]
    st, obj = web.api_response("/lexi-api/assistant-keys", "POST", b'{"action":"list"}',
                               OWNER, store=store)
    assert [k["label"] for k in obj["keys"]] == ["Car phone"]
    assert "secret" not in json.dumps(obj) and "hash" not in json.dumps(obj)
    st, obj = web.api_response("/lexi-api/assistant-keys", "POST",
                               json.dumps({"action": "revoke", "key_id": kid}).encode(),
                               OWNER, store=store)
    assert st == 200 and obj["keys"] == []


def test_phone_key_opens_only_ask(store):
    """A key may ask questions, nothing else -- not even making more keys."""
    phone = dict(OWNER, assistant_key_id="k_1")
    for path, body in (("/lexi-api/assistant-keys", {"action": "create"}),
                       ("/lexi-api/settings", {"patch": {"mode": "printed"}}),
                       ("/lexi-api/message", {"text": "hi"}),
                       ("/lexi-api/approve", {}), ("/lexi-api/end", {})):
        st, obj = web.api_response(path, "POST", json.dumps(body).encode(), phone, store=store)
        assert st in (401, 403), (path, st, obj)
    assert assistant_keys.list_for("owner") == []


# ---- answers ------------------------------------------------------------------
def test_question_gets_a_plain_spoken_answer(store):
    st, obj = _ask("how can you help me", store)        # deterministic help, no model
    assert st == 200 and obj["ok"] and obj["next"] == "done"
    assert "pending" in obj["say"] and "setup" in obj["say"]   # her short spoken summary
    assert not any(c in obj["say"] for c in "*#`|")      # no markdown read aloud


def test_answer_targets_the_phone_so_the_pc_stays_quiet(store):
    _ask("how can you help me", store, key_id="k_car")
    sess = lexi_session.get_or_create_session(OWNER, "phone", store)
    lexi_lines = [e for e in sess.events if e.get("type") == "transcript"
                  and e.get("role") == "lexi"]
    assert lexi_lines and all(e.get("target_surface_id", "").startswith("phone_pwa:")
                              and "assistant-k_car" in e["target_surface_id"]
                              for e in lexi_lines)


def test_long_answers_are_trimmed_for_listening(store, monkeypatch):
    long = " ".join(f"Sentence number {i} is part of a long answer." for i in range(60))
    monkeypatch.setattr(lexi_session.LexiSession, "message", lambda self, *a, **k: [
        {"type": "transcript", "role": "lexi", "text": long, "spoken_text": long}])
    st, obj = _ask("tell me everything", store)
    assert len(obj["say"]) <= web.ASK_SAY_MAX + 40
    assert obj["say"].endswith("The rest is in the Lexi app.")


@pytest.mark.parametrize("settings,expect", [
    ({"enabled": False}, "switched off"),
    ({"mode": None}, "choose how you want"),
])
def test_off_or_unset_lexi_says_so(tmp_path, settings, expect):
    st_ = SettingsStore(tmp_path / "s2.json")
    patch = {"enabled": True, **({"mode": "both"} if "mode" not in settings else {}),
             **{k: v for k, v in settings.items() if k != "mode"}}
    st_.update("owner", "phone", patch)
    st, obj = _ask("what's on today", st_)
    assert expect in obj["say"], obj


def test_empty_question(store):
    st, obj = _ask("   ", store)
    assert st == 400 and "didn't hear" in obj["say"]


# ---- confirmations: same rules as the app ---------------------------------------
def _with_pending(store, monkeypatch, **kw):
    sess = lexi_session.get_or_create_session(OWNER, "phone", store)
    monkeypatch.setattr(lexi_session.LexiSession, "message", lambda self, *a, **k: [
        {"type": "transcript", "role": "lexi", "text": "Ready to send the invoice to Ana.",
         "spoken_text": "Ready to send the invoice to Ana."}])
    sess.create_pending(tool="email_invoice", summary="Email invoice 1042 to Ana",
                        **kw)
    return sess


def test_action_waits_for_a_spoken_action_phrase(store, monkeypatch):
    _with_pending(store, monkeypatch)
    st, obj = _ask("send Ana her invoice", store)
    assert obj["needs_confirm"] is True and obj["next"] == "confirm"
    assert "send it" in obj["say"] and "cancel" in obj["say"].lower()


@pytest.mark.parametrize("kw", [{"destructive": True}, {"amount_usd": 900}])
def test_deletes_and_big_charges_need_a_tap(store, monkeypatch, kw):
    _with_pending(store, monkeypatch, **kw)
    st, obj = _ask("go ahead", store)
    assert obj["needs_confirm"] is False and obj["next"] == "done"
    assert "needs a tap on Approve in the Lexi app" in obj["say"]


def test_bare_yes_never_approves(store):
    sess = lexi_session.get_or_create_session(OWNER, "phone", store)
    sess.create_pending(tool="email_invoice", summary="Email invoice 1042 to Ana")
    st, obj = _ask("yes", store)
    assert sess.pending_card() is not None                 # still waiting
    assert obj["next"] == "confirm"


def test_cancel_by_voice_holds_the_action(store):
    sess = lexi_session.get_or_create_session(OWNER, "phone", store)
    sess.create_pending(tool="email_invoice", summary="Email invoice 1042 to Ana")
    st, obj = _ask("cancel that", store)
    assert sess.pending_card() is None and obj["next"] == "done"


def test_rate_limited_reply_is_spoken(store):
    for _ in range(web._RATE_LIMITS["/lexi-api/ask"]):
        _ask("how can you help me", store)
    st, obj = _ask("how can you help me", store)
    assert st == 429 and "too fast" in obj["say"]


# ---- router: key -> user, ask path only -------------------------------------------
apm = pytest.importorskip("ai_prowler_mcp")


def test_router_reads_only_lexi_keys_from_bearer():
    sc = lambda v: {"headers": [(b"authorization", v.encode())]}
    assert apm._lexi_assistant_bearer(sc("Bearer lxa_abc")) == "lxa_abc"
    assert apm._lexi_assistant_bearer(sc("Bearer app-token-123")) == ""
    assert apm._lexi_assistant_bearer({"headers": []}) == ""


def test_router_server_identity_uses_current_users_json():
    users = {"users": {
        "tok1": {"name": "Samuel Crew", "role": "field_crew", "status": "active"},
        "tok2": {"name": "Gone User", "role": "manager", "status": "suspended"}}}
    rec = {"id": "k_9", "user_id": "samuel-crew"}
    ident = apm._lexi_server_identity_for_key(rec, users)
    account = ident.pop("account")               # his whole record, for his document scopes (2026-12-23)
    assert account["id"] == "samuel-crew" and account["role"] == "field_crew"
    assert ident == {"id": "samuel-crew", "name": "Samuel Crew", "role": "field_crew",
                     "mode": "server", "assistant_key_id": "k_9", "company_id": ""}
    assert apm._lexi_server_identity_for_key(rec, {**users, "company_id": "acme"})["company_id"] == "acme"    # whose Estimator projects (2026-12-23)
    assert apm._lexi_server_identity_for_key({"id": "k", "user_id": "gone-user"}, users) is None
    assert apm._lexi_server_identity_for_key(None, users) is None
    users["users"]["tok1"]["role"] = "owner_hack"           # unknown role -> least privilege
    assert apm._lexi_server_identity_for_key(rec, users)["role"] == "field_crew"


# ---- voice wording (David, 2026-12-22) ----------------------------------------
def test_siri_answer_never_mentions_the_card_or_tapping():
    """Seen on David's iPhone: Siri read "Plus 17 more on the card. Tap any item on the
    card to open it." A voice answer has no card and nothing to tap."""
    app_text = ("What's pending: 20 things need attention. First, Crabby's New Smyrna job "
                "is 56 days overdue. Plus 17 more on the card. Tap any item on the card to "
                "open it. Nothing has been changed or sent.")
    say = web._speakable_answer([{"type": "transcript", "role": "lexi", "text": app_text}])
    low = say.lower()
    assert "card" not in low and "tap" not in low
    assert "Plus 17 more in the Lexi app." in say
    assert say.endswith("Nothing has been changed or sent.")
    assert "Crabby's New Smyrna job is 56 days overdue." in say


def test_voice_wording_leaves_ordinary_answers_alone():
    for t in ("Your next job is at 9 on Elm Street.",
              "The Smith quote is ready to send.",
              "I scheduled the gutter cleaning for Friday."):
        assert web._voice_wording(t) == t
    assert web._voice_wording("The details are shown below.") == \
        "The details are in the Lexi app."


def test_app_summary_text_still_mentions_the_card():
    """Only the phone voice-assistant answer is reworded; the app keeps its card text."""
    from lexi import summaries
    src = Path(summaries.__file__).read_text(encoding="utf-8")
    assert "more on the card" in src and "Tap any item on the card" in src
