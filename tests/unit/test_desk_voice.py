"""Phone assistant (2026-11-27) — desk_voice, desk_voicemail, desk_voice_quote, desk_voice_relay,
desk_voice_http, desk_voice_settings, desk_voice_store.

Spec: "AI-Prowler Voice Service Desk with Twilio — Design Spec" → Test plan. Every test uses fake
Twilio requests, a scripted fake AI and a fake Whisper: no call is placed and nothing is spent.
"""
import base64
import datetime as dt
import hashlib
import hmac
import json
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import desk_alerts  # noqa: E402
import desk_db  # noqa: E402
import desk_routing  # noqa: E402
import desk_rules as r  # noqa: E402
import desk_transcribe  # noqa: E402
import desk_voice as dv  # noqa: E402
import desk_voice_ai as vai  # noqa: E402
import desk_voice_http as vh  # noqa: E402
import desk_voice_quote as vq  # noqa: E402
import desk_voice_relay as relay  # noqa: E402
import desk_voice_settings as vs  # noqa: E402
import desk_voice_store as store  # noqa: E402
import desk_voicemail as vm  # noqa: E402

BASE = "https://desk.example"
CALLER = "+13865550100"
TOKEN = "test-auth-token"
TEAM = [
    {"id": "owner", "name": "Owner", "role": "owner", "phone": "+13865550001", "email": "owner@x.test"},
    {"id": "bill", "name": "Bill", "role": "staff", "phone": "+13865550002", "email": "bill@x.test"},
    {"id": "sched", "name": "Sam", "role": "staff", "phone": "+13865550003", "email": "sam@x.test"},
    {"id": "backup", "name": "Bea", "role": "staff", "phone": "+13865550004", "email": "bea@x.test"},
    {"id": "nophone", "name": "Nell", "role": "staff", "phone": "", "email": "nell@x.test"},
] + [{"id": f"e{i}", "name": f"Emp{i}", "role": "staff", "phone": f"+1386555{1000 + i}", "email": f"e{i}@x.test"}
     for i in range(10)]


class FakeAI:
    """Scripted replies: a list of dicts (or a fn(system, user) -> dict)."""

    def __init__(self):
        self.replies, self.calls = [], []

    def __call__(self, system, user):
        self.calls.append((system, user))
        nxt = self.replies.pop(0) if self.replies else {"say": "How can I help?", "action": "none", "args": {}}
        if callable(nxt):
            nxt = nxt(system, user)
        return json.dumps(nxt), {"input": 10, "output": 5}


@pytest.fixture
def env(tmp_path, monkeypatch):
    path = str(tmp_path / "tickets_database" / desk_db.DEFAULT_DB_FILENAME)
    desk_db.init_db(path)
    sms = []
    desk_alerts.reset()
    desk_alerts.configure(sms=lambda to, text: sms.append((to, text)) or True,
                          email=lambda to, subj, body: True, team=lambda: TEAM, db_path=lambda: path,
                          base_url=lambda: BASE, business=lambda: "VFS", background=False)
    ai = FakeAI()
    monkeypatch.setattr(vai, "ask_fn", ai)
    monkeypatch.setattr(vs, "team_fn", lambda: TEAM)
    monkeypatch.setattr(desk_routing, "availability_fn", lambda uid: uid != "away")
    monkeypatch.setattr(desk_transcribe, "engine", lambda p, m: "Hi this is Jane, I have a question about my last invoice")
    fetched, deleted = [], []
    monkeypatch.setattr(vm, "fetch_fn", lambda url: fetched.append(url) or b"RIFF....WAVEfake")
    monkeypatch.setattr(vm, "delete_fn", lambda sid: deleted.append(sid) or True)
    monkeypatch.setattr(vm, "background", False)
    yield {"db": path, "sms": sms, "ai": ai, "fetched": fetched, "deleted": deleted}
    desk_alerts.reset()


def settings(env, edition=r.SOLO, **kw):
    vals = {"voice_mode": "assistant", "voice_transfer_number": "+13865559999", "voice_transfer_hours": [0, 24]}
    vals.update(kw)
    desk_db.set_settings(env["db"], vals, edition=edition)


def call(env, sid="CA1", edition=r.SOLO, frm=CALLER, team_phones=()):
    return dv.incoming(env["db"], {"CallSid": sid, "From": frm, "To": "+18336337812"}, edition=edition,
                       base_url=BASE, business="VFS", team_phones=team_phones)


def say(env, text="", digits="", sid="CA1", edition=r.SOLO, now=None):
    return dv.gathered(env["db"], {"CallSid": sid, "SpeechResult": text, "Digits": digits}, edition=edition,
                       base_url=BASE, business="VFS", now=now)


def sign(url, params):
    s = url + "".join(k + params[k] for k in sorted(params))
    return base64.b64encode(hmac.new(TOKEN.encode(), s.encode(), hashlib.sha1).digest()).decode()


# ── security ───────────────────────────────────────────────────────────────────

def test_webhook_signature_valid_wrong_missing(env):
    settings(env)
    p = {"CallSid": "CAsig", "From": CALLER, "To": "+18336337812"}
    url = BASE + "/voice-webhook"
    kw = dict(url=url, auth_token=TOKEN, db=env["db"], edition=r.SOLO, base_url=BASE, business="VFS")
    st, ct, body = vh.handle("/voice-webhook", p, signature=sign(url, p), **kw)
    assert st == 200 and ct == b"text/xml" and b"<Gather" in body
    for bad in ("nonsense", ""):
        p2 = dict(p, CallSid="CAbad" + bad)
        st, _ct, _b = vh.handle("/voice-webhook", p2, signature=bad, **kw)
        assert st == 403
        assert store.get(env["db"], "CAbad" + bad) is None          # nothing saved


def test_no_auth_token_means_refused(env):
    settings(env)
    st, _c, _b = vh.handle("/voice-webhook", {"CallSid": "X"}, signature="x", url=BASE, auth_token="",
                           db=env["db"], edition=r.SOLO)
    assert st == 403


# ── consent and greeting ───────────────────────────────────────────────────────

def test_greeting_notice_before_first_gather(env):
    settings(env, voice_voicemail=True)
    twiml = call(env)
    say_at, gather_at = twiml.index("<Say>"), twiml.index("<Gather")
    assert say_at < gather_at
    first_say = twiml[say_at:twiml.index("</Say>")]
    assert "recorded and transcribed" in first_say and "person" in first_say and "message" in first_say


def test_custom_greeting_still_gets_the_notice(env):
    settings(env, voice_greeting="Hello from Vavro Field Services!")
    twiml = call(env)
    assert "recorded and transcribed" in twiml.split("<Gather")[0]


def test_declining_recording_keeps_nothing(env):
    # transfer hours that never include right now, so the decline files a call-back (real clock —
    # a faked "now" hours away from the call's start trips the call time limit instead)
    settings(env, voice_transfer_hours=[20, 21] if dt.datetime.now().hour < 12 else [1, 2])
    call(env)
    say(env, "my gutters are full")
    out = say(env, "please don't record me")
    c = store.get(env["db"], "CA1")
    assert c["declined"] == 1 and store.turns(env["db"], "CA1") == []
    t = desk_db.get_ticket(env["db"], c["ticket_id"])
    assert "gutters" not in t["description"] and "<Hangup/>" in out


def test_mode_off_says_so_and_hangs_up(env):
    out = call(env)
    assert "<Hangup/>" in out and "<Gather" not in out
    assert store.get(env["db"], "CA1")["outcome"] == "off"


def test_rate_limit_per_number(env):
    settings(env, voice_calls_per_hour=1)
    call(env, "CA1")
    out = call(env, "CA2")
    assert "can't take more calls" in out and store.get(env["db"], "CA2")["outcome"] == "rate_limited"


# ── tickets ────────────────────────────────────────────────────────────────────

def test_new_caller_files_after_read_back_yes(env):
    settings(env)
    env["ai"].replies = [{"say": "", "action": "propose_ticket",
                          "args": {"title": "Gutter cleaning", "details": "clean the gutters at the front"}}]
    call(env)
    out = say(env, "I need my gutters cleaned")
    # 2026-12-01: a new caller is asked their name and the number to call back before the read-back
    assert "May I have your name" in out
    out = say(env, "My name is Jane Smith.")
    assert "Is 3 8 6, 5 5 5, 0 1 0 0 the best number to call you back?" in out and 'finishOnKey="#"' in out
    out = say(env, "yes")
    assert ("Here's what I have: Jane Smith, call back at 3 8 6, 5 5 5, 0 1 0 0. clean the gutters at the front"
            in out and "yes or no" in out)
    assert desk_db.list_tickets(env["db"]) == []                 # nothing filed before the yes
    out = say(env, "yes please")
    tickets = desk_db.list_tickets(env["db"])
    assert len(tickets) == 1 and tickets[0]["source"] == "phone" and tickets[0]["title"] == "Gutter cleaning"
    assert desk_db.get_contact(env["db"], tickets[0]["contact_id"])["name"] == "Jane Smith"
    assert dv._spell("T-0001") in out
    d = desk_db.get_ticket_detail(env["db"], "T-0001", edition=r.SOLO)
    note = [m for m in d["messages"] if m["channel"] == "voice"]
    assert note and note[0]["visibility"] == "internal" and "I need my gutters cleaned" in note[0]["body"]
    assert store.get(env["db"], "CA1")["outcome"] == "ticket_filed"


def test_status_link_text_after_filing(env):
    settings(env)
    env["ai"].replies = [{"say": "", "action": "propose_ticket", "args": {"details": "wash the driveway"}}]
    call(env)
    say(env, "driveway")
    say(env, "Jane Smith")
    say(env, "yes")                                               # the call-back number
    say(env, "yes")                                               # the read-back
    say(env, "yes send it")
    assert any("/support/t/" in text for to, text in env["sms"] if to.endswith("5550100"))


def test_caller_with_open_ticket_adds_a_note(env):
    settings(env)
    c = desk_db.upsert_contact(env["db"], name="Lopez", phone=CALLER)
    t = desk_db.create_ticket(env["db"], title="Streaks", contact_id=c["contact_id"], edition=r.SOLO)
    env["ai"].replies = [{"say": "", "action": "add_note", "args": {"text": "The gate code is 1234"}}]
    call(env)
    out = say(env, "tell them the gate code is 1234")
    assert "added that to your request " + dv._spell("T-0001") in out
    d = desk_db.get_ticket_detail(env["db"], t["ticket_id"], edition=r.SOLO)
    assert d["messages"][-1]["body"] == "The gate code is 1234" and d["messages"][-1]["visibility"] == "public"
    assert len(desk_db.list_tickets(env["db"])) == 1


def test_read_back_no_twice_files_callback(env):
    settings(env)
    pt = {"say": "", "action": "propose_ticket", "args": {"details": "something"}}
    env["ai"].replies = [pt, pt]
    call(env)
    say(env, "I need help")
    say(env, "Jane Smith")
    say(env, "yes")
    say(env, "no that's wrong")
    assert "Here's what I have: Jane Smith" in say(env, "something else")   # name and number kept on a re-do
    out = say(env, "no")
    t = desk_db.list_tickets(env["db"])[0]
    assert t["title"].startswith("Call back") and "<Hangup/>" in out


def test_team_phone_is_not_a_customer(env):
    settings(env, voice_voicemail=True, voice_unrouted_to="")
    env["ai"].replies = [{"say": "", "action": "propose_ticket", "args": {"details": "x"}}]
    call(env, team_phones=[CALLER])
    out = say(env, "open a ticket")
    assert "<Record" in out and desk_db.list_tickets(env["db"]) == []


def test_ai_unavailable_falls_back_to_callback(env, monkeypatch):
    settings(env)
    monkeypatch.setattr(vai, "ask_fn", None)
    monkeypatch.setattr(vai, "ready", lambda s, e: (False, "no Agent API Key is saved"))
    call(env)
    out = say(env, "hello")
    # 2026-12-01: a message (recorded, to the owner on a personal install) - not "I can't help with that right now"
    assert "<Record" in out and "take a message" in out and desk_db.list_tickets(env["db"]) == []


def test_ai_unavailable_with_nowhere_for_a_message_files_callback(env, monkeypatch):
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24],
           voice_unrouted_to="", voice_voicemail=False,
           voice_topics=[dict(t, employee="", backup="") for t in vs.DEFAULT_TOPICS])
    monkeypatch.setattr(vai, "ask_fn", None)
    monkeypatch.setattr(vai, "ready", lambda s, e: (False, "no Agent API Key is saved"))
    call(env, edition=r.BUSINESS)
    out = say(env, "hello", edition=r.BUSINESS)
    assert "<Hangup/>" in out and desk_db.list_tickets(env["db"])[0]["title"].startswith("Call back")


def test_ai_cannot_say_a_price_itself(env):
    settings(env)
    env["ai"].replies = [{"say": "That will be $75.", "action": "none", "args": {}}]
    call(env)
    out = say(env, "how much?")
    assert "$75" not in out and "don't want to guess" in out and "work out the price" not in out


def test_silence_is_asked_again_three_times_then_a_message(env):
    # 2026-12-01 (David): a quiet caller is asked "still there?", 3 tries, then a recorded message
    settings(env)
    call(env)
    assert "Are you still there? Is there anything else I can help you with?" in say(env, "")
    assert "I'm still here" in say(env, "")
    out = say(env, "")
    assert "having trouble understanding you" in out and "<Record" in out and "<Hangup/>" not in out
    st = store.get(env["db"], "CA1")["state"]
    assert st["heard_poorly"] is True and st["miss_why"][-1] == "nothing was heard"
    assert desk_db.list_tickets(env["db"]) == []                 # no call-back ticket for the owner


# ── identity and privacy ───────────────────────────────────────────────────────

def test_status_needs_the_texted_code(env):
    settings(env)
    c = desk_db.upsert_contact(env["db"], name="Lopez", phone=CALLER)
    t = desk_db.create_ticket(env["db"], title="Streaks on windows", contact_id=c["contact_id"], edition=r.SOLO)
    desk_db.add_message(env["db"], t["ticket_id"], "SECRET internal note about Bob Smithson", edition=r.SOLO,
                        visibility="internal")
    env["ai"].replies = [{"say": "", "action": "status", "args": {}}]
    call(env)
    out = say(env, "what's my status")
    assert "6-digit code" in out and "Streaks" not in out
    code = next(text for to, text in env["sms"] if "code" in text).split("is ")[1][:6]
    out = say(env, digits="000000" if code != "000000" else "111111")
    assert "didn't match" in out and "Streaks" not in out
    out = say(env, digits=code)
    assert "Streaks on windows" in out and "SECRET" not in out and "Smithson" not in out


# ── transfer ───────────────────────────────────────────────────────────────────

def test_person_or_zero_transfers_in_hours(env):
    settings(env)
    call(env)
    out = say(env, "can I talk to a person")
    assert "<Dial" in out and "+13865559999" in out
    call(env, "CA2", frm="+13865550111")
    assert "<Dial" in say(env, digits="0", sid="CA2")


def test_transfer_after_hours_files_callback(env):
    settings(env, voice_transfer_hours=[20, 21] if dt.datetime.now().hour < 12 else [1, 2])   # never now
    call(env)
    out = say(env, "representative")
    assert "<Dial" not in out and "call you back" in out
    assert desk_db.list_tickets(env["db"])[0]["title"].startswith("Call back")


def test_unanswered_transfer_offers_voicemail(env):
    settings(env, voice_voicemail=True)
    call(env)
    say(env, "agent")
    out = dv.dial_done(env["db"], {"CallSid": "CA1", "DialCallStatus": "no-answer"}, edition=r.SOLO, base_url=BASE)
    assert "<Record" in out


# ── voicemail (server) ─────────────────────────────────────────────────────────

def server(env, **kw):
    topics = [dict(t, employee="", backup="") for t in vs.DEFAULT_TOPICS]
    topics[2].update(employee="bill", backup="backup")       # Billing and payments
    vals = {"voice_mode": "messages", "voice_voicemail": True, "voice_unrouted_to": "sched", "voice_topics": topics}
    vals.update(kw)
    desk_db.set_settings(env["db"], vals, edition=r.BUSINESS)


def voicemail(env, sid="VM1", frm=CALLER, edition=r.BUSINESS):
    store.start(env["db"], sid, from_number=frm)
    return vm.process(env["db"], sid, "https://api.twilio.com/2010-04-01/Accounts/AC/Recordings/RE1", "RE1",
                      edition=edition, base_url=BASE, business="VFS")


def test_messages_mode_records_without_twilio_transcription(env):
    server(env)
    out = call(env, edition=r.BUSINESS)
    assert "<Record" in out and "transcribe" not in out.lower().split("<record")[1]
    assert "recorded and transcribed" in out.split("<Record")[0]


def test_voicemail_routed_by_topic_assigned_and_texted(env):
    server(env)
    env["ai"].replies = [{"summary": "billing question about last invoice", "topic": "Billing and payments",
                          "name": "Jane", "urgent": False}]
    res = voicemail(env)
    t = desk_db.get_ticket(env["db"], res["ticket_id"])
    assert t["assignee"] == "bill" and res["texted"] == ["bill"]
    assert any(to == "+13865550002" and "billing question" in text for to, text in env["sms"])
    assert env["deleted"] == ["RE1"]                             # gone from Twilio
    assert Path(store.get(env["db"], "VM1")["recording_path"]).exists()   # kept here
    d = desk_db.get_ticket_detail(env["db"], t["ticket_id"], edition=r.BUSINESS)
    assert any(m["channel"] == "voice" and "last invoice" in m["body"] for m in d["messages"])


def test_unknown_topic_goes_to_unrouted_handler_not_owner(env):
    server(env)
    env["ai"].replies = [{"summary": "something odd", "topic": "Weather chat", "urgent": False}]
    res = voicemail(env)
    t = desk_db.get_ticket(env["db"], res["ticket_id"])
    assert t["assignee"] == "sched" and res["texted"] == ["sched"]
    assert not any(to == "+13865550001" for to, _t in env["sms"])   # never the owner unless chosen


def test_unavailable_employee_goes_to_backup(env, monkeypatch):
    server(env)
    monkeypatch.setattr(desk_routing, "availability_fn", lambda uid: uid != "bill")
    env["ai"].replies = [{"summary": "invoice", "topic": "Billing and payments", "urgent": False}]
    res = voicemail(env)
    assert desk_db.get_ticket(env["db"], res["ticket_id"])["assignee"] == "backup" and res["texted"] == ["backup"]


def test_neither_available_goes_to_unrouted(env, monkeypatch):
    server(env)
    monkeypatch.setattr(desk_routing, "availability_fn", lambda uid: uid not in ("bill", "backup"))
    env["ai"].replies = [{"summary": "invoice", "topic": "Billing and payments", "urgent": False}]
    res = voicemail(env)
    assert desk_db.get_ticket(env["db"], res["ticket_id"])["assignee"] == "sched"


def test_urgent_texts_both_and_watches(env):
    server(env, voice_urgent_to="owner")
    env["ai"].replies = [{"summary": "water leaking", "topic": "Billing and payments", "urgent": True}]
    res = voicemail(env)
    assert set(res["texted"]) == {"bill", "owner"}
    t = desk_db.get_ticket(env["db"], res["ticket_id"])
    assert t["assignee"] == "bill" and t["priority"] == "P2"
    assert any(w["email"] == "owner@x.test" for w in desk_db.list_watchers(env["db"], t["ticket_id"]))


def test_whisper_missing_files_not_transcribed_to_unrouted(env, monkeypatch):
    server(env)

    def boom(p, m):
        raise desk_transcribe.Unavailable("not installed")
    monkeypatch.setattr(desk_transcribe, "engine", boom)
    res = voicemail(env)
    assert res["status"] == "not transcribed"
    assert desk_db.get_ticket(env["db"], res["ticket_id"])["assignee"] == "sched"


def test_each_of_ten_topics_goes_to_its_own_employee(env):
    topics = [dict(t, employee=f"e{i}", backup="") for i, t in enumerate(vs.DEFAULT_TOPICS)]
    server(env, voice_topics=topics)
    for i, t in enumerate(vs.DEFAULT_TOPICS):
        env["ai"].replies = [{"summary": f"about {t['name']}", "topic": t["name"], "urgent": False}]
        res = voicemail(env, sid=f"VM{i}", frm=f"+1386555{2000 + i}")
        assert desk_db.get_ticket(env["db"], res["ticket_id"])["assignee"] == f"e{i}"
        assert res["texted"] == [f"e{i}"]


def test_topic_without_employee_goes_to_unrouted(env):
    server(env)
    env["ai"].replies = [{"summary": "new quote", "topic": "New service or quote", "urgent": False}]
    res = voicemail(env)
    assert desk_db.get_ticket(env["db"], res["ticket_id"])["assignee"] == "sched"


def test_unrouted_queue(env):
    desk_routing.upsert_queue(env["db"], "office", name="Office", members=["sched"], actor=None, edition=r.BUSINESS)
    server(env, voice_unrouted_to="queue:office")
    env["ai"].replies = [{"summary": "?", "topic": "", "urgent": False}]
    res = voicemail(env)
    t = desk_db.get_ticket(env["db"], res["ticket_id"])
    assert t["queue_id"] == "office"


def test_personal_mode_everything_to_owner(env):
    desk_db.set_settings(env["db"], {"voice_mode": "messages", "voice_voicemail": True,
                                     "alert_phone": "+13865550001"}, edition=r.SOLO)
    env["ai"].replies = [{"summary": "invoice", "topic": "Billing and payments", "urgent": False}]
    res = voicemail(env, edition=r.SOLO)
    assert desk_db.get_ticket(env["db"], res["ticket_id"])["assignee"] == "owner"
    assert res["texted"] == ["owner"] and env["sms"][-1][0] == "+13865550001"
    system = env["ai"].calls[-1][0]
    assert "Billing and payments" not in system                  # no topic lookup in personal mode


def test_recording_webhook_answers_before_processing(env, monkeypatch):
    server(env)
    gate = threading.Event()
    monkeypatch.setattr(vm, "background", True)
    monkeypatch.setattr(vm, "process", lambda *a, **k: gate.wait(5))
    t0 = time.time()
    vm.on_recording(env["db"], {"CallSid": "VMx", "RecordingUrl": "u", "RecordingSid": "R"}, edition=r.BUSINESS)
    assert time.time() - t0 < 1
    gate.set()


# ── settings ───────────────────────────────────────────────────────────────────

def test_voicemail_needs_unrouted_handler_on_server(env):
    with pytest.raises(desk_db.DeskError, match="Default person"):
        desk_db.set_settings(env["db"], {"voice_mode": "messages", "voice_voicemail": True}, edition=r.BUSINESS)
    assert desk_db.get_settings(env["db"])["voice_mode"] == "off"


def test_personal_mode_needs_no_unrouted_handler(env):
    desk_db.set_settings(env["db"], {"voice_mode": "messages", "voice_voicemail": True}, edition=r.SOLO)


def test_employee_without_mobile_allowed_for_topics_and_default(env):
    """2026-12-02 (David): a website-only business may have no texting - a topic person or the Default
    needn't have a mobile number (the ticket is assigned to them in the app). The urgent copy is a text, so
    it still needs one; someone not on the team is still refused."""
    topics = [dict(t, employee="", backup="") for t in vs.DEFAULT_TOPICS]
    topics[0]["employee"] = "nophone"
    desk_db.set_settings(env["db"], {"voice_topics": topics}, edition=r.BUSINESS)
    desk_db.set_settings(env["db"], {"voice_unrouted_to": "nophone"}, edition=r.BUSINESS)
    with pytest.raises(desk_db.DeskError, match="no mobile number"):
        desk_db.set_settings(env["db"], {"voice_urgent_to": "nophone"}, edition=r.BUSINESS)
    with pytest.raises(desk_db.DeskError, match="isn't on the team"):
        desk_db.set_settings(env["db"], {"voice_unrouted_to": "ghost"}, edition=r.BUSINESS)


def test_route_need_phone(env):
    """The phone still skips a topic person with no mobile (they get a text); the website doesn't."""
    import desk_voicemail as vm
    topics = [dict(t, employee="", backup="") for t in vs.DEFAULT_TOPICS]
    topics[1]["employee"] = "nophone"                     # Scheduling
    s = {"voice_topics": topics, "voice_unrouted_to": "owner"}
    assert vm.route(s, "Scheduling", r.BUSINESS)["via"] == "default"
    web = vm.route(s, "Scheduling", r.BUSINESS, need_phone=False)
    assert (web["assignee"], web["via"], web["topic"]) == ("nophone", "employee", "Scheduling")


def test_bad_settings_refused(env):
    with pytest.raises(desk_db.DeskError, match="transfer number"):
        desk_db.set_settings(env["db"], {"voice_mode": "assistant"}, edition=r.SOLO)
    with pytest.raises(desk_db.DeskError, match="2,000"):
        desk_db.set_settings(env["db"], {"voice_house_rules": "x" * 2001}, edition=r.SOLO)
    with pytest.raises(desk_db.DeskError, match="at least 10"):
        desk_db.set_settings(env["db"], {"voice_topics": vs.DEFAULTS["voice_topics"][:9]}, edition=r.SOLO)


# ── transcripts and retention ──────────────────────────────────────────────────

def test_transcript_kept_in_order_and_purged(env):
    settings(env)
    call(env)
    say(env, "first thing")
    say(env, "second thing")
    whos = [t["who"] for t in store.turns(env["db"], "CA1")]
    assert whos[0] == "assistant" and "caller" in whos
    assert store.purge_old(env["db"], 1, now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3)) == 1
    assert store.get(env["db"], "CA1") is None and store.turns(env["db"], "CA1") == []


# ── Try it ─────────────────────────────────────────────────────────────────────

def test_try_it_writes_nothing(env):
    settings(env)
    env["ai"].replies = [{"say": "", "action": "propose_ticket", "args": {"details": "monthly window cleaning"}}]
    out = dv.rehearse(env["db"], [], "I want monthly window cleaning", edition=r.SOLO, business="VFS")
    assert "monthly window cleaning" in out["say"] and "file a ticket" in out["would"]
    assert desk_db.list_tickets(env["db"]) == [] and store.list_calls(env["db"]) == [] and env["sms"] == []


def test_try_it_pretend_existing_customer(env):
    settings(env)
    c = desk_db.upsert_contact(env["db"], name="Lopez", phone=CALLER)
    desk_db.create_ticket(env["db"], title="Streaks", contact_id=c["contact_id"], edition=r.SOLO)
    dv.rehearse(env["db"], [], "hi", edition=r.SOLO, pretend_caller=c["contact_id"])
    assert "Lopez" in env["ai"].calls[-1][0] and "Streaks" in env["ai"].calls[-1][0]


def test_house_rules_reach_the_ai(env):
    settings(env, voice_house_rules="Don't book anything over two stories; make a callback ticket.")
    call(env)
    say(env, "three story house")
    system = env["ai"].calls[-1][0]
    assert "over two stories" in system
    assert system.count("over two stories") == 1                       # once, not twice


def test_house_rules_come_before_the_business_info(env, monkeypatch):
    import desk_agent_settings as das
    monkeypatch.setattr(das, "ask_context_text", lambda db, n: "We are open 8 to 5. " * 200)
    s = dict(desk_db.get_settings(env["db"]), voice_house_rules="Never book on Sundays.")
    p = dv.system_prompt(env["db"], s, r.SOLO, {"known": False})
    assert "HOUSE RULES from the business owner" in p
    assert p.index("Never book on Sundays.") < p.index("BUSINESS INFO (answer")
    assert "HOUSE RULES" not in dv.system_prompt(env["db"], dict(s, voice_house_rules=""), r.SOLO, {"known": False})


def test_try_it_follows_unsaved_house_rules(env):
    settings(env)                                                        # nothing saved in the box
    env["ai"].replies = [{"say": "We don't book Sundays.", "action": "none", "args": {}}]
    gp.try_turn(env["db"], [], "Can you come Sunday?", r.SOLO,
                overrides=gp.screen_values({"voice_house_rules": "  Never book on Sundays.  "}, r.SOLO))
    assert "Never book on Sundays." in env["ai"].calls[-1][0]


# ── quotes and scheduling (Phase 3) ────────────────────────────────────────────

SVC = {"code": "WIN", "name": "Window cleaning", "base": 100.0, "minutes": 120,
       "rule": {"questions": [{"id": "windows", "ask": "How many windows?", "kind": "count", "each": 5, "included": 10},
                              {"id": "screens", "ask": "Screens too?", "kind": "yesno", "add": 25}],
                "plans": {"one_time": 0, "monthly": 10}, "max_discount_pct": 20, "floor_price": 100}}


@pytest.fixture
def quoting(env, monkeypatch):
    monkeypatch.setattr(vq, "catalog", lambda db, s: [SVC])
    # 2026-12-03: times come after the address is checked - no map lookups in these tests (no area set: all in)
    monkeypatch.setattr(vq, "known_address", lambda contact: None)
    monkeypatch.setattr(vq, "screen_address", lambda s, a: (True, "no service area set", None))
    # 2026-12-16: the phone books only while 'Book a service' is on in Choices on the page
    desk_db.set_setting(env["db"], "booking_paths", ["book", "problem"], edition=r.SOLO)
    return env


ADDR = {"street": "12 Oak St", "zip": "32168"}     # the caller already said it; offer_times reads it back


def test_price_is_computed_not_spoken_by_ai(quoting):
    p = vq.price(SVC, {"windows": 25, "screens": True}, "monthly")
    assert p["list"] == 100 + 15 * 5 + 25 and p["price"] == round(200 * 0.9, 2)
    assert vq.parse_answer(SVC["rule"]["questions"][0], "about twenty five") == 25


def test_quote_asks_sizing_then_speaks_prices(quoting):
    settings(quoting)
    quoting["ai"].replies = [{"say": "", "action": "quote", "args": {"service": "WIN", "answers": {}}}]
    call(quoting)
    assert "How many windows?" in say(quoting, "how much for window cleaning")
    assert "Screens too?" in say(quoting, "25")
    out = say(quoting, "yes")
    assert "$200 a visit" in out and "$180 a visit" in out


def test_counteroffer_inside_limit_and_below_floor(quoting):
    settings(quoting, voice_negotiation="counteroffers", voice_negotiation_steps=2)
    quoting["ai"].replies = [{"say": "", "action": "quote", "args": {"service": "WIN",
                                                                      "answers": {"windows": 10, "screens": False}}},
                             {"say": "", "action": "counter", "args": {"amount": 90}},
                             {"say": "", "action": "counter", "args": {"amount": 85}},
                             {"say": "", "action": "counter", "args": {"amount": 50}}]
    call(quoting)
    say(quoting, "price for windows")                            # $100 list; floor = max(100, 80) = 100
    assert "come down to" in say(quoting, "how about 90")
    out = say(quoting, "85?")
    assert "best price" in out
    out = say(quoting, "50 dollars")
    assert "pass your offer" in out
    assert store.get(quoting["db"], "CA1")["state"]["quote"]["needs_approval"] is True


def test_firm_price_takes_no_discount(quoting):
    settings(quoting, voice_negotiation="firm")
    quoting["ai"].replies = [{"say": "", "action": "quote", "args": {"service": "WIN",
                                                                      "answers": {"windows": 10, "screens": False}}},
                             {"say": "", "action": "counter", "args": {"amount": 60}}]
    call(quoting)
    say(quoting, "windows")
    out = say(quoting, "60?")
    assert "$100 a visit is our price" in out


def test_site_visit_service_gets_no_phone_price(quoting, monkeypatch):
    svc = dict(SVC, rule=dict(SVC["rule"], site_visit=True))
    monkeypatch.setattr(vq, "catalog", lambda db, s: [svc])
    settings(quoting)
    quoting["ai"].replies = [{"say": "", "action": "quote", "args": {"service": "WIN"}}]
    call(quoting)
    out = say(quoting, "price?")
    assert "estimate visit" in out and "$" not in out


def test_no_phone_booking_while_book_a_service_is_off(quoting, monkeypatch):
    """2026-12-16 (David): a business that doesn't book can't get a booking by phone either. Prices are still
    quoted; no time is offered or held, and an agreed quote becomes a request to schedule, not a booking."""
    import booking_flow
    monkeypatch.setattr(booking_flow, "windows", lambda *a, **k: pytest.fail("no times may be looked up"))
    monkeypatch.setattr(booking_flow, "hold_for_checkout", lambda *a, **k: pytest.fail("no time may be held"))
    desk_db.set_setting(quoting["db"], "booking_paths", ["buy", "problem"], edition=r.SOLO)
    settings(quoting)
    quoting["ai"].replies = [{"say": "", "action": "quote", "args": {"service": "WIN",
                                                                      "answers": {"windows": 10, "screens": False}}},
                             {"say": "", "action": "offer_times", "args": {"service": "WIN", **ADDR}},
                             {"say": "", "action": "pick_time", "args": {"choice": "first"}}]
    call(quoting)
    assert "$100 a visit" in say(quoting, "price for windows")            # prices still quoted
    for words in ("when can you come", "the first one"):
        out = say(quoting, words)
        assert "don't book visits over the phone" in out and "call you back" in out
    assert "hold" not in store.get(quoting["db"], "CA1")["state"].get("quote", {})
    s = desk_db.get_settings(quoting["db"])
    assert "BOOKING IS OFF" in dv.system_prompt(quoting["db"], s, r.SOLO, {"known": False})
    said, would = vq.preview(quoting["db"], s, {"action": "offer_times", "args": {}}, {})
    assert "don't book visits" in said and "Book a service" in would


def test_site_visit_offers_a_call_back_while_booking_is_off(quoting, monkeypatch):
    svc = dict(SVC, rule=dict(SVC["rule"], site_visit=True))
    monkeypatch.setattr(vq, "catalog", lambda db, s: [svc])
    desk_db.set_setting(quoting["db"], "booking_paths", ["problem"], edition=r.SOLO)
    settings(quoting)
    quoting["ai"].replies = [{"say": "", "action": "quote", "args": {"service": "WIN"}}]
    call(quoting)
    out = say(quoting, "price?")
    assert "call you back to arrange that" in out and "estimate visit" not in out and "$" not in out


def test_only_open_windows_offered_and_held(quoting, monkeypatch):
    import booking_flow
    wins = [{"key": "2026-12-01T08:00-10:00", "label": "Tue 01 Dec, 8–10"},
            {"key": "2026-12-02T08:00-10:00", "label": "Wed 02 Dec, 8–10"}]
    monkeypatch.setattr(booking_flow, "windows", lambda *a, **k: wins)
    held = []
    monkeypatch.setattr(booking_flow, "hold_for_checkout",
                        lambda jdb, s, code, key, **k: held.append(key) or {"hold_id": "H1", "service_code": code})
    monkeypatch.setattr(booking_flow, "label_of", lambda key: key)
    monkeypatch.setattr(vq, "_jobs_db", lambda: "jobs.db")
    settings(quoting)
    quoting["ai"].replies = [{"say": "", "action": "offer_times", "args": {"service": "WIN", **ADDR}},
                             {"say": "", "action": "pick_time", "args": {"choice": "second"}}]
    call(quoting)
    out = say(quoting, "when can you come")
    assert "12 Oak St" in out and "3 2 1 6 8" in out and "Is that right?" in out and "Tue 01 Dec" not in out
    out = say(quoting, "yes")
    assert "Tue 01 Dec" in out and "Wed 02 Dec" in out
    out = say(quoting, "the second one")
    assert held == ["2026-12-02T08:00-10:00"] and "Shall I book that?" in out


def test_phone_asks_the_address_and_turns_away_one_outside_the_area(quoting, monkeypatch):
    """2026-12-03 (David: "if someone books a service and they're 100 miles away obviously you can't get to that
    booking"): the address is asked, read back and checked before any time; outside the area: no time, a call back."""
    import booking_flow
    wins = [{"key": "2026-12-07T09:00-11:00", "label": "Mon 07 Dec, 9–11"}]
    monkeypatch.setattr(booking_flow, "windows", lambda *a, **k: wins)
    monkeypatch.setattr(booking_flow, "hold_for_checkout", lambda *a, **k: pytest.fail("no time may be held"))
    checked = []
    monkeypatch.setattr(vq, "screen_address", lambda s, a: checked.append(a) or
                        (False, "45.0 miles away — outside the 10-mile area", None))
    settings(quoting)
    quoting["ai"].replies = [{"say": "", "action": "offer_times", "args": {"service": "WIN"}}]
    call(quoting)
    out = say(quoting, "when can you come")
    assert "address for the visit" in out and "Mon 07 Dec" not in out and 'numDigits="5"' in out   # ZIP by keypad too
    out = say(quoting, "5 Main Street Orlando")
    assert "ZIP code" in out
    out = say(quoting, "", digits="32801")
    assert "5 Main Street Orlando, ZIP 3 2 8 0 1" in out and "Is that right?" in out
    out = say(quoting, "yes")
    assert checked == [{"street": "5 Main Street Orlando", "zip": "32801", "city": "", "state": ""}]
    assert "outside the area" in out and "Mon 07 Dec" not in out and "anything else" in out.lower()
    t = desk_db.list_tickets(quoting["db"])[0]
    assert t["title"].endswith("(outside service area)")
    d = desk_db.get_ticket_detail(quoting["db"], t["ticket_id"], edition=r.SOLO)
    assert "outside the 10-mile area" in d["description"] and "No time was offered" in d["description"]


def test_a_returning_caller_confirms_the_address_on_file(quoting, monkeypatch):
    import booking_flow
    wins = [{"key": "2026-12-07T09:00-11:00", "label": "Mon 07 Dec, 9–11"}]
    monkeypatch.setattr(booking_flow, "windows", lambda *a, **k: wins)
    monkeypatch.setattr(vq, "known_address", lambda contact: {"street": "12 Oak St", "city": "New Smyrna Beach",
                                                             "state": "FL", "zip": "32168"})
    settings(quoting)
    quoting["ai"].replies = [{"say": "", "action": "offer_times", "args": {"service": "WIN"}}]
    call(quoting)
    out = say(quoting, "can you come next week")
    assert "Is the visit at 12 Oak St, New Smyrna Beach, ZIP 3 2 1 6 8?" in out
    out = say(quoting, "yes that's right")
    assert "Mon 07 Dec" in out
    assert store.get(quoting["db"], "CA1")["state"]["quote"]["address"]["street"] == "12 Oak St"


def test_phone_booking_goes_to_the_scheduling_topic_not_every_manager(quoting, monkeypatch):
    # 2026-12-02 (David: a phone booking went to David AND Vicki - it was filed with no one assigned)
    import booking_flow
    wins = [{"key": "2026-12-03T09:00-11:00", "label": "Thu 03 Dec, 9–11"}]
    monkeypatch.setattr(booking_flow, "windows", lambda *a, **k: wins)
    monkeypatch.setattr(booking_flow, "hold_for_checkout",
                        lambda jdb, s, code, key, **k: {"hold_id": "H1", "service_code": code})
    monkeypatch.setattr(booking_flow, "label_of", lambda key: key)
    monkeypatch.setattr(vq, "_jobs_db", lambda: "jobs.db")
    topics = [dict(t, employee="", backup="") for t in vs.DEFAULT_TOPICS]
    sched = next(t for t in topics if t["name"] == "Scheduling")
    sched["employee"] = "backup"                                          # Bea handles scheduling
    server(quoting, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24],
           voice_topics=topics)
    quoting["ai"].replies = [{"say": "", "action": "quote", "args": {"service": "WIN",
                                                                      "answers": {"windows": 10, "screens": False}}},
                             {"say": "", "action": "offer_times", "args": {"service": "WIN", **ADDR}},
                             {"say": "", "action": "pick_time", "args": {"choice": "first"}},
                             {"say": "", "action": "agree", "args": {}}]
    call(quoting, edition=r.BUSINESS)
    for words in ("price for windows", "when can you come", "yes", "the first one"):
        say(quoting, words, edition=r.BUSINESS)
    say(quoting, "yes", edition=r.BUSINESS)
    t = desk_db.list_tickets(quoting["db"])[0]
    assert t["title"].startswith("Phone quote") and t["assignee"] == "backup"
    d = desk_db.get_ticket_detail(quoting["db"], t["ticket_id"], edition=r.BUSINESS)
    assert any("AI routing: TOPIC MATCH: Scheduling" in m["body"] for m in d["messages"])


def test_booking_yes_answers_before_the_slow_text_is_sent(quoting, monkeypatch):
    """2026-12-02 (David: booked T-0027, then "application error" - Twilio 11200, 15 s total timeout on the "Yes." turn).
    The terms text may wait up to 15 s; the call must get its answer without waiting for it."""
    import threading
    import time
    import booking_flow
    import desk_alerts
    wins = [{"key": "2026-12-07T09:00-11:00", "label": "Mon 07 Dec, 9–11"}]
    monkeypatch.setattr(booking_flow, "windows", lambda *a, **k: wins)
    monkeypatch.setattr(booking_flow, "hold_for_checkout",
                        lambda jdb, s, code, key, **k: {"hold_id": "H1", "service_code": code})
    monkeypatch.setattr(booking_flow, "label_of", lambda key: key)
    monkeypatch.setattr(vq, "_jobs_db", lambda: "jobs.db")
    server(quoting, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24])
    quoting["ai"].replies = [{"say": "", "action": "quote", "args": {"service": "WIN",
                                                                      "answers": {"windows": 10, "screens": False}}},
                             {"say": "", "action": "offer_times", "args": {"service": "WIN", **ADDR}},
                             {"say": "", "action": "pick_time", "args": {"choice": "first"}},
                             {"say": "", "action": "agree", "args": {}}]
    sent = threading.Event()

    def slow_sms(to, text):
        time.sleep(3)
        sent.set()
        return True
    monkeypatch.setattr(dv, "_sms", slow_sms)
    monkeypatch.setattr(dv, "_opted_out", lambda phone: False)
    call(quoting, edition=r.BUSINESS)
    for words in ("price for windows", "when can you come", "yes", "the first one"):
        say(quoting, words, edition=r.BUSINESS)
    monkeypatch.setitem(desk_alerts._cfg, "background", True)
    t0 = time.monotonic()
    say(quoting, "yes", edition=r.BUSINESS)
    assert time.monotonic() - t0 < 2                                    # answered without waiting on the text
    assert "anything else" in vs_text(quoting, "CA1").lower()
    assert desk_db.list_tickets(quoting["db"])[0]["title"].startswith("Phone quote")
    assert sent.wait(10)                                                # the text still goes out


@pytest.mark.parametrize("after", ["No.", "No, that's all.", "No thank you, that's it.", "That's it, thanks.",
                                   "Nope.", "Yes, one more thing", ""])
def test_after_a_phone_booking_the_next_turn_never_errors(quoting, monkeypatch, after):
    """2026-12-02 (David: booking for next Monday went fine, then "application error" and it hung up - right after
    "Is there anything else?"). An employee booking like a customer, over natural voice (ConversationRelay)."""
    import booking_flow
    import desk_voice_relay as relay
    wins = [{"key": "2026-12-07T09:00-11:00", "date": "2026-12-07", "start": "09:00", "label": "Mon 07 Dec, 9–11"}]
    monkeypatch.setattr(booking_flow, "windows", lambda *a, **k: wins)
    monkeypatch.setattr(booking_flow, "hold_for_checkout",
                        lambda jdb, s, code, key, **k: {"hold_id": "H1", "service_code": code})
    monkeypatch.setattr(booking_flow, "label_of", lambda key: key)
    monkeypatch.setattr(vq, "_jobs_db", lambda: "jobs.db")
    server(quoting, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24],
           voice_staff_as_customer=True, voice_same_for_all=True, voice_relay=True)
    quoting["ai"].replies = [{"say": "", "action": "quote", "args": {"service": "WIN",
                                                                      "answers": {"windows": 10, "screens": False}}},
                             {"say": "", "action": "offer_times", "args": {"service": "WIN", "date": "2026-12-07",
                                                                           "part": "morning", **ADDR}},
                             {"say": "", "action": "pick_time", "args": {"choice": "first"}},
                             {"say": "", "action": "agree", "args": {}},
                             {"say": "What else can I help with?", "action": "none", "args": {}},
                             {"say": "Goodbye.", "action": "end", "args": {}}]
    call(quoting, "CArl", edition=r.BUSINESS, frm="+13865550002")              # Bill, an employee
    sess = relay.Session(quoting["db"], edition=r.BUSINESS, base_url=BASE, business="VFS")
    sess.on_message({"type": "setup", "callSid": "CArl", "from": "+13865550002"})
    for words in ("No.", "I'd like to schedule a service", "next Monday morning", "yes", "the first one", "yes"):
        sess.on_message({"type": "prompt", "voicePrompt": words, "last": True})
    assert "anything else" in vs_text(quoting, "CArl").lower()
    out = sess.on_message({"type": "prompt", "voicePrompt": after, "last": True})     # must not raise
    assert isinstance(out, list)


def vs_text(env, sid):
    return " ".join(t["text"] for t in dv.store.turns(env["db"], sid))


def test_phone_request_goes_to_the_topic_the_ai_picked_else_the_default(env):
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24])
    env["ai"].replies = [{"say": "", "action": "propose_ticket",
                          "args": {"title": "Invoice question", "details": "charged twice", "topic": "Billing and payments"}},
                         {"say": "", "action": "propose_ticket", "args": {"details": "something odd", "topic": "Weather"}}]
    for sid, words in (("CAb1", "I was charged twice"), ("CAb2", "something odd")):
        call(env, sid, edition=r.BUSINESS)
        say(env, words, sid=sid, edition=r.BUSINESS)
        say(env, "Jane Smith", sid=sid, edition=r.BUSINESS)
        say(env, "yes", sid=sid, edition=r.BUSINESS)
        say(env, "yes", sid=sid, edition=r.BUSINESS)
    by_title = {t["title"]: t for t in desk_db.list_tickets(env["db"])}
    assert by_title["Invoice question"]["assignee"] == "bill"                     # the Billing topic's employee
    assert by_title["something odd"]["assignee"] == "sched"                        # no such topic: the Default
    assert "topic is exactly one of" in env["ai"].calls[0][0] and "Billing and payments" in env["ai"].calls[0][0]


# ── ConversationRelay (Phase 4) ────────────────────────────────────────────────

def test_relay_session_text_and_transfer_handoff(env):
    settings(env)
    call(env)
    s = relay.Session(env["db"], edition=r.SOLO, base_url=BASE, business="VFS")
    assert s.on_message({"type": "setup", "callSid": "CA1", "from": CALLER}) == []
    env["ai"].replies = [{"say": "Sure, what do you need?", "action": "none", "args": {}}]
    out = s.on_message({"type": "prompt", "voicePrompt": "hi there", "last": True})
    assert out == [{"type": "text", "token": "Sure, what do you need?", "last": True}]
    out = s.on_message({"type": "prompt", "voicePrompt": "let me talk to a person", "last": True})
    assert out[-1]["type"] == "end"
    twiml = json.loads(out[-1]["handoffData"])["twiml"]
    assert "<Dial" in twiml
    assert "<Dial" in relay.connect_action(env["db"], {"CallSid": "CA1", "HandoffData": out[-1]["handoffData"]})


def test_relay_connect_twiml_and_fallback(env):
    settings(env, voice_relay=True)
    out = call(env)
    assert "<ConversationRelay" in out and 'url="wss://desk.example/voice-relay"' in out
    out = dv.incoming(env["db"], {"CallSid": "CA9", "From": "+13865550199"}, edition=r.SOLO, base_url="")
    assert "<Gather" in out                                       # no public address: Gather


def test_employees_get_natural_voice_too(env):
    """2026-12-02 (David: Natural voice was ticked but his own call used Gather - employees always got Gather)."""
    on = dict(voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24])
    server(env, voice_relay=True, **on)
    out = call(env, "CAe1", edition=r.BUSINESS, frm="+13865550002")              # Bill, an employee
    assert "<ConversationRelay" in out and "internal" in out.lower()
    assert dv.store.get(env["db"], "CAe1")["state"]["step"] == "staff_offer"
    server(env, voice_relay=False, **on)
    assert "<Gather" in call(env, "CAe2", edition=r.BUSINESS, frm="+13865550002")


# ── seeing calls: app routes, MCP tools (Phase 2) ──────────────────────────────

import desk_http as dh  # noqa: E402
import desk_tools as dtools  # noqa: E402

BILL = {"id": "bill", "role": "staff", "name": "Bill"}
CUST = {"id": "c1", "role": "customer", "name": "Pat"}


def api(env, method, path, actor=None, body=None, edition=r.BUSINESS, q=None):
    st, _ct, out = dh.route(method, path, query=q or {}, body=json.dumps(body or {}).encode(),
                            content_type="application/json", actor=actor, edition=edition, db_path=env["db"],
                            services={"team": lambda: TEAM, "business": "VFS"})
    return st, json.loads(out)


def test_calls_list_and_card_by_role(env):
    server(env)
    env["ai"].replies = [{"summary": "invoice question", "topic": "Billing and payments", "urgent": False}]
    res = voicemail(env)
    store.start(env["db"], "CAnoticket", from_number="+13865550177")
    st, d = api(env, "GET", "/desk-api/calls")                                  # owner: everything
    assert st == 200 and {c["call_sid"] for c in d["calls"]} == {"VM1", "CAnoticket"}
    st, d = api(env, "GET", "/desk-api/calls", actor=BILL)                      # staff: their ticket's call
    assert [c["call_sid"] for c in d["calls"]] == ["VM1"]
    assert d["calls"][0]["ticket_id"] == res["ticket_id"] and d["calls"][0]["outcome_words"] == "Voicemail"
    st, d = api(env, "GET", "/desk-api/calls/VM1", actor=BILL)
    assert st == 200 and any("last invoice" in t["text"] for t in d["call"]["turns"])
    st, _d = api(env, "GET", "/desk-api/calls/CAnoticket", actor=BILL)
    assert st == 404
    st, _d = api(env, "GET", "/desk-api/calls", actor=CUST)
    assert st == 404


def test_declined_call_card_has_no_words(env):
    store.start(env["db"], "CAd", from_number=CALLER)
    store.add_turn(env["db"], "CAd", "caller", "my secret")
    store.update(env["db"], "CAd", declined=1)
    st, d = api(env, "GET", "/desk-api/calls/CAd", edition=r.SOLO)
    assert d["call"]["turns"] == [] and "asked not to be recorded" in d["call"]["note"]


def test_phone_tab_settings_by_edition(env):
    st, d = api(env, "GET", "/desk-api/phone", edition=r.SOLO)
    assert st == 200 and not d["business"] and "voice_topics" not in d["settings"] and d["people"] == []
    st, d = api(env, "GET", "/desk-api/phone")
    assert d["business"] and len(d["settings"]["voice_topics"]) == 10
    assert {p["id"]: p["has_phone"] for p in d["people"]}["nophone"] is False
    st, _d = api(env, "GET", "/desk-api/phone", actor=BILL)
    assert st == 403


def test_try_it_route_writes_nothing(env):
    settings(env)
    env["ai"].replies = [{"say": "Sure — what's the address?", "action": "none", "args": {}}]
    st, d = api(env, "POST", "/desk-api/phone/try", body={"text": "I need windows cleaned", "history": []},
                edition=r.SOLO)
    assert st == 200 and d["say"].startswith("Sure")
    assert store.list_calls(env["db"]) == [] and desk_db.list_tickets(env["db"]) == []


def test_mcp_voice_calls_and_transcript(env):
    settings(env)
    env["ai"].replies = [{"say": "", "action": "propose_ticket", "args": {"details": "wash the driveway"}}]
    call(env)
    say(env, "my driveway needs washing")
    say(env, "Jane Smith")
    say(env, "yes")
    say(env, "yes")
    out = dtools.voice_calls(env["db"], None, r.SOLO)
    assert "CA1" in out and "Ticket filed" in out and "T-0001" in out
    tx = dtools.get_call_transcript(env["db"], None, r.SOLO, call_sid="CA1")
    assert "Caller: my driveway needs washing" in tx and "Assistant:" in tx
    assert dtools.get_call_transcript(env["db"], None, r.SOLO, call_sid="nope").startswith("❌")


# ── 📞 Phone tab (desk_gui_phone, no screen needed) and the 📞 Calls view ───────

import desk_gui_phone as gp  # noqa: E402


def test_voicemail_audio_kept_only_when_asked_or_untranscribed(env, monkeypatch):
    server(env)
    env["ai"].replies = [{"summary": "invoice", "topic": "Billing and payments", "urgent": False}]
    res = voicemail(env)
    d = desk_db.get_ticket_detail(env["db"], res["ticket_id"], edition=r.BUSINESS)
    assert not d.get("attachments")                               # transcribed, audio box off
    server(env, voice_save_audio=True)
    env["ai"].replies = [{"summary": "invoice", "topic": "Billing and payments", "urgent": False}]
    res = voicemail(env, sid="VM2", frm="+13865550123")
    d = desk_db.get_ticket_detail(env["db"], res["ticket_id"], edition=r.BUSINESS)
    assert d.get("attachments")


def test_purge_removes_the_local_audio(env):
    server(env)
    env["ai"].replies = [{"summary": "x", "topic": "", "urgent": False}]
    voicemail(env)
    p = Path(store.get(env["db"], "VM1")["recording_path"])
    assert p.exists()
    store.purge_old(env["db"], 1, now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3))
    assert not p.exists()


def test_team_people_reads_users_json_without_tokens(tmp_path):
    f = tmp_path / "users.json"
    f.write_text(json.dumps({"users": {"SECRET-TOKEN-1": {"name": "Bill Smith", "role": "staff", "cell_phone": "+1386"},
                                       "SECRET-TOKEN-2": {"name": "Old Guy", "status": "disabled"}}}), encoding="utf-8")
    people = gp.team_people(f)
    assert people == [{"id": "bill-smith", "name": "Bill Smith", "role": "staff", "email": "", "phone": "+1386"}]
    assert "SECRET" not in json.dumps(people)
    labels = dict(gp.person_choices(TEAM, [{"queue_id": "office", "name": "Office"}], allow_queue=True))
    assert "no mobile" in labels["nophone"] and labels["queue:office"] == "Queue: Office"


def test_phone_tab_save_whole_form(env):
    form = {"voice_mode": "messages", "voice_voicemail": True, "voice_unrouted_to": "sched", "voice_urgent_to": "owner",
            "voice_transfer_hours": ["8", "18"], "voice_calls_per_hour": "4", "voice_house_rules": "  Be nice.  ",
            "voice_topics": [dict(t, employee="bill" if i == 2 else "", backup="") for i, t in
                             enumerate(vs.DEFAULT_TOPICS)] + [{"name": "", "listen": "", "employee": "", "backup": ""}]}
    ok, msg = gp.save(env["db"], form, r.BUSINESS, team=TEAM)
    assert ok, msg
    s = desk_db.get_settings(env["db"])
    assert s["voice_transfer_hours"] == [8, 18] and s["voice_calls_per_hour"] == 4 and s["voice_house_rules"] == "Be nice."
    assert len(s["voice_topics"]) == 10 and s["voice_topics"][2]["employee"] == "bill"    # blank row dropped


def test_phone_tab_save_refusals(env):
    ok, msg = gp.save(env["db"], {"voice_mode": "messages", "voice_voicemail": True}, r.BUSINESS, team=TEAM)
    assert not ok and "Default person" in msg
    ok, msg = gp.save(env["db"], {"voice_calls_per_hour": "lots"}, r.BUSINESS, team=TEAM)
    assert not ok and "whole number" in msg
    topics = [dict(t, employee="", backup="") for t in vs.DEFAULT_TOPICS]
    topics[0]["employee"] = "nophone"
    ok, msg = gp.save(env["db"], {"voice_topics": topics}, r.BUSINESS, team=TEAM)
    assert ok, msg                                   # 2026-12-02: a topic person needn't have a mobile
    ok, msg = gp.save(env["db"], {"voice_urgent_to": "nophone"}, r.BUSINESS, team=TEAM)
    assert not ok and "no mobile number" in msg      # the urgent copy is a text
    ok, msg = gp.save(env["db"], {"voice_mode": "messages", "voice_voicemail": True}, r.SOLO)   # personal: fine
    assert ok, msg
    assert desk_db.get_settings(env["db"])["voice_mode"] == "messages"


def test_stale_tab_does_not_undo_the_other_tabs_change(env):
    """Phone and Web forms tabs show the same routing (2026-12-02): saving a tab opened earlier writes only
    what was changed in that tab, so it doesn't put back an older Default set in the other tab."""
    phone_view = gp.load(env["db"], r.BUSINESS)
    ok, msg = gp.save(env["db"], {"voice_unrouted_to": "bill"}, r.BUSINESS, team=TEAM)        # Web forms tab
    assert ok, msg
    form = {"voice_unrouted_to": phone_view["voice_unrouted_to"], "voice_retries": "4"}     # Phone tab, stale
    ok, msg = gp.save(env["db"], form, r.BUSINESS, team=TEAM, baseline=phone_view)
    assert ok, msg
    s = desk_db.get_settings(env["db"])
    assert s["voice_unrouted_to"] == "bill" and s["voice_retries"] == 4


def test_setup_check_lists_what_is_missing(env):
    lines = gp.setup_check(env["db"], r.BUSINESS, base="", sms_config={})
    text = " | ".join(l for _ok, l in lines)
    assert "Twilio account / auth token not saved" in text and "No public address" in text
    server(env)
    lines = gp.setup_check(env["db"], r.BUSINESS, base="https://desk.example",
                           sms_config={"twilio_account_sid": "AC1", "twilio_auth_token": "t"})
    text = " | ".join(l for _ok, l in lines)
    assert "https://desk.example/voice-webhook" in text and "Default (no topic matched) goes to: sched" in text
    assert "No employee yet for" in text and "t" not in [l for _o, l in lines]               # never prints the token


def test_settings_notebook_has_the_phone_tab():
    src = (ROOT / "desk_gui_settings.py").read_text(encoding="utf-8")
    assert '("phone", "📞 AI Phone")' in src and "desk_gui_phone.build_phone_tab" in src


def test_app_has_the_calls_tab():
    html = (ROOT / "desk" / "index.html").read_text(encoding="utf-8")
    assert 'id="tabCalls"' in html and "async function showCalls" in html and "/desk-api/calls/" in html
    assert "S.filter === 'calls'" in html


def test_update_scripts_install_whisper():
    for name in ("update_install.bat", "update_install_server.bat"):
        bat = (ROOT / name).read_text(encoding="utf-8", errors="replace")
        assert "faster-whisper==1.2.1" in bat and "import faster_whisper" in bat, name
        assert 'for %%P in ("%WORK%\\desk_*.py")' in bat, name


# ── the assistant's voice (2026-11-27: female and soft) ─────────────────────────

def test_every_reply_uses_the_chosen_voice(env):
    settings(env)
    p = {"CallSid": "CAv", "From": CALLER, "To": "+18336337812"}
    url = BASE + "/voice-webhook"
    kw = dict(url=url, auth_token=TOKEN, db=env["db"], edition=r.SOLO, base_url=BASE, business="VFS")
    _st, _ct, body = vh.handle("/voice-webhook", p, signature=sign(url, p), **kw)
    assert b'<Say voice="Polly.Joanna-Neural">' in body and b"<Say>" not in body       # the default: a woman
    desk_db.set_settings(env["db"], {"voice_voice": "Polly.Salli-Neural"}, edition=r.SOLO)
    p2 = dict(p, CallSid="CAv2", From="+13865550144")
    _st, _ct, body = vh.handle("/voice-webhook", p2, signature=sign(url, p2), **kw)
    assert b'<Say voice="Polly.Salli-Neural">' in body
    with pytest.raises(desk_db.DeskError):
        desk_db.set_settings(env["db"], {"voice_voice": "Polly.Nobody"}, edition=r.SOLO)


def test_natural_voice_uses_the_same_voice(env):
    settings(env, voice_relay=True, voice_voice="Polly.Salli-Neural")
    out = call(env)
    assert 'ttsProvider="Amazon" voice="Salli-Neural"' in out
    settings(env, voice_voice="man")
    out = call(env, "CA2", frm="+13865550145")
    assert "ttsProvider" not in out and "<ConversationRelay" in out


def test_phone_tab_saves_the_voice(env):
    ok, msg = gp.save(env["db"], {"voice_voice": "Polly.Kendra-Neural"}, r.SOLO)
    assert ok, msg
    assert desk_db.get_settings(env["db"])["voice_voice"] == "Polly.Kendra-Neural"


# ── server fixes 2026-11-27: products on the phone, Whisper download / CPU fallback ─────

def test_assistant_knows_products_and_may_say_listed_prices(env, monkeypatch):
    settings(env)
    monkeypatch.setattr(dv, "_offerings", lambda db: (
        [{"code": "WIN", "name": "Window cleaning", "description": "inside and out", "price": "from $150",
          "specs": "", "minutes": 120}],
        [{"code": "SQ", "name": "Squeegee kit", "description": "pro kit", "unit_price": 39.99, "specs": "",
          "shipping": 5}]))
    env["ai"].replies = [{"say": "We sell the Squeegee kit for $39.99.", "action": "none", "args": {}},
                         {"say": "That one is $12.", "action": "none", "args": {}}]
    call(env)
    out = say(env, "what products do you sell")
    assert "Squeegee kit" in env["ai"].calls[-1][0] and "Window cleaning" in env["ai"].calls[-1][0]
    assert "$39.99" in out                                         # a listed price may be said
    out = say(env, "and the small one?")
    assert "$12" not in out and "don't want to guess" in out      # an invented one may not


def test_shipping_and_partial_answers_are_kept(env, monkeypatch):
    """2026-11-28 Try it: an answer naming the shipping charge was thrown away whole."""
    settings(env)
    monkeypatch.setattr(dv, "_offerings", lambda db: ([], [
        {"code": "MS", "name": "Mini Server", "description": "512GB SSD", "unit_price": 700.0, "specs": "",
         "shipping": 25.0},
        {"code": "SUP", "name": "Yearly support plan", "description": "", "unit_price": 120.0, "specs": "",
         "shipping": 0}]))
    env["ai"].replies = [
        {"say": "The Mini Server is $700.00 plus $25.00 shipping, so $725.00 delivered.", "action": "none", "args": {}},
        {"say": "The support plan is $120.00. Two of them would be $240.00.", "action": "none", "args": {}}]
    call(env)
    out = say(env, "how much is the mini server")
    assert "$700.00 plus $25.00 shipping" in out and "$725.00" in out
    out = say(env, "and the support plan")
    assert "support plan is $120.00" in out and "$240" not in out   # only the made-up total is dropped


def test_whisper_falls_back_to_cpu(monkeypatch, tmp_path):
    import sys as _sys
    import types
    monkeypatch.setattr(desk_transcribe, "engine", None)
    monkeypatch.setattr(desk_transcribe, "_models", {})
    monkeypatch.setattr(desk_transcribe, "model_path", lambda name: "MODEL-DIR")
    made = []

    class Seg:
        text = " hello there "

    class FakeModel:
        def __init__(self, path, device, compute_type):
            made.append(device)
            self.device = device

        def transcribe(self, path, **kw):
            if self.device != "cpu":
                raise RuntimeError("Library cublas64_12.dll is not found")
            return iter([Seg()]), None

    monkeypatch.setitem(_sys.modules, "faster_whisper", types.SimpleNamespace(WhisperModel=FakeModel))
    assert desk_transcribe.transcribe(str(tmp_path / "x.wav"), "base.en") == "hello there"
    assert desk_transcribe.transcribe(str(tmp_path / "x.wav"), "base.en") == "hello there"
    assert made == ["auto", "cpu"]                                # the card is tried once, then the CPU


def test_whisper_downloads_even_in_offline_mode(monkeypatch):
    import os as _os
    import sys as _sys
    import types
    seen = []

    def download_model(name, local_files_only=False):
        if local_files_only:
            raise FileNotFoundError("not cached")
        seen.append(_os.environ.get("HF_HUB_OFFLINE"))
        return "DIR/" + name

    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    monkeypatch.setitem(_sys.modules, "faster_whisper.utils", types.SimpleNamespace(download_model=download_model))
    monkeypatch.setitem(_sys.modules, "faster_whisper", types.SimpleNamespace(utils=None))
    assert desk_transcribe.model_path("base.en") == "DIR/base.en"
    assert seen == ["0"] and _os.environ["HF_HUB_OFFLINE"] == "1"           # switched for the download only


def test_failed_transcription_says_why_on_the_ticket(env, monkeypatch):
    server(env)

    def boom(p, m):
        raise desk_transcribe.Unavailable("the Whisper model base.en couldn't be downloaded: offline")
    monkeypatch.setattr(desk_transcribe, "engine", boom)
    res = voicemail(env)
    d = desk_db.get_ticket_detail(env["db"], res["ticket_id"], edition=r.BUSINESS)
    note = [m["body"] for m in d["messages"] if m["body"].startswith("📞 Voicemail transcript")][0]
    assert "Why: the Whisper model base.en couldn't be downloaded" in note


def test_whisper_state_is_not_always_ready(monkeypatch):
    import desk_voice_views as vv
    monkeypatch.setattr(desk_transcribe, "engine", None)
    monkeypatch.setattr(desk_transcribe, "available", lambda: (False, "not installed"))
    assert vv._whisper_state() == "not installed"


# ── 📞 Call me to hear it (voice preview) ────────────────────────────────────────

def test_call_me_sample_places_one_call_with_the_picked_voice(monkeypatch):
    sent = []
    monkeypatch.setattr(gp, "post_fn", lambda url, form, auth: sent.append((url, form, auth)) or (201, {"sid": "CAx"}))
    cfg = {"twilio_account_sid": "AC123", "twilio_auth_token": "SECRET", "twilio_from_number": "+18336337812"}
    ok, msg = gp.call_me_sample("(386) 555-0100", "Polly.Salli-Neural", business="VFS", sms_config=cfg)
    assert ok and "Calling" in msg and "SECRET" not in msg
    url, form, auth = sent[0]
    assert url.endswith("/Accounts/AC123/Calls.json") and form["From"] == "+18336337812"
    assert form["To"].endswith("3865550100")
    assert form["Twiml"].count('voice="Polly.Salli-Neural"') == 2 and "thanks for calling VFS" in form["Twiml"]
    assert "Salli voice" in form["Twiml"]


def test_call_me_sample_refusals(monkeypatch):
    monkeypatch.setattr(gp, "post_fn", lambda *a: (400, {"message": "unverified number"}))
    cfg = {"twilio_account_sid": "AC1", "twilio_auth_token": "t", "twilio_from_number": "+18336337812"}
    assert gp.call_me_sample("", "Polly.Salli-Neural", sms_config=cfg)[0] is False
    assert gp.call_me_sample("3865550100", "Polly.Nobody", sms_config=cfg)[0] is False
    assert "isn't set up" in gp.call_me_sample("3865550100", "man", sms_config={})[1]
    ok, msg = gp.call_me_sample("3865550100", "man", sms_config=cfg)
    assert not ok and "unverified number" in msg


# ── an employee calls: internal ticket for another employee ─────────────────────

BILL_PHONE = "+13865550002"          # Bill, on TEAM


def staff_call(env, sid="CAs"):
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24])
    return call(env, sid, edition=r.BUSINESS, frm=BILL_PHONE)


def test_employee_greeted_by_name_and_offered_internal_ticket(env):
    out = staff_call(env)
    assert "Hi Bill." in out and "recorded and transcribed" in out
    assert "internal ticket for another employee" in out and "<Gather" in out


def test_employee_internal_ticket_end_to_end(env):
    staff_call(env)
    assert "Who is the ticket for?" in say(env, "yes", sid="CAs", edition=r.BUSINESS)
    out = say(env, "Sam please", sid="CAs", edition=r.BUSINESS)
    assert "A ticket for Sam. Is that right?" in out
    out = say(env, "yes", sid="CAs", edition=r.BUSINESS)
    assert "your message is for Sam" in out and vm.BEEP_STEPS in out and "<Record" in out
    assert "filed the ticket" in vm.done_for(env["db"], {"CallSid": "CAs"})
    desk_db.set_settings(env["db"], {"sms_fallback_default": True}, edition=r.BUSINESS)   # ⚙ General: texts on
    env["ai"].replies = [{"summary": "ladder left at the Lopez job", "topic": "Damage or safety", "urgent": False}]
    res = vm.process(env["db"], "CAs", "https://api.twilio.com/x/Recordings/RE9", "RE9", edition=r.BUSINESS,
                     base_url=BASE)
    t = desk_db.get_ticket(env["db"], res["ticket_id"])
    assert t["assignee"] == "sched" and t["kind"] == r.INTERNAL and not t.get("contact_id")
    assert t["title"].startswith("Internal from Bill: ladder left")
    assert res["texted"] == ["sched", "bill"]                          # the assigned employee AND the caller
    assert any(to == "+13865550003" and "Internal ticket" in text and "from Bill" in text for to, text in env["sms"])
    assert any(to == BILL_PHONE and "for Sam is filed" in text and "watching it" in text for to, text in env["sms"])
    assert "bill@x.test" in [w["email"] for w in desk_db.list_watchers(env["db"], res["ticket_id"])]
    assert desk_db.find_contact(env["db"], phone=BILL_PHONE, contact_type="customer") is None


def test_employee_internal_ticket_texts_follow_the_service_desk_sms_setting(env):
    """2026-11-29 (David): the texts follow ⚙ General → "New tickets also alert by text (SMS)".
    Off: nobody is texted, but the caller is still a watcher."""
    staff_call(env)
    for said in ("yes", "Sam please", "yes"):
        say(env, said, sid="CAs", edition=r.BUSINESS)
    assert desk_db.get_settings(env["db"])["sms_fallback_default"] is False
    env["ai"].replies = [{"summary": "ladder", "topic": "", "urgent": False}]
    env["sms"].clear()
    res = vm.process(env["db"], "CAs", "https://api.twilio.com/x/Recordings/RE9", "RE9", edition=r.BUSINESS)
    assert res["texted"] == [] and env["sms"] == []
    assert "bill@x.test" in [w["email"] for w in desk_db.list_watchers(env["db"], res["ticket_id"])]


def test_try_it_employee_says_watcher_and_texts():
    st = {"step": "voicemail", "staff": "bill", "internal_to": "sched"}
    out = dv.rehearse_staff(dict(st), "message", TEAM, sms=True)
    assert "Bill added as a watcher" in out["would"] and "text Sam and Bill" in out["would"]
    out = dv.rehearse_staff(dict(st), "message", TEAM, sms=False)
    assert "no texts (New tickets also alert by text is off)" in out["would"]


def test_employee_says_no_goes_on_as_a_normal_call(env):
    staff_call(env)
    out = say(env, "no thanks", sid="CAs", edition=r.BUSINESS)
    assert "How can I help you today?" in out
    assert store.get(env["db"], "CAs")["state"]["step"] == "listen"


def test_employee_names_unknown_then_ambiguous(env):
    staff_call(env)
    say(env, "yes", sid="CAs", edition=r.BUSINESS)
    assert "didn't catch who" in say(env, "Zeke", sid="CAs", edition=r.BUSINESS)
    out = say(env, "Emp", sid="CAs", edition=r.BUSINESS)
    assert "more than one" not in out                              # no team member is called just "Emp"
    assert "A ticket for Bea" in say(env, "for Bea", sid="CAs", edition=r.BUSINESS)


def test_match_people():
    assert [u["id"] for u in dv.match_people("it's for Sam", TEAM)] == ["sched"]
    assert [u["id"] for u in dv.match_people("for me", TEAM, caller_id="bill")] == ["bill"]
    assert dv.match_people("nobody", TEAM) == []


def test_personal_install_has_no_staff_flow(env):
    settings(env)
    out = call(env, frm=BILL_PHONE)                                   # SOLO: no team
    assert "internal ticket" not in out


# ── Try it in the AI-Prowler window finds the Jobs app (2026-11-28) ─────────────

def test_window_finds_the_jobs_database_without_the_server(monkeypatch, tmp_path):
    import desk_portal
    monkeypatch.setattr(vq, "jobs_db_fn", None)
    monkeypatch.setattr(desk_portal, "jobs_db_fn", None)          # the window: nothing injected
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(tmp_path))
    assert vq._jobs_db() == ""                                      # no Jobs database yet: nothing
    f = tmp_path / "jobs_database" / "ai_prowler_jobs.db"
    f.parent.mkdir()
    f.write_bytes(b"")
    assert vq._jobs_db() == str(f)


def test_try_it_knows_the_products(env, monkeypatch):
    import booking_db
    import desk_portal
    settings(env)
    monkeypatch.setattr(vq, "jobs_db_fn", None)
    monkeypatch.setattr(desk_portal, "jobs_db_fn", None)
    monkeypatch.setattr(vq, "_jobs_db", lambda: "jobs.db")
    monkeypatch.setattr(booking_db, "list_services", lambda jdb, online_only=False: [
        {"code": "SQ", "name": "Squeegee kit", "description": "pro kit", "mode": "request", "price": "$39.99",
         "unit_price": 39.99, "specs": "", "shipping": 5.0, "minutes": 0}])
    env["ai"].replies = [{"say": "We sell the Squeegee kit.", "action": "none", "args": {}}]
    dv.rehearse(env["db"], [], "what products do you sell", edition=r.SOLO, business="VFS")
    assert "Squeegee kit" in env["ai"].calls[-1][0]


# ── 🧪 Try it — employee (rehearse_staff: free, writes nothing) ──────────────────

def test_try_it_employee_walks_the_real_steps(env):
    st = {"step": "staff_offer", "staff": "bill", "misses": 0}
    assert dv.staff_greeting({"name": "Bill Smith"}).startswith("Hi Bill.")
    out = dv.rehearse_staff(st, "yes", TEAM)
    assert out["say"] == "Who is the ticket for? Say their name."
    out = dv.rehearse_staff(st, "Sam", TEAM)
    assert out["say"] == "A ticket for Sam. Is that right? Say yes or no."
    out = dv.rehearse_staff(st, "yes", TEAM)
    assert "your message is for Sam" in out["say"] and "type it next" in out["would"]
    out = dv.rehearse_staff(st, "The ladder is at the Lopez job", TEAM)
    assert "filed the ticket" in out["say"] and "INTERNAL ticket" in out["would"]
    assert "assigned to Sam" in out["would"] and "text Sam and Bill" in out["would"] and st["step"] == "done"
    assert store.list_calls(env["db"]) == [] and desk_db.list_tickets(env["db"]) == [] and env["sms"] == []
    assert env["ai"].calls == []                                   # no AI credit spent


def test_try_it_employee_no_and_person(env):
    st = {"step": "staff_offer", "staff": "bill"}
    out = dv.rehearse_staff(st, "no", TEAM)
    assert out["do"] == "listen" and st["step"] == "listen"        # the window carries on with the AI
    st = {"step": "staff_offer", "staff": "bill"}
    out = dv.rehearse_staff(st, "0", TEAM)
    assert out["do"] == "transfer" and st["step"] == "done"
    st = {"step": "staff_who", "staff": "bill"}
    out = dv.rehearse_staff(st, "Nell", TEAM)
    out = dv.rehearse_staff(st, "yes", TEAM)
    assert "no mobile number on file" in out["say"]


def test_try_it_employee_choices():
    assert gp.employee_choices(r.SOLO, TEAM) == []
    labels = dict(gp.employee_choices(r.BUSINESS, TEAM))
    assert labels["bill"] == "Bill" and "no mobile" in labels["nophone"]


def test_phone_tab_has_both_try_it_buttons():
    src = (ROOT / "desk_gui_phone.py").read_text(encoding="utf-8")
    assert "🧪 Try it — customer" in src and "🧪 Try it — employee" in src and "employee=True" in src


# ── employees recognised on the server (2026-11-28: Jamie wasn't greeted by name) ──

def test_employee_recognised_in_any_phone_format(env, monkeypatch):
    team = [{"id": "jamie-vavro", "name": "Jamie Vavro", "role": "manager", "phone": "(602) 770-4494", "email": ""}]
    monkeypatch.setattr(vs, "team_fn", lambda: team)
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24],
           voice_unrouted_to="", voice_voicemail=False, voice_topics=[dict(t, employee="", backup="")
                                                                      for t in vs.DEFAULT_TOPICS])
    out = call(env, "CAj", edition=r.BUSINESS, frm="+16027704494")
    assert "Hi Jamie." in out and "internal ticket for another employee" in out


def test_server_hands_the_phone_its_team_directly():
    src = (ROOT / "ai_prowler_mcp.py").read_text(encoding="utf-8", errors="replace")
    body = src.split("def _voice_ctx()", 1)[1].split("\ndef ", 1)[0]
    assert "_dvs.team_fn = _desk_team" in body


def test_setup_check_lists_who_is_greeted_by_name(env):
    team = [{"id": "jamie", "name": "Jamie Vavro", "phone": "+16027704494"},
            {"id": "sam", "name": "Samuel", "phone": ""}]
    lines = gp.setup_check(env["db"], r.BUSINESS, sms_config={}, team=team)
    ok, line = lines[0]
    assert not ok and "Jamie Vavro" in line and "no mobile number on file for Samuel" in line


# ── message prompts: wait for the beep → message → # (2026-11-28) ────────────────

def test_every_message_prompt_says_beep_then_message_then_pound(env):
    twiml = vm.record_twiml({"voice_voicemail_seconds": 120}, BASE)
    said = twiml.split("<Record")[0]
    b, m, p = said.index("wait for the beep"), said.index("leave your message"), said.index("press the pound key")
    assert b < m < p and 'finishOnKey="#"' in twiml and 'playBeep="true"' in twiml
    st = {"step": "staff_confirm", "staff": "bill", "internal_to": "sched"}
    assert dv.staff_decide(st, "yes", "", TEAM, "assistant")["say"].endswith(vm.BEEP_STEPS)
    server(env)                                                   # messages mode: greeting, then the steps
    out = call(env, "CAm", edition=r.BUSINESS)
    assert vm.BEEP_STEPS in out.split("<Record")[0]


# ── topics on/off, the Default, one text per ticket (2026-11-28) ─────────────────

def test_topic_switched_off_goes_to_the_default(env):
    topics = [dict(t, employee="", backup="", on=True) for t in vs.DEFAULT_TOPICS]
    topics[2].update(employee="bill", on=False)                      # Billing and payments: off
    server(env, voice_topics=topics)
    assert "Billing and payments" not in [t["name"] for t in vs.topics(desk_db.get_settings(env["db"]))]
    env["ai"].replies = [{"summary": "invoice", "topic": "Billing and payments", "urgent": False}]
    res = voicemail(env)
    assert desk_db.get_ticket(env["db"], res["ticket_id"])["assignee"] == "sched"   # the Default
    assert "Billing and payments" not in env["ai"].calls[-1][0]                     # not offered to the AI


def test_text_switch_off_sends_no_text(env):
    server(env, voice_text_people=False)
    env["ai"].replies = [{"summary": "invoice", "topic": "Billing and payments", "urgent": False}]
    res = voicemail(env)
    assert res["texted"] == [] and env["sms"] == []
    assert desk_db.get_ticket(env["db"], res["ticket_id"])["assignee"] == "bill"     # still assigned


def test_callback_ticket_goes_to_the_default_with_one_text(env):
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999")
    store.start(env["db"], "CAcb", from_number=CALLER)
    t = dv.callback_ticket(env["db"], desk_db.get_settings(env["db"]), store.get(env["db"], "CAcb"),
                           edition=r.BUSINESS, reason="They asked a question.")
    t = desk_db.get_ticket(env["db"], t["ticket_id"])
    assert t["assignee"] == "sched" and not t.get("sms_fallback")
    assert [to for to, _ in env["sms"]] == ["+13865550003"]           # exactly one text, to the Default


def test_employee_callback_is_internal_and_not_a_customer(env):
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999")
    store.start(env["db"], "CAe", from_number=BILL_PHONE)
    store.update(env["db"], "CAe", state={"step": "listen", "staff": "bill"})
    t = dv.callback_ticket(env["db"], desk_db.get_settings(env["db"]), store.get(env["db"], "CAe"),
                           edition=r.BUSINESS, reason="He asked who works here.")
    t = desk_db.get_ticket(env["db"], t["ticket_id"])
    assert t["kind"] == r.INTERNAL and not t.get("contact_id") and t["title"] == "Call back Bill"
    assert desk_db.find_contact(env["db"], phone=BILL_PHONE, contact_type="customer") is None


def test_employee_who_says_no_gets_the_team_roster(env):
    staff_call(env)
    env["ai"].replies = [{"say": "Your team is Owner, Bill and Sam.", "action": "none", "args": {}}]
    say(env, "no", sid="CAs", edition=r.BUSINESS)
    say(env, "who works for me", sid="CAs", edition=r.BUSINESS)
    system = env["ai"].calls[-1][0]
    assert "CALLER: Bill, an employee" in system and "TEAM:" in system and "Sam (staff)" in system
    assert "a new caller" not in system


def test_one_alert_texts_a_shared_mobile_once(env):
    import desk_alerts as da
    people = [{"id": "owner", "phone": "(480) 747-0358", "email": "d@x.test"},
              {"id": "david-vavro", "phone": "+14807470358", "email": "D@x.test"}]
    calls = []
    da.configure(sms=lambda to, text: calls.append(("sms", to)) or True,
                 email=lambda to, subj, body: calls.append(("email", to)) or True)
    da._send_alert(people, "New unassigned ticket T-0009", {"ticket_id": "T-0009", "sms_fallback": True})
    assert [c for c in calls if c[0] == "sms"] == [("sms", "(480) 747-0358")]
    assert len([c for c in calls if c[0] == "email"]) == 1


def test_topic_on_field_validated_and_saved(env):
    topics = [dict(t, employee="", backup="", on=(i != 0)) for i, t in enumerate(vs.DEFAULT_TOPICS)]
    ok, msg = gp.save(env["db"], {"voice_topics": topics}, r.BUSINESS, team=TEAM)
    assert ok, msg
    assert desk_db.get_settings(env["db"])["voice_topics"][0]["on"] is False
    bad = [dict(t, employee="", backup="", on="maybe") for t in vs.DEFAULT_TOPICS]
    with pytest.raises(desk_db.DeskError, match="on must be yes or no"):
        desk_db.set_settings(env["db"], {"voice_topics": bad}, edition=r.BUSINESS)
    assert gp.person_choices([], empty=gp.NO_EMPLOYEE)[0] == ("", "— nobody: use the Default —")


# ── routing health check: TOPIC MATCH / DEFAULT on the ticket and in the text ─────

def _notes(env, tid):
    d = desk_db.get_ticket_detail(env["db"], tid, edition=r.BUSINESS)
    return " ".join(m.get("body", "") for m in d["messages"])


def test_topic_match_is_shown_on_ticket_and_text(env):
    server(env)
    env["ai"].replies = [{"summary": "invoice", "topic": "Billing and payments", "urgent": False}]
    res = voicemail(env)
    assert res["route"] == "TOPIC MATCH: Billing and payments"
    assert "🧭 AI routing: TOPIC MATCH: Billing and payments" in _notes(env, res["ticket_id"])
    assert env["sms"][-1][1].endswith("[TOPIC MATCH: Billing and payments]")
    assert "AI routing" not in desk_db.get_ticket(env["db"], res["ticket_id"])["description"]   # internal only


def test_default_says_why(env):
    server(env)
    env["ai"].replies = [{"summary": "pool", "topic": "Pool repair", "urgent": False}]
    res = voicemail(env)
    assert res["route"] == 'DEFAULT: the AI picked "Pool repair", which isn\'t a topic that\'s on'
    assert "[DEFAULT:" in env["sms"][-1][1]
    env["ai"].replies = [{"summary": "hello", "topic": "", "urgent": False}]
    assert voicemail(env)["route"] == "DEFAULT: no topic fit the message"


def test_route_label_cases():
    assert vm.route_label({"via": "backup", "topic": "Scheduling"}) == \
        "TOPIC MATCH: Scheduling (backup — the employee is away)"
    assert vm.route_label({"via": "default", "topic": "Scheduling", "assignee": "x"}) == \
        "DEFAULT: Scheduling — nobody free"
    assert vm.route_label({"via": "default", "topic": "", "assignee": "x"}, {"ai": False, "why": "no key"}) == \
        "DEFAULT: the AI couldn't read the message (no key)"
    assert vm.route_label({"via": "default", "topic": ""}, {"no_words": True}).endswith("nobody has it")
    assert vm.route_label({"via": "default", "topic": "", "assignee": "x"}, callback=True) == \
        "DEFAULT: call-back request"


def test_callback_text_and_note_say_default(env):
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999")
    store.start(env["db"], "CAr", from_number=CALLER)
    t = dv.callback_ticket(env["db"], desk_db.get_settings(env["db"]), store.get(env["db"], "CAr"),
                           edition=r.BUSINESS, reason="They asked a question.")
    assert env["sms"][-1][1].endswith("[DEFAULT: call-back request]")
    assert "🧭 AI routing: DEFAULT: call-back request" in _notes(env, t["ticket_id"])


# ── Try it follows the greeting as typed (2026-11-28) ───────────────────────────

LEXY = "Hello my name is Lexy your AI Prowler's AI Assistant. This line is being recorded for quality."


def test_try_it_opens_with_the_typed_greeting_before_save(env):
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999")
    assert desk_db.get_settings(env["db"])["voice_greeting"] == ""          # nothing saved
    shown = gp.screen_values({"voice_greeting": LEXY, "voice_calls_per_hour": "lots"}, r.BUSINESS)
    assert shown == {"voice_greeting": LEXY}                                 # the bad box is skipped
    hello = gp.try_opening(env["db"], "Vavro", shown)
    assert hello.startswith(LEXY) and "Thanks for calling" not in hello
    env["ai"].replies = [{"say": "Sure — what can I help with?", "action": "none", "args": {}}]
    out = gp.try_turn(env["db"], [("assistant", hello)], "Hello", r.BUSINESS, overrides=shown)
    assert out["history"][0] == ("assistant", hello)
    assert LEXY in str(env["ai"].calls[-1])                                   # the AI saw your greeting


def test_try_it_without_history_uses_the_override_greeting(env):
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999")
    env["ai"].replies = [{"say": "Hi!", "action": "none", "args": {}}]
    out = dv.rehearse(env["db"], [], "Hello", edition=r.BUSINESS, overrides={"voice_greeting": LEXY})
    assert out["history"][0][1].startswith(LEXY)


# ── Install Whisper from the AI Phone tab (in-app updates never run pip) ────────

def test_install_whisper_runs_pip_into_our_python(monkeypatch):
    seen = {}
    states = iter([(False, "missing"), (True, "")])
    monkeypatch.setattr(desk_transcribe, "available", lambda: next(states))
    monkeypatch.setattr(desk_transcribe, "runner",
                        lambda cmd, env, timeout: seen.update(cmd=cmd, env=env) or (0, "Successfully installed"))
    ok, text = desk_transcribe.install()
    assert ok and "Whisper is installed" in text
    assert seen["cmd"][1:] == ["-m", "pip", "install", desk_transcribe.PIP_SPEC]
    assert seen["env"]["PYTHONNOUSERSITE"] == "1"
    assert not seen["cmd"][0].lower().endswith("pythonw.exe")


def test_install_whisper_reports_pip_failure_and_never_raises(monkeypatch):
    monkeypatch.setattr(desk_transcribe, "available", lambda: (False, "missing"))
    monkeypatch.setattr(desk_transcribe, "runner",
                        lambda cmd, env, timeout: (1, "Collecting faster-whisper\n\nERROR: No matching distribution"))
    ok, text = desk_transcribe.install()
    assert not ok and "No matching distribution" in text

    def boom(cmd, env, timeout):
        raise TimeoutError("took too long")
    monkeypatch.setattr(desk_transcribe, "runner", boom)
    ok, text = desk_transcribe.install()
    assert not ok and "couldn't run" in text and "took too long" in text


def test_install_whisper_skips_pip_when_already_there(monkeypatch):
    monkeypatch.setattr(desk_transcribe, "available", lambda: (True, ""))
    monkeypatch.setattr(desk_transcribe, "runner", lambda *a: pytest.fail("pip should not run"))
    assert desk_transcribe.install() == (True, "Whisper is already installed.")


def test_install_whisper_pin_matches_requirements_and_labels():
    req = (ROOT / "requirements.txt").read_text(encoding="utf-8", errors="replace")
    assert desk_transcribe.PIP_SPEC in req
    assert "Install Whisper" in (ROOT / "desk_gui_phone.py").read_text(encoding="utf-8")
    assert gp.whisper_label(True).strip() == "Whisper installed"
    assert "won't be transcribed" in gp.whisper_label(False)
    assert "run the update" not in (ROOT / "desk_gui_phone.py").read_text(encoding="utf-8")


# ── Save writes only real changes (full regression 2026-11-28: test_agent_gui_wheel) ──

def test_saving_the_untouched_phone_tab_changes_nothing(env):
    before = desk_db.get_settings(env["db"])
    form = {k: before[k] for k in ("voice_mode", "voice_greeting", "voice_house_rules", "voice_text_people")}
    form["voice_topics"] = [dict(t) for t in before["voice_topics"]]          # built-in rows: no employee/backup/on
    ok, msg = gp.save(env["db"], form, r.BUSINESS, team=TEAM)
    assert ok and "nothing changed" in msg
    assert desk_db.get_settings(env["db"])["voice_topics"] == before["voice_topics"]
    form["voice_house_rules"] = "Never book Sundays."                          # one real change → only that one
    ok, _ = gp.save(env["db"], form, r.BUSINESS, team=TEAM)
    after = desk_db.get_settings(env["db"])
    assert ok and after["voice_house_rules"] == "Never book Sundays."
    assert after["voice_topics"] == before["voice_topics"]


# ── names heard wrong on the phone (2026-11-29: "Vicky varo" never reached Vicki Vavro) ──

VAVROS = [
    {"id": "david-vavro", "name": "David Vavro", "phone": "+14807470358"},
    {"id": "vicki-vavro", "name": "Vicki Vavro", "phone": "+14805437595"},
    {"id": "samantha-vavro", "name": "Samantha Vavro", "phone": ""},
    {"id": "christina-vavro", "name": "Christina Vavro", "phone": ""},
    {"id": "jamie-vavro", "name": "Jamie Vavro", "phone": ""},
]


def _ids(found):
    return [u["id"] for u in found]


def test_sound_alike_names_find_the_right_person():
    for said in ("Vicky varo", "Vicky vavro", "Vicky", "vicky vabra", "Vicki"):
        assert _ids(dv.match_people(said, VAVROS)) == ["vicki-vavro"], said


def test_last_name_alone_is_still_ambiguous_and_ordinary_words_match_nobody():
    assert len(dv.match_people("Vavro", VAVROS)) == 5
    assert dv.match_people("did you get the same time", VAVROS) == []


def test_naming_someone_in_the_first_answer_skips_who_is_it_for():
    st = {"step": "staff_offer", "staff": "david-vavro", "misses": 0}
    d = dv.staff_decide(st, "Can you file a ticket on Vicky vabra? She spent too much time on fantasy football.",
                        "", VAVROS, "assistant")
    assert d["say"].startswith("A ticket for Vicki Vavro. Is that right?")
    assert st["step"] == "staff_confirm" and st["internal_to"] == "vicki-vavro"


def test_the_caller_is_left_out_of_a_first_answer_match():
    st = {"step": "staff_offer", "staff": "david-vavro", "misses": 0}
    dv.staff_decide(st, "this is David, one for Vicky", "", VAVROS, "assistant")
    assert st["internal_to"] == "vicki-vavro"


def test_yes_and_no_still_work_at_the_offer():
    st = {"step": "staff_offer", "staff": "david-vavro", "misses": 0}
    assert dv.staff_decide(st, "yes", "", VAVROS, "assistant")["say"] == "Who is the ticket for? Say their name."
    st = {"step": "staff_offer", "staff": "david-vavro", "misses": 0}
    assert dv.staff_decide(st, "no", "", VAVROS, "assistant")["do"] == "listen"


def test_employee_call_tells_twilio_the_team_names(env, monkeypatch):
    monkeypatch.setattr(vs, "team_fn", lambda: VAVROS)
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24],
           voice_unrouted_to="", voice_voicemail=False, voice_topics=[dict(t, employee="", backup="")
                                                                      for t in vs.DEFAULT_TOPICS])
    out = call(env, "CAh", edition=r.BUSINESS, frm="+14807470358")
    assert 'hints="David Vavro, David, Vicki Vavro, Vicki,' in out


def test_whisper_gets_the_names_as_its_prompt(monkeypatch, tmp_path):
    import sys as _sys
    import types
    monkeypatch.setattr(desk_transcribe, "engine", None)
    monkeypatch.setattr(desk_transcribe, "_models", {})
    monkeypatch.setattr(desk_transcribe, "model_path", lambda name: "MODEL-DIR")
    seen = {}

    class FakeModel:
        def __init__(self, path, device, compute_type):
            pass

        def transcribe(self, path, **kw):
            seen.update(kw)
            return iter([]), None

    monkeypatch.setitem(_sys.modules, "faster_whisper", types.SimpleNamespace(WhisperModel=FakeModel))
    desk_transcribe.transcribe(str(tmp_path / "x.wav"), "base.en", hint="Names: Vicki Vavro.")
    assert seen["initial_prompt"] == "Names: Vicki Vavro."
    seen.clear()
    desk_transcribe.transcribe(str(tmp_path / "x.wav"), "base.en")
    assert "initial_prompt" not in seen


# ── 📞 Calls: no call stays "In progress" for ever (2026-11-29) ──────────────────

def test_status_callback_fills_a_missing_outcome(env):
    store.start(env["db"], "CAhang", from_number=CALLER)
    store.finish(env["db"], "CAhang")                               # ended, but nobody set an outcome
    assert store.get(env["db"], "CAhang")["outcome"] in ("", None)
    dv.status(env["db"], {"CallSid": "CAhang", "CallStatus": "completed"}, edition=r.BUSINESS)
    assert store.get(env["db"], "CAhang")["outcome"] == "hung_up"


def test_old_unfinished_calls_show_as_hung_up(env):
    store.start(env["db"], "CAold", from_number=CALLER)
    store.update(env["db"], "CAold", started_at="2026-11-28T15:04:00+00:00")
    store.start(env["db"], "CAlive", from_number=CALLER)             # just started: may really be live
    st, d = api(env, "GET", "/desk-api/calls")
    words = {c["call_sid"]: c["outcome_words"] for c in d["calls"]}
    assert words["CAold"] == "Hung up" and words["CAlive"] == "In progress"
    st, d = api(env, "GET", "/desk-api/calls", q={"outcome": "hung_up"})
    assert [c["call_sid"] for c in d["calls"]] == ["CAold"]


def test_calls_filter_says_default_not_unrouted():
    html = (ROOT / "desk" / "index.html").read_text(encoding="utf-8")
    assert "['unrouted', 'Default']" in html and "['hung_up', 'Hung up']" in html and "'Unrouted'" not in html


# ── background noise, the keypad directory, caller intake, keypad menu (2026-12-01, David) ──────────

def test_speech_model_and_pause_go_on_every_gather():
    tw = dv._doc(dv._gather(BASE, "hi"))
    out = vs.apply_voice(tw, {"voice_speech_model": "deepgram_nova-3", "voice_speech_wait": 2})
    assert 'speechModel="deepgram_nova-3" speechTimeout="2"' in out and 'speechTimeout="auto"' not in out
    assert vs.apply_voice(tw, {"voice_speech_model": "default"}) .count('speechTimeout="auto"') == 1
    assert vs.DEFAULTS["voice_retries"] == 3 and vs.DEFAULTS["voice_speech_model"] == "deepgram_nova-3"


def test_ai_that_returns_unusable_text_is_retried_and_counts_as_a_miss(env, monkeypatch):
    settings(env)
    monkeypatch.setattr(vai, "ready", lambda s, e: (True, ""))
    env["ai"].replies = [lambda s, u: {}, lambda s, u: {}]          # empty both times (first try + its retry)
    call(env)
    out = say(env, "blah blah traffic noise")
    assert "Could you please say it again?" in out and "can't help with that" not in out
    assert store.get(env["db"], "CA1")["state"]["misses"] == 1
    env["ai"].replies = [{"say": "Sure, what's the address?", "action": "none", "args": {}}]
    assert "what's the address" in say(env, "I need my windows cleaned")
    assert store.get(env["db"], "CA1")["state"]["misses"] == 0      # understood: the count starts over


def test_every_answer_ends_with_anything_else(env):
    # 2026-12-01 (David: it doesn't say "how can I help" after every Q and A)
    assert dv.follow_up("We sell a Mini Server for $700.") == (
        "We sell a Mini Server for $700. Is there anything else I can help you with?")
    assert dv.follow_up("Which one would you like?") == "Which one would you like?"
    settings(env)
    env["ai"].replies = [{"say": "We're open 8 to 5.", "action": "none", "args": {}}]
    call(env)
    assert "We're open 8 to 5. Is there anything else I can help you with?" in say(env, "when are you open")


def test_quiet_after_an_answer_is_not_noise_and_ends_politely(env):
    settings(env)
    env["ai"].replies = [{"say": "We're open 8 to 5.", "action": "none", "args": {}}]
    call(env)
    say(env, "when are you open")
    out = say(env, "")
    assert "Are you still there?" in out and "didn't understand" not in out
    say(env, "")
    out = say(env, "")
    assert dv.SILENT_GOODBYE in out and "<Hangup/>" in out and "<Record" not in out
    assert desk_db.list_tickets(env["db"]) == []                 # no message, no call-back for a finished caller


def test_the_ais_own_error_is_kept_and_shown_on_the_transcript(env, monkeypatch):
    # 2026-12-01 (David: every call failed and the server only said "ProviderError")
    settings(env)
    monkeypatch.setattr(vai, "ready", lambda s, e: (True, ""))

    def boom(system, user):
        raise RuntimeError("HTTP 400: Your credit balance is too low")
    monkeypatch.setattr(vai, "ask_fn", boom)
    call(env)
    out = say(env, "what products do you sell")
    # the AI service is down: straight to a message, not "say it again" three times
    assert "can't look that up right now" in out and "<Record" in out and "say it again" not in out
    tx = dtools.get_call_transcript(env["db"], None, r.SOLO, call_sid="CA1")
    assert "Why turns weren't understood:" in tx and "credit balance is too low" in tx


def test_message_after_noise_goes_to_default_with_the_recording(env):
    server(env)
    store.start(env["db"], "VMn", from_number=CALLER)
    store.update(env["db"], "VMn", state={"step": "voicemail", "heard_poorly": True})
    env["ai"].replies = [{"summary": "invoice", "topic": "Billing and payments", "urgent": False}]
    res = vm.process(env["db"], "VMn", "https://api.twilio.com/2010-04-01/Accounts/AC/Recordings/RE1", "RE1",
                     edition=r.BUSINESS, base_url=BASE, business="VFS")
    d = desk_db.get_ticket_detail(env["db"], res["ticket_id"], edition=r.BUSINESS)
    assert desk_db.get_ticket(env["db"], res["ticket_id"])["assignee"] == "sched"   # the Default person, not Billing
    assert d.get("attachments")                                       # they can listen to it
    assert any("couldn't understand the caller" in m["body"] for m in d["messages"])


def test_staff_name_repeated_back_with_yes_or_no():
    # David: no keypad list (it can't scale past 9 people) - the name is said back and confirmed
    st = {"step": "staff_who", "staff": "bill", "misses": 0}
    d = dv.staff_decide(st, "mumble mumble", "", TEAM, "assistant")
    assert d["say"] == "Sorry, I didn't catch who it's for. Please say their first and last name."
    assert "press" not in d["say"]
    d = dv.staff_decide(st, "Sam", "", TEAM, "assistant")
    assert d["say"] == "A ticket for Sam. Is that right? Say yes or no." and st["internal_to"] == "sched"


def test_staff_name_never_caught_files_to_default_with_the_recording(env):
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24])
    call(env, "CAs", edition=r.BUSINESS, frm="+13865550002")              # Bill calls
    say(env, "yes", sid="CAs", edition=r.BUSINESS)
    say(env, "kshhh", sid="CAs", edition=r.BUSINESS)
    say(env, "", sid="CAs", edition=r.BUSINESS)
    out = say(env, "mmph", sid="CAs", edition=r.BUSINESS)
    assert "couldn't make out the name" in out and "<Record" in out
    env["ai"].replies = [{"summary": "ladder left at the Lopez job", "topic": "Billing and payments", "urgent": False}]
    res = vm.process(env["db"], "CAs", "https://api.twilio.com/2010-04-01/Accounts/AC/Recordings/RE1", "RE1",
                     edition=r.BUSINESS, base_url=BASE, business="VFS")
    assert desk_db.get_ticket(env["db"], res["ticket_id"])["assignee"] == "sched"     # the Default person
    d = desk_db.get_ticket_detail(env["db"], res["ticket_id"], edition=r.BUSINESS)
    assert d.get("attachments")                                                       # the recording


def test_staff_name_never_caught_takes_a_message_for_default():
    st = {"step": "staff_who", "staff": "bill", "misses": 0}
    for _ in range(2):
        assert dv.staff_decide(st, "", "", TEAM, "assistant", tries=3)["do"] == "ask"
    d = dv.staff_decide(st, "", "", TEAM, "assistant", tries=3)
    assert d["do"] == "voicemail" and st["heard_poorly"] is True and st["internal_to"] == ""


def test_staff_confirm_noise_asks_again_then_files_to_the_named_employee():
    # David: the employee is identified but the rest can't be understood - file it to them anyway
    st = {"step": "staff_confirm", "staff": "bill", "internal_to": "sched", "misses": 0}
    d = dv.staff_decide(st, "kshhh", "", TEAM, "assistant", tries=3)
    assert d["do"] == "ask" and d["say"] == "Sorry, I didn't catch that. Is the ticket for Sam? Say yes or no."
    dv.staff_decide(st, "", "", TEAM, "assistant", tries=3)
    d = dv.staff_decide(st, "", "", TEAM, "assistant", tries=3)
    assert d["do"] == "record" and st["internal_to"] == "sched"
    st = {"step": "staff_confirm", "staff": "bill", "internal_to": "sched", "misses": 0}
    assert dv.staff_decide(st, "", "1", TEAM, "assistant")["do"] == "record"      # key 1 = yes
    st = {"step": "staff_confirm", "staff": "bill", "internal_to": "sched", "misses": 0}
    dv.staff_decide(st, "", "2", TEAM, "assistant")                                # key 2 = no
    assert st["step"] == "staff_who"


def test_name_and_number_helpers():
    assert dv.clean_name("Yes, my name is jane smith.") == "Jane Smith"
    assert dv.clean_name("") == ""
    assert dv.heard_number("", "3865550123") == "+13865550123"
    assert dv.heard_number("386 555 0123", "") == "+13865550123"
    assert dv.heard_number("three eight six five five five oh one two three", "") == "+13865550123"
    assert dv.heard_number("yes", "") == "" and dv.heard_number("", "12") == ""
    assert dv.say_number("+13865550123") == "3 8 6, 5 5 5, 0 1 2 3"
    assert dv.dashed_number("+13865550123") == "386-555-0123"


def test_known_caller_name_is_not_asked_and_a_different_number_is_noted(env):
    settings(env)
    desk_db.upsert_contact(env["db"], name="Lopez", phone=CALLER)
    env["ai"].replies = [{"say": "", "action": "propose_ticket", "args": {"details": "wash the driveway"}}]
    call(env)
    out = say(env, "driveway")
    assert "name" not in out and "best number to call you back" in out
    out = say(env, "", digits="3865550123")
    assert "Lopez, call back at 3 8 6, 5 5 5, 0 1 2 3." in out
    say(env, "yes")
    t = desk_db.list_tickets(env["db"])[0]
    assert "Call back at 386-555-0123." in desk_db.get_ticket(env["db"], t["ticket_id"])["description"]


def test_no_caller_id_but_a_number_given_files_a_real_ticket(env):
    settings(env)
    env["ai"].replies = [{"say": "", "action": "propose_ticket", "args": {"title": "Windows", "details": "clean windows"}}]
    call(env, frm="Anonymous")
    say(env, "windows please")
    out = say(env, "Jane Smith")
    assert "What's the best number to call you back?" in out
    assert "didn't get that" in say(env, "")
    out = say(env, "", digits="3865550123")
    assert "Jane Smith, call back at 3 8 6, 5 5 5, 0 1 2 3." in out
    say(env, "yes")
    t = desk_db.list_tickets(env["db"])[0]
    assert t["title"] == "Windows"                                 # not a call-back ticket
    c = desk_db.get_contact(env["db"], t["contact_id"])
    assert c["name"] == "Jane Smith" and c["phone"] == "+13865550123"


def test_topic_key_validation_and_menu_order(env):
    topics = [dict(t, employee="", backup="") for t in vs.DEFAULT_TOPICS]
    topics[2]["key"], topics[0]["key"] = "3", "2"
    s = {"voice_menu": True, "voice_topics": topics}
    assert [k for k, _r in vs.menu(s)] == ["2", "3"]
    assert vs.menu(dict(s, voice_menu=False)) == []
    bad = [dict(t) for t in topics]
    bad[1]["key"] = "2"
    with pytest.raises(desk_db.DeskError, match="key"):
        server(env, voice_topics=bad)
    bad[1]["key"] = "1"                                             # 0 and 1 are taken (person, message)
    with pytest.raises(desk_db.DeskError, match="key"):
        server(env, voice_topics=bad)


def test_phone_tab_saves_the_noise_and_menu_settings():
    out = gp.form_to_values({"voice_speech_model": "googlev2_telephony", "voice_speech_wait": "3",
                             "voice_retries": "4", "voice_menu": True,
                             "voice_topics": [{"name": "Billing", "listen": "", "key": "2"}]}, r.BUSINESS)
    assert out["voice_speech_model"] == "googlev2_telephony" and out["voice_speech_wait"] == 3
    assert out["voice_retries"] == 4 and out["voice_menu"] is True and out["voice_topics"][0]["key"] == "2"
    src = (ROOT / "desk_gui_phone.py").read_text(encoding="utf-8")
    assert "Noisy calls" in src and "Keypad menu" in src and '("Key",)' in src


def _employee_call(env, on):
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24],
           voice_staff_as_customer=on)
    env["ai"].replies = [{"say": "", "action": "propose_ticket", "args": {"details": "clean the shop windows"}},
                         {"say": "", "action": "quote", "args": {"service": "WIN-EXT"}}]
    call(env, "CAe", edition=r.BUSINESS, frm="+13865550002")                  # Bill, an employee
    say(env, "no", sid="CAe", edition=r.BUSINESS)                             # no internal ticket


def test_employee_can_file_and_book_like_a_customer_when_switched_on(env):
    # 2026-12-02 (David: "allow employees to buy and schedule services through the AI Assistant")
    _employee_call(env, True)
    out = say(env, "I need my shop windows cleaned", sid="CAe", edition=r.BUSINESS)
    assert "May I have your name" in out and "belongs to our team" not in out
    system = env["ai"].calls[-1][0]
    assert "Help them exactly like a customer" in system and "not a customer" not in system


def test_employee_is_kept_off_customer_requests_when_switched_off(env):
    _employee_call(env, False)
    out = say(env, "I need my shop windows cleaned", sid="CAe", edition=r.BUSINESS)
    assert "belongs to our team" in out.split("<Record")[0] and desk_db.list_tickets(env["db"]) == []
    assert "best number to call you back" not in out                          # not the customer prompt
    env["ai"].replies = [{"say": "", "action": "quote", "args": {"service": "WIN-EXT"}}]
    call(env, "CAe2", edition=r.BUSINESS, frm="+13865550002")
    say(env, "no", sid="CAe2", edition=r.BUSINESS)
    out = say(env, "how much for exterior windows", sid="CAe2", edition=r.BUSINESS)
    assert "Booking by phone is for customers" in out
    assert vs.DEFAULTS["voice_staff_as_customer"] is False
    src = (ROOT / "desk_gui_phone.py").read_text(encoding="utf-8")
    assert "Employees can get quotes, book services and file requests like a customer" in src


def test_greet_everyone_the_same(env):
    """2026-12-02 (David: "I meant just in the greeting message"): with 'Greet everyone the same' on, an employee
    hears the customers' greeting (and its recording notice) by name, then the usual internal-ticket question.
    A known customer is greeted by name too; an unknown caller gets the plain greeting."""
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24],
           voice_greeting="Hello, my name is Lexy. This line is being recorded.", voice_same_for_all=True)
    out = call(env, "CAs1", edition=r.BUSINESS, frm="+13865550002")                # Bill, an employee
    assert ("Hi Bill. Hello, my name is Lexy. This line is being recorded. Would you like to file an internal "
            "ticket for another employee? Say yes or no.") in out
    assert dv.NOTICE not in out and "press 0" not in out                           # no second notice, no extra lines
    assert dv.store.get(env["db"], "CAs1")["state"]["step"] == "staff_offer"        # the rest of the call as before
    desk_db.upsert_contact(env["db"], name="Mrs. Lopez Garcia", phone="386-555-0177",
                           actor={"id": "portal", "role": "customer"})
    out = call(env, "CAs2", edition=r.BUSINESS, frm="+13865550177")
    assert "Hi Mrs. Lopez. Hello, my name is Lexy." in out
    out = call(env, "CAs3", edition=r.BUSINESS, frm="+13865550178")                # unknown
    assert "Hi " not in out and "Hello, my name is Lexy." in out


def test_greet_everyone_the_same_is_off_by_default(env):
    assert vs.DEFAULTS["voice_same_for_all"] is False
    server(env, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24])
    out = call(env, "CAs4", edition=r.BUSINESS, frm="+13865550002")
    assert "internal ticket" in out                                                # the employee question, as before
    assert dv.greet_name("Mrs. Lopez") == "Mrs. Lopez" and dv.greet_name("david vavro") == "david"
    assert "voice_same_for_all" in gp.BOOL_FIELDS


def _menu_server(env, **kw):
    topics = [dict(t, employee="", backup="") for t in vs.DEFAULT_TOPICS]
    topics[2].update(employee="bill", backup="backup", key="2")        # Billing and payments
    server(env, voice_menu=True, voice_topics=topics, **kw)
    return topics[2]["name"]


def test_menu_in_the_greeting_and_a_key_rings_the_topic_employee(env):
    name = _menu_server(env, voice_mode="assistant", voice_transfer_number="+13865559999", voice_transfer_hours=[0, 24])
    out = call(env, edition=r.BUSINESS)
    assert f"For {name}, press 2." in out
    out = say(env, "", digits="2", edition=r.BUSINESS)
    assert "<Dial" in out and "+13865550002" in out and "Connecting you to Bill" in out
    st = store.get(env["db"], "CA1")["state"]
    assert st["menu_topic"] == name and st["menu_key"] == "2"
    out = dv.dial_done(env["db"], {"CallSid": "CA1", "DialCallStatus": "no-answer"}, edition=r.BUSINESS, base_url=BASE)
    assert "<Record" in out                                        # nobody picked up: a message for that topic


def test_menu_out_of_hours_takes_a_message_routed_by_the_key(env):
    name = _menu_server(env, voice_mode="assistant", voice_transfer_number="+13865559999",
                        voice_transfer_hours=[20, 21] if dt.datetime.now().hour < 12 else [1, 2])
    call(env, edition=r.BUSINESS)
    out = say(env, "", digits="2", edition=r.BUSINESS)
    assert "<Record" in out and "<Dial" not in out
    env["ai"].replies = [{"summary": "something", "topic": "Weather chat", "urgent": False}]   # the AI guesses wrong
    res = vm.process(env["db"], "CA1", "https://api.twilio.com/2010-04-01/Accounts/AC/Recordings/RE1", "RE1",
                     edition=r.BUSINESS, base_url=BASE, business="VFS")
    assert desk_db.get_ticket(env["db"], res["ticket_id"])["assignee"] == "bill"     # the key wins
    _ = name


def test_messages_mode_menu_waits_for_a_key_then_records(env):
    _menu_server(env)
    out = call(env, edition=r.BUSINESS)
    assert '<Gather input="dtmf"' in out and "<Record" not in out and "press 2" in out
    out = say(env, "", digits="", edition=r.BUSINESS)              # no key: the message
    assert "<Record" in out


# ── installer ──────────────────────────────────────────────────────────────────

def test_installer_ships_the_new_files():
    iss = (ROOT / "AI-Prowler-Setup.iss").read_text(encoding="utf-8", errors="replace")
    assert 'Source: "desk_*.py"' in iss                           # the wildcard ships them
    req = (ROOT / "requirements.txt").read_text(encoding="utf-8", errors="replace")
    assert "faster-whisper==" in req
    for name in ("desk_voice.py", "desk_voicemail.py", "desk_voice_quote.py", "desk_voice_relay.py",
                 "desk_voice_http.py", "desk_voice_settings.py", "desk_voice_store.py", "desk_voice_ai.py",
                 "desk_transcribe.py"):
        assert name in iss, name
