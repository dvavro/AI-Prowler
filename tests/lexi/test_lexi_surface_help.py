"""Lexi surface-repair / instant-help / busy-UX regressions (2026-12-19).

Screenshot bug: panel Idle, 'How can you help me' x4, each answered
'This Lexi surface is not registered to your session.' + an
'Answer - no source checked' card from an operate timeout.
Mocked/sandbox only: no paid API, no live data.
"""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import actions, answers, panel as web  # noqa: E402
from lexi import session as lexi_session  # noqa: E402
from lexi.session import LexiSession, parse_help_request  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402
from lexi.summaries import parse_summary_request  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OWNER = {"id": "ownerA", "name": "Owner", "role": "owner",
         "mode": "personal"}


def _sess(tmp_path):
    s = LexiSession(dict(OWNER),
                    store=SettingsStore(tmp_path / "s.json"))
    s.mode = "both"
    return s


def _api(tmp_path, path, body, identity=None):
    return web.api_response(
        path, "POST", json.dumps(body).encode(),
        identity or dict(OWNER),
        store=SettingsStore(tmp_path / "s.json"))


def _texts(events):
    return [e.get("text", "") for e in events
            if e.get("type") == "transcript" and e.get("role") == "lexi"]


# ---- 1. surface auto-repair (server) --------------------------------

def test_unknown_surface_message_repairs_instead_of_erroring(tmp_path):
    lexi_session.reset_sessions_for_tests()
    status, r = _api(tmp_path, "/lexi-api/message", {
        "surface_id": "panel:lexi_panel:stale123",
        "session_id": "old-session-after-restart",
        "text": "How can you help me", "client_msg_id": "a1"})
    assert status == 200 and r["ok"], r
    assert "not registered" not in json.dumps(r)
    assert any("Phase 1" in t for t in _texts(r["events"]))
    # surface now registered under the exact presented id
    sess = lexi_session.get_or_create_session(
        dict(OWNER), "browser", SettingsStore(tmp_path / "s.json"))
    assert "panel:lexi_panel:stale123" in sess.surfaces


def test_all_action_routes_repair_unknown_surface(tmp_path):
    lexi_session.reset_sessions_for_tests()
    for path, body in [
            ("/lexi-api/greet", {"open_id": "o1"}),
            ("/lexi-api/setup", {"action": "check"}),
            ("/lexi-api/summary", {"action": "build", "kind": "pending"}),
            ("/lexi-api/action", {"action": "audit_today"}),
            ("/lexi-api/task", {"action": "status"}),
            ("/lexi-api/events", {"since": 0}),
            ("/lexi-api/surface", {"action": "heartbeat"})]:
        body = dict(body, surface_id="widget:jobs:stale9")
        status, r = _api(tmp_path, path, body)
        assert r.get("error") != "unknown_surface", (path, r)
        assert status == 200, (path, status, r)


def test_approve_unknown_surface_still_token_gated(tmp_path):
    lexi_session.reset_sessions_for_tests()
    status, r = _api(tmp_path, "/lexi-api/approve", {
        "surface_id": "panel:lexi_panel:stale1", "action_id": "x",
        "approval_token": "wrong", "method": "tap"})
    assert r.get("error") != "unknown_surface"
    assert not r["ok"]  # no pending / bad token: nothing executed


def test_busy_surface_not_pruned_during_thinking(tmp_path):
    s = _sess(tmp_path)
    entry = s.register_surface(kind="panel", app="lexi_panel",
                               client_surface_id="p1", now=1000.0)
    sid = entry["surface_id"]
    s.touch_surface(sid, busy=True, now=1000.0)
    s._prune_surfaces(now=1000.0 + 120)  # >45s stale, still busy
    assert sid in s.surfaces
    s._prune_surfaces(now=1000.0 + lexi_session.SURFACE_BUSY_SEC + 60)
    assert sid not in s.surfaces  # eventually prunes when idle


def test_repair_preserves_id_and_claims_voice(tmp_path):
    s = _sess(tmp_path)
    e = s.repair_surface("widget:crm:abc", now=2000.0)
    assert e["surface_id"] == "widget:crm:abc"
    assert s.active_surface_id == "widget:crm:abc"
    assert s.can_speak("widget:crm:abc", now=2000.0)


# ---- 2. deterministic instant help; Spanish English-only ----------

def test_help_intents_en_spanish_gated_and_non_help():
    for t in ("How can you help me", "how can you help me?",
              "What can you do", "help", "?", "can you help me"):
        assert parse_help_request(t) == "en", t
    for t in ("¿Cómo puedes ayudarme?", "en qué puedes ayudarme",
              "qué puedes hacer", "ayuda"):
        # English only (2026-12-20): gated off, session replies
        # with the English-only line instead.
        assert parse_help_request(t) is None, t
    for t in ("help me set up", "help me create a job",
              "how can you help me set up email"):
        assert parse_help_request(t) is None, t


def test_help_answer_instant_no_model_no_card(tmp_path):
    s = _sess(tmp_path)

    class Boom:
        def run(self, *a, **k):
            raise AssertionError("model must not run for help")
    s.operate_engine = Boom()
    events = s.message("How can you help me")
    text = " ".join(_texts(events))
    for phase in ("Phase 1", "Phase 2", "Phase 3", "Phase 4"):
        assert phase in text
    assert "what's pending" in text and "open CRM" in text
    assert not [e for e in events if e.get("type") in
                ("card", "confirmation_request")]
    es = s.message("¿Cómo puedes ayudarme?")
    assert "only support English for now" in " ".join(_texts(es))
    assert "Fase 1" not in " ".join(_texts(es))


def test_spanish_pending_gated_english_only():
    # English only (2026-12-20): Spanish pending no longer parses;
    # English pending is unchanged.
    assert parse_summary_request("¿Qué está pendiente?") is None
    assert parse_summary_request("qué tengo pendiente") is None
    assert parse_summary_request("trabajos pendientes") is None
    assert parse_summary_request("qué necesita mi atención") is None
    assert parse_summary_request("what's pending") == "pending"


def test_english_only_instruction_in_persona():
    assert "Always reply in English only" in actions.PERSONA
    assert "same language the user used" not in actions.PERSONA


# ---- 3. operate timeout: honest, no unverified card ------------------

def test_operate_timeout_no_unverified_card(tmp_path):
    s = _sess(tmp_path)

    class TimeoutEngine:
        def run(self, session, text, surface_id=None, progress=None):
            if progress:
                progress("connecting")
            return {"error_kind": "timeout",
                    "text": "I couldn't reach AI-Prowler's tools in "
                            "time (timed out). Nothing was changed "
                            "or sent. Please try again in a moment."}
    s.operate_engine = TimeoutEngine()
    events = s.message("How is the weather in Ormond?")
    text = " ".join(_texts(events))
    assert "try again" in text
    assert "unverified" not in text
    assert not [e for e in events if e.get("type") == "card"]
    assert any(e.get("type") == "progress" for e in s.events)


def test_ground_text_passes_non_answers_through():
    r = {"error_kind": "timeout", "sources": []}
    assert answers.ground_text("timed out, try again", r) == \
        "timed out, try again"


def test_offered_timeout_classified_and_audited(tmp_path):
    class DeadExecutor:
        def list_tools(self):
            raise TimeoutError("timed out")
        def close(self):
            pass
    eng = actions.OperateEngine(provider=lambda *a: {},
                                executor=DeadExecutor())
    eng.provider.ready = lambda: (True, "")
    s = _sess(tmp_path)
    result = eng.run(s, "do something")
    assert result["error_kind"] == "timeout"
    assert "try again" in result["text"]


def test_deadline_sensible():
    assert actions.DEADLINE_SEC <= 90


# ---- 4. empty transcript ---------------------------------------------

def test_transcribe_empty_is_plain_prompt(tmp_path, monkeypatch):
    lexi_session.reset_sessions_for_tests()
    monkeypatch.setattr(web, "transcribe_audio",
                        lambda body, ct: {"ok": True, "text": "  "})
    status, r = web.api_response(
        "/lexi-api/transcribe", "POST", b"audio", dict(OWNER),
        store=SettingsStore(tmp_path / "s.json"),
        query="surface_id=panel:lexi_panel:stale2")
    assert status == 200 and r["ok"] and r["empty"]
    assert "didn't catch that" in r["message"]


# ---- 5. clients: repair/retry, busy coalesce, mic UX -----------------

def test_clients_repair_busy_and_mic_ux():
    for rel in (r"lexi\web\index.html", r"lexi\web\widget.js"):
        t = (ROOT / rel).read_text(encoding="utf-8")
        assert "apiRepair" in t, rel
        assert "unknown_surface" in t and "session_expired" in t, rel
        assert "Already working on that" in t, rel   # duplicate coalesce
        assert "Queued: " in t, rel                  # visible queue
        assert "startElapsed" in t, rel              # elapsed timers
        assert '"Transcribing"' in t, rel
        assert "didn't catch that" in t, rel         # empty transcript
        assert "showNotice" in t, rel                # no internal-error turn
        assert "not registered" not in t, rel
        # message/action/task/summary/setup/greet go through repair
        for route in ("message", "task", "action", "summary",
                      "setup", "greet"):
            assert f'apiRepair("/lexi-api/{route}"' in t, (rel, route)
        # progress events render as caption, not transcript
        assert 'ev.type === "progress"' in t, rel
        # heartbeat reports busy so server pins the surface
        assert "busy: !!(recording || busy)" in t, rel


# ---- 6. manual-RAG core function -------------------------------------

from lexi import manual  # noqa: E402

GUIDE_SEARCH = (
    '[1] COMPLETE_USER_GUIDE.md chunk 3/158 similarity: 0.4\n'
    '[SOURCE: AI-Prowler/COMPLETE_USER_GUIDE.md | chunk 3/158 | '
    'modified 2026-12-13]\n'
    'AI-Prowler — Complete User Guide Version 9.7.1\n'
    '## Jobs\nCreate a job from the Jobs page: tap New Job, pick '
    'the customer, set the date, save.\n')
NO_GUIDE_SEARCH = '[1] notes.md chunk 1/2\n[SOURCE: notes.md | chunk 1/2]\nhi\n'


class _FakeExecutor:
    def __init__(self, search_text):
        self.search_text = search_text
        self.calls = []

    def call_tool(self, name, args):
        self.calls.append((name, args))
        if name == "search_documents":
            return self.search_text
        if name == "index_path":
            return "Indexed 158 chunks."
        return "ok"

    def close(self):
        pass


class _FakeOperate:
    def __init__(self, executor, provider=None):
        self.executor = executor
        self.provider = provider or (lambda *a: {
            "text": "1. Open Jobs. 2. Tap New Job. 3. Pick the "
                    "customer and save.", "tool_calls": []})

    def _executor_for(self, identity):
        return self.executor

    def _tool_results(self, fmt, results):
        return {"role": "tool", "content": results[0][1]}


def _manual_sess(tmp_path, search_text, guide_mtime=None):
    s = _sess(tmp_path)
    guide = tmp_path / "COMPLETE_USER_GUIDE.md"
    guide.write_text("# Guide\n## Version 9.7.1\n", encoding="utf-8")
    if guide_mtime:
        os.utime(guide, (guide_mtime, guide_mtime))
    fake = _FakeExecutor(search_text)
    eng = manual.ManualEngine(_FakeOperate(fake), guide_path=str(guide))
    s.manual_engine = eng
    # Approvals resume through the session's real operate engine: give it
    # the fake too. Without this, approving "index the guide" called the
    # LIVE install's index_path, which tracked this temp file in the real
    # Update Index list on every run (36 entries found 2026-12-20).
    s._operate().executor = fake
    return s, eng


def test_howto_routing_en_spanish_gated_not_generic():
    assert manual.parse_howto_request("How do I create a job?") == "en"
    assert manual.parse_howto_request("how to add a customer") == "en"
    assert manual.parse_howto_request("¿Cómo creo un trabajo?") is None
    assert manual.parse_howto_request(
        "cómo puedo enviar una factura") is None
    assert manual.parse_howto_request("How can you help me") is None
    assert manual.parse_howto_request("How is the weather?") is None
    assert manual.parse_howto_request("How many jobs today?") is None


def test_manual_indexed_answer_cited_with_offers(tmp_path):
    import datetime
    fresh = datetime.datetime(2026, 12, 13, 12).timestamp()
    s, eng = _manual_sess(tmp_path, GUIDE_SEARCH, guide_mtime=fresh)
    s._howto = lambda *a: None                            # as for a question without a walk-through (howto.py)
    events = s.message("How do I create a job?")
    text = " ".join(_texts(events))
    assert "New Job" in text
    assert "COMPLETE_USER_GUIDE.md" in text  # citation
    assert "unverified" not in text
    assert "take you there" in text and "do it for you" in text
    cards = [e["card"] for e in events if e.get("card")]
    assert cards and cards[0]["type"] == "manual_answer"
    assert cards[0]["grounded"] and cards[0]["sources"]
    assert {o["id"] for o in cards[0]["offers"]} >= {
        "take_me_there", "open_app", "do_it"}


def test_manual_not_indexed_offers_index_card_no_model(tmp_path):
    s, eng = _manual_sess(tmp_path, NO_GUIDE_SEARCH)
    s._howto = lambda *a: None                            # as for a question without a walk-through (howto.py)
    events = s.message("How do I create a job?")
    text = " ".join(_texts(events))
    assert "isn't indexed" in text and "tap Approve" in text
    assert s.pending is not None
    card = s.pending_card()
    assert card["tool"] == "index_path" or "index" in json.dumps(card).lower()
    # approval executes index_path once via fake executor
    out = s.resolve_pending(action_id=s.pending[0].action_id,
                            token=s.pending[1], method="tap")
    assert out["ok"], out
    assert "indexed" in " ".join(_texts(out["events"])).lower()


def test_manual_stale_answers_and_offers_refresh(tmp_path):
    import datetime
    newer = datetime.datetime(2026, 12, 19, 12).timestamp()
    s, eng = _manual_sess(tmp_path, GUIDE_SEARCH, guide_mtime=newer)
    s._howto = lambda *a: None                            # as for a question without a walk-through (howto.py)
    events = s.message("How do I create a job?")
    text = " ".join(_texts(events))
    assert "New Job" in text and "stale" in text
    cards = [e["card"] for e in events if e.get("card")]
    assert cards[0]["guide"]["stale"] is True
    assert any(o["id"] == "refresh_index" for o in cards[0]["offers"])


def test_manual_spanish_howto_english_only_no_search(tmp_path):
    # English only (2026-12-20): Spanish how-to never reaches the
    # manual search or the model.
    import datetime
    fresh = datetime.datetime(2026, 12, 13, 12).timestamp()
    s, eng = _manual_sess(tmp_path, GUIDE_SEARCH, guide_mtime=fresh)
    calls = []
    eng.operate.provider = lambda *a: calls.append(a) or {
        "text": "invented", "tool_calls": []}
    events = s.message("¿Cómo creo un trabajo?")
    text = " ".join(_texts(events))
    assert "only support English for now" in text
    assert "Fuente" not in text
    assert calls == []
    assert eng.operate.executor.calls == []


def test_guide_status_parse_live_shape():
    disk = {"path": "x", "version": "9.7.1", "mtime": 0}
    st = manual.guide_status_from_search(GUIDE_SEARCH, disk)
    assert st["indexed"] and st["chunks"] == 158
    assert st["indexed_version"] == "9.7.1" and not st["stale"]
    st2 = manual.guide_status_from_search(NO_GUIDE_SEARCH, disk)
    assert not st2["indexed"]


# ---- 7. restart seq reset + cancel-task vs pending (Task B E2E) ------

def test_clients_reset_seq_on_session_change():
    # Server restart recreates the session and seq restarts at 1;
    # without resetting dedupe/poll state every new answer is dropped
    # and the panel sits in Thinking forever (found by creative E2E).
    for rel in (r"lexi\web\index.html", r"lexi\web\widget.js"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "snap.session_id !== sessionId" in text, rel
        assert "seenSeq = {}; spokenSeq = {}; lastSeq = 0" in text, rel


def test_cancel_task_outranks_pending_phrase_check(tmp_path):
    s = _sess(tmp_path)
    s.create_pending(tool="create_job", summary="Create job",
                     payload={"args": {"customer": "Alvarez"}})
    assert s.pending is not None
    events = s.message("cancel task")
    text = " ".join(_texts(events))
    assert "tap Approve" not in text
    assert s.pending is None  # held card dies with the task


# ---- 8. manual relevance + retrieval latency; Spanish gated -------
# Live failure: "¿Cómo creo un trabajo nuevo?" searched the English
# guide in Spanish, got an irrelevant HR chunk, the model returned a
# tool call with no text, and the excerpt fallback quoted the HR
# chunk with a citation and offered "Open Lexi". Mocked only.

HR_SEARCH = (
    '[1] COMPLETE_USER_GUIDE.md chunk 90/158 similarity: 0.21\n'
    '[SOURCE: AI-Prowler/COMPLETE_USER_GUIDE.md | chunk 90/158 | '
    'modified 2026-12-13]\n'
    '## HR\nIn HR Admin, open the employee record to edit details, '
    'or open Time Off to approve a leave request.\n')


def test_spanish_query_expansion_gated_off():
    # English only (2026-12-20): no Spanish translation/expansion.
    for es in ("¿Cómo creo un trabajo nuevo?",
               "¿Cómo envío una factura?",
               "¿Cómo apruebo una ruta?",
               "¿Cómo agrego un cliente?",
               "¿Cómo agendo una cita?",
               "¿Cómo envío un estimado?",
               "¿Cómo configuro la clave api?"):
        assert manual.expand_query(es, "es") == es, es
    # English questions pass through unchanged (no query dilution).
    assert manual.expand_query("How do I create a job?", "en") == \
        "How do I create a job?"


def test_spanish_app_offers_gated_english_offers_stay():
    # English only (2026-12-20): Spanish nouns never steer the
    # offer; the English equivalents still do.
    for es in ("¿Cómo creo un trabajo nuevo?",
               "¿Cómo agrego clientes?", "enviar una factura",
               "aprobar la ruta", "enviar la cotización",
               "editar un empleado",
               "crear un trabajo para un cliente"):
        assert manual._app_offer(es) == ("", ""), es
    assert manual._app_offer("create a new job") == ("/jobs/", "Jobs")
    assert manual._app_offer("add customers") == ("/crm/", "CRM")
    assert manual._app_offer("send an invoice") == ("/jobs/", "Jobs")
    assert manual._app_offer("send the estimate") == \
        ("/estimator/", "Estimator")
    assert manual._app_offer("edit an employee") == ("/hr_admin/", "HR")


def test_chunk_relevance_gate():
    q = "How do I create a new job?"
    assert manual.relevant_chunks(HR_SEARCH, q) == []
    rel = manual.relevant_chunks(GUIDE_SEARCH, q)
    assert rel and rel[0]["section"] == "Jobs"
    assert rel[0]["similarity"] == 0.4
    assert manual.chunk_relevance(q, "HR", "employee time off", 0.21) == 0.0


def test_howto_relevant_citation_jobs_offer_one_search(tmp_path):
    import datetime
    fresh = datetime.datetime(2026, 12, 13, 12).timestamp()
    s, eng = _manual_sess(tmp_path, GUIDE_SEARCH, guide_mtime=fresh)
    # Spanish first: English-only reply, no search, no model.
    events = s.message("¿Cómo creo un trabajo nuevo?")
    assert "only support English for now" in " ".join(_texts(events))
    assert eng.operate.executor.calls == []
    eng.operate.provider = lambda *a: {
        "text": "1. Open Jobs. 2. Tap New Job. 3. Save.",
        "tool_calls": []}
    s._howto = lambda *a: None                            # as for a question without a walk-through (howto.py)
    events = s.message("How do I create a new job?")
    text = " ".join(_texts(events))
    assert "Source: COMPLETE_USER_GUIDE.md" in text and "Jobs" in text
    assert "open Jobs" in text and "open Lexi" not in text
    cards = [e["card"] for e in events if e.get("card")]
    offers = {o["id"]: o for o in cards[0]["offers"]}
    assert offers["open_app"]["route"] == "/jobs/"
    assert offers["open_app"]["label"] == "Open Jobs"
    searches = [a for n, a in eng.operate.executor.calls
                if n == "search_documents"]
    assert len(searches) == 1, searches  # no separate status search
    assert "create" in searches[0]["query"]
    assert "job" in searches[0]["query"]
    assert eng.last_retrieval["search_documents"] == 1
    assert eng.last_retrieval["status_search"] == 0
    assert eng.last_retrieval["list_tools"] == 0


def test_irrelevant_chunk_honest_english_no_citation_no_model(tmp_path):
    import datetime
    fresh = datetime.datetime(2026, 12, 13, 12).timestamp()
    s, eng = _manual_sess(tmp_path, HR_SEARCH, guide_mtime=fresh)
    calls = []

    def provider(*a):
        calls.append(a)
        return {"text": "invented", "tool_calls": []}
    eng.operate.provider = provider
    s._howto = lambda *a: None                            # as for a question without a walk-through (howto.py)
    events = s.message("How do I create a new job?")
    text = " ".join(_texts(events))
    assert "couldn't find that in the AI-Prowler manual" in text, text
    assert "Source" not in text and "COMPLETE_USER_GUIDE" not in text
    assert "employee" not in text and "Time Off" not in text
    assert calls == []  # no model spend on a relevance miss
    assert not [e for e in events if e.get("card")]
    # topic + one English-keyword retry; status read off topic hit
    assert eng.last_retrieval["search_documents"] == 2
    assert eng.last_retrieval["retry_search"] == 1
    assert eng.last_retrieval["status_search"] == 0


def test_model_tool_call_no_text_falls_back_to_relevant_excerpt(tmp_path):
    import datetime
    fresh = datetime.datetime(2026, 12, 13, 12).timestamp()
    s, eng = _manual_sess(tmp_path, GUIDE_SEARCH, guide_mtime=fresh)
    rounds = []

    def provider(system, messages, tools):
        rounds.append(messages)
        if len(rounds) == 1:
            return {"text": "", "tool_calls": [
                {"id": "c1", "name": "search_documents",
                "args": {"query": "create new job"}},],
                "assistant": {"role": "assistant", "content": ""},
                "format": "openai"}
        return {"text": "", "tool_calls": []}
    eng.operate.provider = provider
    result = eng.answer(s, "How do I create a new job?", lang="en")
    assert "New Job" in result["text"], result
    assert "Source: COMPLETE_USER_GUIDE.md" in result["text"]
    assert "open Jobs" in result["text"]
    searches = [a for n, a in eng.operate.executor.calls
                if n == "search_documents"]
    # pre-retrieval + model search; model query was expanded too
    assert len(searches) == 2
    assert "job" in searches[1]["query"]


def test_retrieval_call_counts_and_status_cache(tmp_path):
    import datetime
    fresh = datetime.datetime(2026, 12, 13, 12).timestamp()
    s, eng = _manual_sess(tmp_path, GUIDE_SEARCH, guide_mtime=fresh)
    ex = eng.operate.executor
    eng.answer(s, "How do I create a job?", lang="en")
    assert eng.last_retrieval["search_documents"] == 1
    eng.answer(s, "How do I create a job?", lang="en")
    assert eng.last_retrieval["search_documents"] == 1  # still one
    before = len(ex.calls)
    st = eng.status(s)
    assert st["indexed"] and len(ex.calls) == before  # cached, no call
    # not-indexed: topic + status once, then cached (topic only)
    s2, eng2 = _manual_sess(tmp_path, NO_GUIDE_SEARCH)
    eng2.answer(s2, "How do I create a job?", lang="en")
    assert eng2.last_retrieval["search_documents"] == 2
    assert eng2.last_retrieval["status_search"] == 1
    eng2.answer(s2, "How do I create a job?", lang="en")
    assert eng2.last_retrieval["search_documents"] == 1
    # cache expiry re-checks (stale/not-indexed detection preserved)
    eng2._status_cache = (eng2._status_cache[0] - 10000,
                          eng2._status_cache[1], eng2._status_cache[2])
    eng2.answer(s2, "How do I create a job?", lang="en")
    assert eng2.last_retrieval["status_search"] == 1
    # guide file change invalidates the cache immediately
    eng.invalidate_status()
    before = len(ex.calls)
    eng.status(s)
    assert len(ex.calls) == before + 1
