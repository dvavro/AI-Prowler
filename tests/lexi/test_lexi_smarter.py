"""Lexi "not as smart as Claude" fixes (2026-12-20).

Live 11:04-11:05 session: speech-to-text heard a read-back request in a
reworded form, the exact phrase lists missed it, the model got the turn
and said it "can't make sound". How-to answers missed the guide section
with the steps; 120 tool schemas went to the model every round; a stale
guide warning came from a changelog line.

Covered here, with fakes only (no paid calls, no live install, no real
Whisper model):
  1. looser read-back / repeat matching (today's phrasings), real
     lookups still go to operate;
  2. Lexi's instructions describe her voice and abilities;
  3. the model can call Lexi's local abilities (transcript, repeat,
     how-to) and they run locally, never through the tool executor;
  4. tools offered per question: a focused set (far fewer than 120),
     relevant to the question, plus lexi_find_tools for more;
  5. hearing: small.en when present, base.en + background download when
     not, fallback on failure, Lexi word hint, heard text logged;
  6. how-to: exact-text guide search finds "Create a New Job"; the guide
     section matches the real Jobs app; version read from the title only;
     the guide copy on disk wins over an old copy.
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import actions, answers, debug_log, manual, policy  # noqa: E402
from lexi import session as lexi_session  # noqa: E402
from lexi.actions import OperateEngine  # noqa: E402
from lexi.audit import AuditStore  # noqa: E402
from lexi.session import LexiSession  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "COMPLETE_USER_GUIDE.md"
JOBS_HTML = ROOT / "jobs" / "index.html"
OWNER = {"id": "ownerA", "name": "Owner", "role": "owner",
         "mode": "personal"}


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("LEXI_DEBUG_PATH", str(tmp_path / "debug.jsonl"))
    monkeypatch.setenv("LEXI_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("LEXI_MANUAL_PREWARM", "0")
    manual.reset_search_state_for_tests()
    monkeypatch.setattr(lexi_session._audit_store, "path",
                        tmp_path / "audit.jsonl")
    actions._catalog_cache.clear()
    yield
    actions._catalog_cache.clear()
    manual.reset_search_state_for_tests()


# ---------------------------------------------------------------- 1 ----
TRANSCRIPT_YES = [
    "repeat these transcripts",           # the live mishearing
    "repeat the transcript",
    "Repeat the transcript.",
    "read back",
    "read it all back",
    "can you read the transcript back to me please",
    "Lexi, read me the whole conversation",
    "please read the chat out loud",
    "could you go over our conversation again",
    "read the full transcript to me",     # old exact phrase still works
]
TRANSCRIPT_NO = [
    "read the transcript of call 5",
    "read the transcript from the Smith call",
    "repeat the transcript of ticket 12",
    "read the conversation with Jane",
    "read the invoice",
    "what is a transcript",
    "email the transcript to Bob",
]
REPEAT_YES = [
    "can you say that again", "Say that again please.",
    "I didn't catch that", "what did you just say", "Come again?",
    "repeat your last answer", "Could you repeat that?",
    "read that back", "repeat", "one more time",
]
REPEAT_NO = [
    "repeat the job for next week", "say hello to Bob", "read", "say",
    "repeat the transcript", "repeat JOB-0003", "read the invoice",
]


@pytest.mark.parametrize("text", TRANSCRIPT_YES)
def test_transcript_variants_match(text):
    assert answers.parse_transcript_request(text) == "en", text


@pytest.mark.parametrize("text", TRANSCRIPT_NO)
def test_real_lookups_never_match_transcript(text):
    assert answers.parse_transcript_request(text) is None, text


@pytest.mark.parametrize("text", REPEAT_YES)
def test_repeat_variants_match(text):
    assert answers.parse_repeat_request(text) is True, text


@pytest.mark.parametrize("text", REPEAT_NO)
def test_repeat_does_not_overmatch(text):
    assert answers.parse_repeat_request(text) is False, text


class _Boom:
    def run(self, *a, **k):
        raise AssertionError("operate/model must not run")

    def answer(self, *a, **k):
        raise AssertionError("manual/model must not run")


def _plain_session(tmp_path, mode="both"):
    store = SettingsStore(tmp_path / "s.json")
    store.update("ownerA", "browser", {"mode": mode, "enabled": True})
    s = LexiSession(dict(OWNER), "browser", store)
    s.turns = [{"role": "user", "text": "hello lexi"},
               {"role": "lexi", "text": "Hi, I am Lexi. Ask me anything."}]
    return s


def _lexi_events(events):
    return [e for e in events if e.get("type") == "transcript"
            and e.get("role") == "lexi"]


def test_misheard_transcript_request_reads_back_with_no_model(tmp_path):
    s = _plain_session(tmp_path)
    s.operate_engine = _Boom()
    s.manual_engine = _Boom()
    lexi = _lexi_events(s.message("repeat these transcripts"))
    assert lexi and lexi[0].get("speech_chunks")
    assert any(c.startswith("You said: hello lexi")
               for c in lexi[0]["speech_chunks"])
    assert "make sound" not in lexi[0]["text"]


def test_reworded_repeat_with_no_model(tmp_path):
    s = _plain_session(tmp_path)
    s.operate_engine = _Boom()
    s.manual_engine = _Boom()
    lexi = _lexi_events(s.message("can you say that again"))
    assert lexi and "Hi, I am Lexi. Ask me anything." in lexi[0]["text"]


# ---------------------------------------------------------------- 2 ----
def test_persona_knows_her_voice_and_abilities():
    p = actions.persona()
    assert "never say you cannot" in p
    assert "spoken aloud" in p
    for name in actions.LOCAL_TOOLS:
        assert name in p, name
    assert "mishear" in p
    assert "never say nothing is wrong after a tool failed" in p
    # English-only instruction is untouched.
    assert "Always reply in English only" in p


def test_system_prompt_has_todays_date(tmp_path):
    """Live retest: 'jobs scheduled for tomorrow?' -> she didn't know
    the date. The operate prompt now carries today's date."""
    import datetime
    prov = Scripted([("ok", [])])
    eng = OperateEngine(provider=prov, executor=AllToolsExecutor(),
                        audit=AuditStore(tmp_path / "audit.jsonl"))
    eng.run(_plain_session(tmp_path), "which jobs are on tomorrow?")
    assert datetime.date.today().isoformat() in prov.systems[0]
    assert "tomorrow" in prov.systems[0]


# ---------------------------------------------------------------- 3 ----
class Scripted:
    provider = "mock"
    model = "mock-1"

    def __init__(self, rounds):
        self.rounds = list(rounds)
        self.seen = []        # tool names offered, per call
        self.systems = []

    def ready(self):
        return True, ""

    def __call__(self, system, messages, tools):
        self.seen.append([t["name"] for t in tools])
        self.systems.append(system)
        text, calls = self.rounds.pop(0) if self.rounds else ("Done.", [])
        return {"text": text,
                "tool_calls": [{"id": f"c{i}", "name": n, "args": a}
                               for i, (n, a) in enumerate(calls)],
                "assistant": {"role": "assistant", "content": text},
                "usage": {"input": 10, "output": 5},
                "provider": "mock", "model": "mock-1", "format": "openai"}


def _policy_names():
    return [m["name"] for m in policy.offered_tools(
        mode="printed", role="owner", phase=actions.PHASE)]


class AllToolsExecutor:
    """Lists every policy-offered tool (like the real install); records
    any call. Local abilities must never arrive here."""

    def __init__(self, names=None):
        self.names = names or _policy_names()
        self.calls = []

    def list_tools(self):
        return [{"name": n, "description": n.replace("_", " "),
                 "inputSchema": {"type": "object", "properties": {}}}
                for n in self.names]

    def call_tool(self, name, args, timeout_sec=None):
        self.calls.append(name)
        return f"ok {name}"

    def close(self):
        pass


def _operate_session(tmp_path, provider, executor):
    s = _plain_session(tmp_path)
    s.operate_engine = OperateEngine(
        provider=provider, executor=executor,
        audit=AuditStore(tmp_path / "audit.jsonl"))
    return s


def test_model_can_call_read_transcript_locally(tmp_path):
    prov = Scripted([("", [("lexi_read_transcript", {})])])
    ex = AllToolsExecutor()
    s = _operate_session(tmp_path, prov, ex)
    # Garbled request no phrase list catches -> the model decides.
    lexi = _lexi_events(s.message("could you just like go through it all "
                                  "from the start"))
    assert lexi and lexi[0].get("speech_chunks"), lexi
    assert any(c.startswith("You said: hello lexi")
               for c in lexi[0]["speech_chunks"])
    assert ex.calls == []                     # never the executor
    assert "lexi_read_transcript" in prov.seen[0]


def test_model_can_call_repeat_locally(tmp_path):
    prov = Scripted([("", [("lexi_repeat_last", {})])])
    ex = AllToolsExecutor()
    s = _operate_session(tmp_path, prov, ex)
    lexi = _lexi_events(s.message("huh, whats that last bit you were "
                                  "on about"))
    assert lexi and "Hi, I am Lexi. Ask me anything." in lexi[0]["text"]
    assert ex.calls == []


def test_model_can_hand_a_howto_to_the_guide(tmp_path):
    prov = Scripted([("", [("lexi_howto",
                            {"question": "What is the knowledge base for?"})])])
    s = _operate_session(tmp_path, prov, AllToolsExecutor())
    asked = {}

    class FakeManual:
        def answer(self, sess, text, lang="en", surface_id=None,
                   progress=None):
            asked["q"] = text
            return {"text": "Tap + Add on the Jobs tab.",
                    "diagnostics": {}}

    s.manual_engine = FakeManual()
    lexi = _lexi_events(s.message("um the thing where I put in new work"))
    assert asked["q"] == "What is the knowledge base for?"
    assert lexi and "Tap + Add" in lexi[0]["text"]


# ---------------------------------------------------------------- 4 ----
def _seen_for(tmp_path, question, location=None):
    prov = Scripted([("All set.", [])])
    ex = AllToolsExecutor()
    eng = OperateEngine(provider=prov, executor=ex,
                        audit=AuditStore(tmp_path / "audit.jsonl"))
    s = _plain_session(tmp_path)
    s.location = location or {}
    eng.run(s, question)
    return prov.seen[0], eng


def test_focused_tool_set_is_small_and_relevant(tmp_path):
    names = set(_policy_names())
    seen, eng = _seen_for(tmp_path,
                          "Schedule a new window cleaning job for Jane "
                          "Smith next Tuesday")
    real = [n for n in seen if n not in actions.LOCAL_TOOLS]
    assert len(real) <= actions.FOCUS_TOOLS
    assert set(actions.LOCAL_TOOLS) <= set(seen)
    # The old path offered up to MAX_TOOLS (120) every round.
    if len(names) > actions.FOCUS_TOOLS:
        assert len(seen) < min(len(names), actions.MAX_TOOLS)
    assert eng.last_catalog["offered_to_model"] == len(seen)
    for must in ("create_job", "search_documents"):
        if must in names:
            assert must in seen, must


def test_invoice_text_question_offers_invoice_tools(tmp_path):
    names = set(_policy_names())
    seen, _ = _seen_for(tmp_path, "text the invoice to the customer")
    for must in ("text_invoice", "create_invoice"):
        if must in names:
            assert must in seen, must


def test_rank_tools_prefers_name_matches_and_current_app():
    cands = [{"name": n, "description": d} for n, d in (
        ("search_documents", "search the knowledge base"),
        ("create_job", "create a job on the schedule"),
        ("crm_add_lead", "add a lead"),
        ("hr_list_employees", "list employees"),
        ("get_weather", "weather forecast"))]
    metas = {"create_job": {"category": "job_tracker"},
             "crm_add_lead": {"category": "crm"},
             "hr_list_employees": {"category": "hr"}}
    picked = [t["name"] for t in actions.rank_tools(
        cands, metas, "add a new lead please", "crm", limit=3)]
    assert picked[0] == "search_documents"          # core first
    assert picked[1] == "crm_add_lead"
    assert "get_weather" not in picked
    # Generic question in an app: that app's tools come first.
    picked = [t["name"] for t in actions.rank_tools(
        cands, metas, "hmm", "hr", limit=2)]
    assert picked == ["search_documents", "hr_list_employees"]


def test_find_tools_adds_more_on_demand(tmp_path):
    names = _policy_names()
    mileage = [n for n in names if "mileage" in n]
    if not mileage:
        pytest.skip("no mileage tools in this registry")
    prov = Scripted([
        ("", [("lexi_find_tools", {"need": "mileage trip log"})]),
        ("Here is your mileage.", [])])
    ex = AllToolsExecutor(names)
    eng = OperateEngine(provider=prov, executor=ex,
                        audit=AuditStore(tmp_path / "audit.jsonl"))
    s = _plain_session(tmp_path)
    # A question that by itself would not pull mileage tools.
    out = eng.run(s, "hmm can you sort that thing out")
    assert out["text"] == "Here is your mileage."
    assert len(prov.seen[1]) > len(prov.seen[0])
    assert any(n in prov.seen[1] for n in mileage)
    assert ex.calls == []                     # finding tools runs nothing


# ---------------------------------------------------------------- 5 ----
class FakeDesk:
    engine = None
    calls = []
    fail_on = ()

    @classmethod
    def transcribe(cls, path, model_name="base.en", hint=""):
        cls.calls.append((model_name, hint))
        if model_name in cls.fail_on:
            raise RuntimeError("model would not load")
        return "read the transcript"


@pytest.fixture
def fake_desk(monkeypatch):
    FakeDesk.calls = []
    FakeDesk.fail_on = ()
    monkeypatch.setitem(sys.modules, "desk_transcribe", FakeDesk)
    return FakeDesk


def test_stt_uses_small_model_when_present(fake_desk, monkeypatch):
    from lexi import speech
    monkeypatch.setattr(speech, "_model_cached",
                        lambda name: name == "small.en")
    out = speech.transcribe_audio(b"audio", "audio/webm")
    assert out == {"ok": True, "text": "read the transcript"}
    model, hint = fake_desk.calls[0]
    assert model == "small.en"
    assert "Read the transcript" in hint and "Lexi" in hint


def test_stt_base_now_and_downloads_small_when_missing(fake_desk,
                                                       monkeypatch):
    from lexi import speech
    started = []
    monkeypatch.setattr(speech, "_model_cached", lambda name: False)
    monkeypatch.setattr(speech, "_download_in_background", started.append)
    speech.transcribe_audio(b"audio", "audio/webm")
    assert fake_desk.calls[0][0] == "base.en"
    assert started == ["small.en"]


def test_stt_falls_back_to_base_if_small_fails(fake_desk, monkeypatch):
    from lexi import speech
    monkeypatch.setattr(speech, "_model_cached", lambda name: True)
    fake_desk.fail_on = ("small.en",)
    out = speech.transcribe_audio(b"audio", "audio/webm")
    assert out["ok"] is True and out["text"] == "read the transcript"
    assert [m for m, _h in fake_desk.calls] == ["small.en", "base.en"]


def test_stt_logs_what_was_heard(fake_desk, monkeypatch):
    from lexi import speech
    monkeypatch.setattr(speech, "_model_cached", lambda name: True)
    speech.transcribe_audio(b"audio", "audio/webm")
    rows = [r for r in debug_log.entries() if r["stage"] == "stt"]
    assert rows and rows[-1]["heard"] == "read the transcript"
    assert rows[-1]["model"] == "small.en"


# ---------------------------------------------------------------- 6 ----
def test_guide_has_accurate_create_job_steps():
    guide = GUIDE.read_text(encoding="utf-8")
    html = JOBS_HTML.read_text(encoding="utf-8")
    assert "### How to Create a New Job" in guide
    # Every control the guide names exists in the Jobs app.
    for ui in ("+ Add", "+ Add Job", "Add New Job", "Create Job",
               "Service Date", "Schedule Type", "Service Type",
               "Crew / Technician", "Quote Amount", "Recurrence"):
        assert ui in html, ui
        assert ui in guide, ui


def test_file_search_finds_create_job_section():
    hits = manual.guide_file_chunks(
        "How do I create a new job in AI-Prowler?", GUIDE)
    assert hits, "no guide hits"
    assert "Create a New Job" in hits[0]["section"]
    assert "Create Job" in hits[0]["body"]


def test_file_search_ignores_unrelated_and_merge_dedupes(tmp_path):
    g = tmp_path / "COMPLETE_USER_GUIDE.md"
    g.write_text("# Guide\n## Version 9.7.1\n\n## HR\nHire people.\n\n"
                 "## Jobs\n### How to Create a New Job\nTap + Add. "
                 "Pick the customer. Tap Create Job.\n", encoding="utf-8")
    hits = manual.guide_file_chunks("how do I create a new job", g)
    assert [h["section"] for h in hits][0].endswith(
        "How to Create a New Job")
    assert all("Hire" not in h["body"] for h in hits)
    rag = [{"section": hits[0]["section"], "body": "dup"},
           {"section": "Estimator", "body": "Estimate things."}]
    merged = manual.merge_chunks(rag, hits)
    sections = [c["section"] for c in merged]
    assert sections.count(hits[0]["section"]) == 1
    assert "Estimator" in sections


HR_ONLY = (
    "[1] COMPLETE_USER_GUIDE.md chunk 40/171 similarity: 0.3\n"
    "[SOURCE: AI-Prowler/COMPLETE_USER_GUIDE.md | chunk 40/171 | "
    "modified 2026-12-20]\n"
    "## HR Portal\nEmployees sign their onboarding forms here.\n")


class SearchExecutor:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def call_tool(self, name, args, timeout_sec=None):
        self.calls.append(name)
        return self.result

    def close(self):
        pass


def test_howto_answer_gets_the_steps_even_when_rag_misses(tmp_path):
    """The live failure: RAG returned no on-topic chunk for 'create a new
    job' and Lexi said she couldn't find the steps. Now the guide file's
    own section reaches the model."""
    seen = {}

    class Provider:
        provider = "mock"
        model = "mock-lexi"

        def ready(self):
            return True, ""

        def __call__(self, system, messages, tools):
            seen["context"] = json.dumps(messages) + system
            return {"text": "Tap + Add on the Jobs tab, pick the customer, "
                            "then tap Create Job.",
                    "tool_calls": [], "usage": {"input": 10, "output": 5},
                    "model": "mock-lexi", "format": "openai"}

    store = SettingsStore(tmp_path / "settings.json")
    store.update("ownerA", "browser", {"mode": "printed", "enabled": True})
    sess = LexiSession(dict(OWNER), "browser", store)
    sess.operate_engine = OperateEngine(
        provider=Provider(), executor=SearchExecutor(HR_ONLY),
        audit=AuditStore(tmp_path / "audit.jsonl"))
    sess.manual_engine = manual.ManualEngine(sess.operate_engine)
    sess.manual_engine.guide_path = str(GUIDE)
    result = sess.manual_engine.answer(
        sess, "How do I create a new job in AI-Prowler?", lang="en")
    assert "Create Job" in result["text"]
    assert "Create a New Job" in seen["context"]
    assert result["diagnostics"]["file_hits"] >= 1
    assert "couldn't find" not in result["text"].lower()


def test_version_comes_from_title_only(tmp_path):
    g = tmp_path / "COMPLETE_USER_GUIDE.md"
    g.write_text("# AI-Prowler — Complete User Guide\n"
                 "## Version 9.7.1 — updated December 10, 2026\n\n"
                 + "text\n" * 30 + "### Version 9.2.0 changes\n",
                 encoding="utf-8")
    assert manual.guide_disk_info(g)["version"] == "9.7.1"
    g.write_text("# Guide\n\nIntro\n" + "x\n" * 10 +
                 "Changes in Version 9.2.0: stuff\n", encoding="utf-8")
    assert manual.guide_disk_info(g)["version"] == ""
    assert manual.title_version(GUIDE.read_text(encoding="utf-8")) != ""


def test_changelog_chunk_version_is_ignored():
    out = ("[SOURCE: AI-Prowler/COMPLETE_USER_GUIDE.md | chunk 7/171 | "
           "modified 2026-12-20]\n## What's new\nVersion 9.2.0 added X.\n")
    rows = manual.parse_guide_chunks(out)
    assert rows and "version" not in rows[0]


def test_disk_copy_wins_over_old_copy():
    out = ("[SOURCE: C:/Users/x/AI-Prowler_V910/COMPLETE_USER_GUIDE.md | "
           "chunk 1/150 | modified 2026-12-21]\n"
           "# AI-Prowler — Complete User Guide\n## Version 9.2.0\n\n"
           "[SOURCE: C:/Users/x/Documents/AI-Prowler/COMPLETE_USER_GUIDE.md"
           " | chunk 1/171 | modified 2026-12-20]\n"
           "# AI-Prowler — Complete User Guide\n## Version 9.7.1\n")
    disk = {"path": r"C:\Users\x\Documents\AI-Prowler\COMPLETE_USER_GUIDE.md",
            "version": "9.7.1", "mtime": 0.0}
    status = manual.guide_status_from_search(out, disk)
    assert status["indexed_version"] == "9.7.1"
    assert status["stale"] is False
    assert status["chunks"] == 171
