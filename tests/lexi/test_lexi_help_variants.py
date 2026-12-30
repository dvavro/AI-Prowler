"""Lexi broad instant-help variants + transcript/input order.

Screenshot bug (2026-12-19): "How can you help me to do?" timed out
in operate, the timeout answer rendered BEFORE the "You" turn, and
the input still contained the sent text. Broad help variants must
answer instantly (deterministic, never operate/manual/model);
Spanish variants get the English-only reply (2026-12-20);
specific help-me-do-X must still route to manual/operate. The user
turn must precede its answer in server seq, in the message response,
and in client render order; the input clears on send and is restored
only on failure. Mocked/sandbox only: no paid API, no live data.
"""
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi.session import LexiSession, parse_help_request  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OWNER = {"id": "ownerA", "name": "Owner", "role": "owner",
         "mode": "personal"}

BROAD_EN = [
    "How can you help me to do?",          # the screenshot phrase
    "how can you help me do",
    "How can you help me today?",
    "how can you help me with my business",
    "how can you help me with AI-Prowler",
    "how can you help me with this",
    "how can you help me here",
    "how can you help me now please",
    "How can you help?",
    "how could you help me",
    "how do you help me",
    "in what ways can you help me",
    "what ways can you help me today",
    "what can you help me with",
    "what can you help me do",
    "What can you do for me?",
    "what can you do for me today",
    "what else can you do",
    "what all can you do",
    "what can you do",
    "what do you do",
    "what are you able to do",
    "what are you capable of",
    "what are your capabilities",
    "show me your capabilities",
    "show me what you can do",
    "tell me how you can help me",
    "tell me what you can do",
    "can you help me",
    "could you help me please",
    "can you help me today",
    "help me",
    "help me please",
    "help me today",
    "help me with my business",
    "help",
    "help please",
    "I need help",
    "i need some help",
    "I need help today",
    "i need help with my business",
    "can i get some help",
    "Hey Lexi, how can you help me?",
    "lexi help me",
    "how can Lexi help me",
    "?",
]

BROAD_ES = [
    "¿Cómo puedes ayudarme?",
    "como puedes ayudarme hoy",
    "¿En qué puedes ayudarme?",
    "en que puedes ayudarme hoy",
    "cómo me puedes ayudar",
    "en qué me puedes ayudar",
    "como puedes ayudar",
    "en que ayudas",
    "como me ayudas",
    "¿Qué puedes hacer?",
    "que puedes hacer por mi",
    "qué más puedes hacer",
    "que sabes hacer",
    "ayúdame",
    "ayudame por favor",
    "ayudame hoy",
    "ayudame con mi negocio",
    "ayuda",
    "necesito ayuda",
    "necesito ayuda hoy",
    "necesito ayuda con mi negocio",
    "puedes ayudarme",
    "me puedes ayudar",
    "quiero ayuda",
    "hola Lexi, ¿cómo puedes ayudarme?",
    "dime como puedes ayudarme",
]

# Specific help-me-do-X: never instant help; manual/operate/setup own
# these (create a job, approve a route, set up, ...).
SPECIFIC = [
    "help me create a job",
    "help me create a job for Alvarez",
    "help me approve the route",
    "help me approve a route for tomorrow",
    "how can you help me create a job",
    "how can you help me approve a route",
    "how can you help me set up email",
    "what can you do about this invoice",
    "what can you do with this estimate",
    "can you help me schedule a job",
    "help me set up",
    "help me use the estimator",
    "I need help creating a job",
    "i need help with the email setup",
    "help me do my taxes",
    "how do I create a job",
    "ayudame a crear un trabajo",
    "ayudame a aprobar la ruta",
    "ayudame a configurar",
    "como puedes ayudarme a crear un trabajo",
    "necesito ayuda para aprobar la ruta",
    "necesito ayuda con el correo",
    "que puedes hacer con esta factura",
    "como creo un trabajo",
    "what's pending",
    "open CRM",
    "how is the weather",
    "",
]


def _sess(tmp_path):
    s = LexiSession(dict(OWNER),
                    store=SettingsStore(tmp_path / "s.json"))
    s.mode = "both"
    return s


def _transcripts(events):
    return [e for e in events if e.get("type") == "transcript"]


class _Boom:
    def run(self, *a, **k):
        raise AssertionError("operate/model must not run for help")

    def answer(self, *a, **k):
        raise AssertionError("manual/model must not run for help")


def test_broad_help_corpus_en():
    for t in BROAD_EN:
        assert parse_help_request(t) == "en", t


def test_broad_help_corpus_es_english_only():
    # English only (2026-12-20): Spanish help no longer parses as
    # help; the session answers it with the English-only reply
    # (covered in test_lexi_english_only.py).
    for t in BROAD_ES:
        assert parse_help_request(t) is None, t


def test_specific_help_is_not_instant_help():
    for t in SPECIFIC:
        assert parse_help_request(t) is None, t


def test_screenshot_phrase_instant_no_model_no_card(tmp_path):
    s = _sess(tmp_path)
    s.operate_engine = _Boom()
    s.manual_engine = _Boom()
    events = s.message("How can you help me to do?")
    texts = [e["text"] for e in _transcripts(events)
             if e["role"] == "lexi"]
    assert any("Phase 1" in t and "Phase 4" in t for t in texts)
    assert not [e for e in events if e.get("type") in
                ("card", "confirmation_request")]
    es = s.message("¿Cómo puedes ayudarme hoy?")
    assert any("only support English for now" in e["text"]
               for e in _transcripts(es) if e["role"] == "lexi")
    assert not any("Fase 1" in e["text"] for e in _transcripts(es))


def test_specific_still_routes_manual_or_operate(tmp_path):
    s = _sess(tmp_path)
    calls = []

    class FakeManual:
        def answer(self, session, text, lang="en", surface_id=None,
                   progress=None):
            calls.append(("manual", text))
            return {"text": "manual steps", "card": None}

    class FakeOperate:
        def run(self, session, text, surface_id=None, progress=None):
            calls.append(("operate", text))
            return {"text": "operated"}

    s.manual_engine = FakeManual()
    s.operate_engine = FakeOperate()
    for phrase in ("help me create a job for Alvarez",
                   "help me approve the route",
                   "how do I add a watcher",            # one without a walk-through (howto.py, 2026-12-26)
                   "help me use the estimator"):
        before = len(calls)
        events = s.message(phrase)
        assert len(calls) == before + 1, (phrase, calls)
        texts = " ".join(e["text"] for e in _transcripts(events)
                         if e["role"] == "lexi")
        assert "Phase 1" not in texts and "Fase 1" not in texts
    # Spanish specific asks: English-only reply, nothing routes.
    for phrase in ("ayudame a crear un trabajo",
                   "necesito ayuda para aprobar la ruta"):
        before = len(calls)
        events = s.message(phrase)
        assert len(calls) == before, (phrase, calls)
        texts = " ".join(e["text"] for e in _transcripts(events)
                         if e["role"] == "lexi")
        assert "only support English for now" in texts


def test_user_turn_before_answer_in_response_and_log(tmp_path):
    s = _sess(tmp_path)
    s.operate_engine = _Boom()
    s.manual_engine = _Boom()
    events = s.message("How can you help me to do?",
                       client_msg_id="order-1")
    seqs = [e["seq"] for e in events]
    assert seqs == sorted(seqs)
    turns = _transcripts(events)
    assert [t["role"] for t in turns] == ["user", "lexi"]
    assert turns[0]["text"] == "How can you help me to do?"
    assert turns[0]["seq"] < turns[1]["seq"]
    # The poll log agrees, and snapshot turns are user-first too.
    log = _transcripts(s.events_since(0)["events"])
    assert [t["role"] for t in log] == ["user", "lexi"]
    assert [t["role"] for t in s.snapshot()["turns"]] == \
        ["user", "lexi"]
    # Idempotent replay: same ordered events, no duplicate turn.
    again = s.message("How can you help me to do?",
                      client_msg_id="order-1")
    assert [e["seq"] for e in again] == seqs
    assert len(s.turns) == 2


def test_timeout_answer_still_after_user_turn(tmp_path):
    s = _sess(tmp_path)

    class TimeoutEngine:
        def run(self, session, text, surface_id=None, progress=None):
            if progress:
                progress("thinking")
            return {"error_kind": "timeout",
                    "text": "I couldn't reach AI-Prowler's tools in "
                            "time (timed out). Nothing was changed."}

    s.operate_engine = TimeoutEngine()
    events = s.message("How is the weather in Ormond?")
    turns = _transcripts(events)
    assert [t["role"] for t in turns] == ["user", "lexi"]
    assert turns[0]["seq"] < turns[1]["seq"]
    assert "timed out" in turns[1]["text"]


def test_concurrent_surfaces_do_not_interleave_turns(tmp_path):
    s = _sess(tmp_path)
    entered = threading.Event()

    class SlowOperate:
        def run(self, session, text, surface_id=None, progress=None):
            entered.set()
            time.sleep(0.05)
            return {"text": "answer to " + text}

    s.operate_engine = SlowOperate()
    t1 = threading.Thread(
        target=lambda: s.message("first specific thing"))
    t1.start()
    assert entered.wait(5)
    t2 = threading.Thread(
        target=lambda: s.message("second specific thing"))
    t2.start()
    t1.join(10)
    t2.join(10)
    assert [(t["role"], t["text"]) for t in s.turns] == [
        ("user", "first specific thing"),
        ("lexi", "answer to first specific thing"),
        ("user", "second specific thing"),
        ("lexi", "answer to second specific thing")]


def test_clients_clear_input_and_render_in_seq_order():
    for rel in (r"lexi\web\index.html", r"lexi\web\widget.js"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        # Clear on send, restore only on failure (same client_msg_id
        # on retry so a recorded turn never duplicates).
        assert "clearInputForSend(text)" in text, rel
        assert "restoreInputOnFailure(text, msgId)" in text, rel
        assert "retryMsg" in text, rel
        # Failure no longer appends an unsequenced user turn that
        # would land after the answer / duplicate on resend.
        # 2026-12-20: the question echoes at once while Lexi works, but
        # only as a pending echo that failure removes and the server's
        # seq'd transcript turn replaces -- never a lasting extra turn.
        assert text.count('addTurn("user", text)') == 1, rel  # in addEcho
        assert "var echo = addEcho(text);" in text, rel
        assert text.count("echo.remove();") == 2, rel     # both failures
        assert "takeEcho(ev.text);" in text, rel
        # Seq-ordered render: batches sorted, turns insert by seq.
        assert "function handleEvents" in text, rel
        assert "handleEvents(r.events, true)" in text, rel
        assert "handleEvents(r.events, false)" in text, rel
        assert "dataset.seq" in text, rel
        assert 'addTurn("user", ev.text, ev.seq)' in text, rel
        # Busy Thinking shows elapsed; progress must not reset it.
        assert 'startElapsed("Thinking")' in text, rel
        assert "busyTimer" in text, rel
