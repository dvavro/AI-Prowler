"""Lexi English only (David, 2026-12-20).

Spanish surfaces built 2026-12-19 are disabled behind the one flag
lexi/language.py SPANISH_ENABLED=False. Spanish input gets a
deterministic polite English-only reply before help/manual/
summaries/operate/model (zero spend); English input -- including
the exact "How does the estimator app work?" that a live model
once answered in Spanish -- routes exactly as before, with the
model prompt pinning English. Mocked/sandbox only: no paid API.
"""
import datetime
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import actions, answers, language, manual  # noqa: E402
from lexi.session import (LexiSession, help_spoken, help_text,  # noqa: E402
                          parse_help_request)
from lexi.settings import SettingsStore  # noqa: E402
from lexi.summaries import parse_summary_request  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OWNER = {"id": "ownerA", "name": "Owner", "role": "owner",
         "mode": "personal"}

SPANISH = [
    "¿Cómo puedes ayudarme?", "como puedes ayudarme hoy", "ayuda",
    "ayudame a crear un trabajo", "¿Qué está pendiente?",
    "que tengo pendiente", "trabajos pendientes",
    "¿Cómo creo un trabajo nuevo?", "como creo un trabajo",
    "lee la transcripción", "lee la transcripcion", "donde estoy",
    "indexa la guia", "crea un trabajo nuevo para el cliente",
    "necesito ayuda con el correo", "hola", "gracias", "abre CRM",
    "enviar una factura", "como configuro la clave api",
    "qué necesita mi atención", "resumen",
]

# English that merely mentions a name or one Spanish word must
# never be refused as Spanish.
ENGLISH = [
    "How does the estimator app work?",   # the exact live question
    "How can you help me?", "How do I create a job?",
    "Create a job for Alvarez tomorrow", "Where is the guia?",
    "Send the manual to Como, please",
    "Email Jose about the factura",
    "What is pending for Maria Garcia?", "Open the manual",
    "help me create a job for Alvarez", "what's pending",
    "read the full transcript to me",
    "Please show me the factura for the cliente",
    "La Quinta hotel invoice", "De La Cruz invoice please",
    "check my setup", "where are you",
    "How is the weather in Ormond?", "open CRM",
    "index the user guide", "Show me the trabajo record",
    "Trabajo Nuevo LLC", "Cliente Nuevo",
]


def _sess(tmp_path):
    s = LexiSession(dict(OWNER),
                    store=SettingsStore(tmp_path / "s.json"))
    s.mode = "both"
    return s


def _lexi_texts(events):
    return [e["text"] for e in events
            if e.get("type") == "transcript" and e.get("role") == "lexi"]


class _Boom:
    def run(self, *a, **k):
        raise AssertionError("operate/model must not run")

    def answer(self, *a, **k):
        raise AssertionError("manual/model must not run")


def test_flag_default_off_and_reply_text():
    assert language.SPANISH_ENABLED is False
    assert language.spanish_enabled() is False
    assert "only support English for now" in \
        language.ENGLISH_ONLY_REPLY
    assert language.ENGLISH_ONLY_INSTRUCTION.startswith(
        "Always reply in English only")


def test_spanish_detection_corpus():
    for t in SPANISH:
        assert language.looks_spanish(t), t
        assert language.english_only_reply(t) == \
            language.ENGLISH_ONLY_REPLY, t


def test_english_not_false_positive():
    for t in ENGLISH:
        assert not language.looks_spanish(t), t
        assert language.english_only_reply(t) is None, t


def test_spanish_asks_english_only_zero_model(tmp_path):
    s = _sess(tmp_path)
    s.operate_engine = _Boom()
    s.manual_engine = _Boom()
    for t in ("¿Cómo puedes ayudarme?",          # help
              "¿Cómo creo un trabajo nuevo?",    # manual
              "¿Qué está pendiente?",            # pending
              "lee la transcripción",            # transcript
              "ayudame a crear un trabajo",      # operate-ish
              "donde estoy", "indexa la guia"):
        events = s.message(t)
        texts = _lexi_texts(events)
        assert texts == [language.ENGLISH_ONLY_REPLY], (t, texts)
        assert not [e for e in events if e.get("type") in
                    ("card", "confirmation_request")], t


def test_parsers_gated_english_only():
    assert parse_help_request("¿Cómo puedes ayudarme?") is None
    assert parse_help_request("How can you help me?") == "en"
    assert manual.parse_howto_request(
        "¿Cómo creo un trabajo?") is None
    assert manual.parse_howto_request(
        "How do I create a job?") == "en"
    assert parse_summary_request("¿Qué está pendiente?") is None
    assert parse_summary_request("trabajos pendientes") is None
    assert parse_summary_request("what's pending") == "pending"
    assert answers.parse_transcript_request(
        "lee la transcripción") is None
    assert answers.parse_transcript_request(
        "read the transcript") == "en"
    assert manual.parse_index_guide_request("indexa la guia") is False
    assert manual.parse_index_guide_request("index the guide") is True
    # No Spanish query expansion / translation while off.
    assert manual.expand_query(
        "¿Cómo creo un trabajo nuevo?", "es") == \
        "¿Cómo creo un trabajo nuevo?"
    assert "job" not in manual.english_terms("crear un trabajo")
    # Spanish nouns do not steer the app offer; English still does.
    assert manual._app_offer("enviar una factura") == ("/lexi/", "Lexi")
    assert manual._app_offer("send an invoice") == ("/jobs/", "Jobs")
    # Help / transcript text is English even if asked for es.
    assert "Phase 1" in help_text("es")
    assert "Fase 1" not in help_text("es")
    assert "short version" in help_spoken("es")
    chunks = answers.transcript_chunks(
        [{"role": "user", "text": "Hi."}], lang="es")
    assert chunks[1].startswith("You said:")
    # Persona pins English, never same-language.
    assert language.ENGLISH_ONLY_INSTRUCTION in actions.PERSONA
    assert "same language the user used" not in actions.PERSONA
    assert actions.persona() == actions.PERSONA


ESTIMATOR_SEARCH = (
    "[1] COMPLETE_USER_GUIDE.md chunk 3/158 similarity: 0.4\n"
    "[SOURCE: AI-Prowler/COMPLETE_USER_GUIDE.md | chunk 3/158 | "
    "modified 2026-12-13]\n"
    "AI-Prowler — Complete User Guide Version 9.7.1\n"
    "## Estimator\nIn Estimator, open the estimate, review the "
    "lines, approve it, then send the quote.\n")


class _FakeExecutor:
    def __init__(self, search_text):
        self.search_text = search_text
        self.calls = []

    def call_tool(self, name, args):
        self.calls.append((name, args))
        return self.search_text if name == "search_documents" \
            else "ok"

    def close(self):
        pass


class _FakeOperate:
    def __init__(self, executor, provider):
        self.executor = executor
        self.provider = provider

    def _executor_for(self, identity):
        return self.executor

    def _tool_results(self, fmt, results):
        return {"role": "tool", "content": results[0][1]}


def test_exact_estimator_question_english_prompt_and_answer(tmp_path):
    """The exact question a live model answered in Spanish."""
    s = _sess(tmp_path)
    guide = tmp_path / "COMPLETE_USER_GUIDE.md"
    guide.write_text("# Guide\n## Version 9.7.1\n", encoding="utf-8")
    fresh = datetime.datetime(2026, 12, 13, 12).timestamp()
    os.utime(guide, (fresh, fresh))
    seen = {}

    def provider(system, messages, tools):
        seen["system"] = system
        seen["messages"] = messages
        return {"text": "1. Open Estimator. 2. Open the estimate "
                        "and review the lines.",
                "tool_calls": [], "usage": {"input": 10, "output": 5},
                "model": "mock-lexi", "format": "openai"}

    eng = manual.ManualEngine(
        _FakeOperate(_FakeExecutor(ESTIMATOR_SEARCH), provider),
        guide_path=str(guide))
    s.manual_engine = eng
    events = s.message("How does the estimator app work?")
    text = " ".join(_lexi_texts(events))
    assert "Open Estimator" in text
    assert "Source: COMPLETE_USER_GUIDE.md" in text
    assert "Fuente" not in text
    assert "only support English" not in text  # not refused
    # The captured model prompt pins English.
    assert language.ENGLISH_ONLY_INSTRUCTION in seen["system"]
    assert "same language the user used" not in seen["system"]
    assert "How does the estimator app work?" in \
        seen["messages"][0]["content"]


def test_index_offer_english_even_if_lang_es(tmp_path):
    s = _sess(tmp_path)
    eng = manual.ManualEngine(_FakeOperate(_FakeExecutor(""), None))
    out = eng.index_offer(s, lang="es")
    assert "isn't indexed" in out["text"]
    assert "guia" not in out["text"]


def test_flag_on_reenables_spanish(monkeypatch):
    """One flag back on restores the Spanish surfaces."""
    monkeypatch.setattr(language, "SPANISH_ENABLED", True)
    assert language.english_only_reply("¿Cómo puedes ayudarme?") \
        is None
    assert parse_help_request("¿Cómo puedes ayudarme?") == "es"
    assert manual.parse_howto_request(
        "¿Cómo creo un trabajo?") == "es"
    assert parse_summary_request("¿Qué está pendiente?") == "pending"
    assert answers.parse_transcript_request(
        "lee la transcripción") == "es"
    assert manual.parse_index_guide_request("indexa la guia") is True
    q = manual.expand_query("¿Cómo creo un trabajo nuevo?", "es")
    assert "create" in q and "job" in q
    assert manual._app_offer("¿Cómo creo un trabajo nuevo?") == \
        ("/jobs/", "Jobs")
    assert "Fase 1" in help_text("es")
    assert "same language the user used" in actions.persona()


def test_stt_pins_english_model(monkeypatch):
    from lexi import speech
    seen = {}

    class FakeDesk:
        @staticmethod
        def transcribe(path, model_name="base.en", hint=""):
            seen["model_name"] = model_name
            return "how do I create a job"

    monkeypatch.setitem(sys.modules, "desk_transcribe", FakeDesk)
    out = speech.transcribe_audio(b"audio-bytes", "audio/webm")
    assert out == {"ok": True, "text": "how do I create a job"}
    assert seen["model_name"] == "base.en"  # English-only model


def test_tts_english_voice_and_lang_panel_and_widget():
    # A saved non-English voice_name is ignored: the shared picker (since 2026-12-23) only knows English voices.
    stage = (ROOT / "lexi" / "web" / "stage.js").read_text(encoding="utf-8")
    choices = stage.split("function voiceChoices(voices)")[1].split("function chosenVoice")[0]
    chosen = stage.split("function chosenVoice(voices, saved)")[1][:400]
    assert '/^en/i.test(v.lang || "")' in choices
    assert "voiceChoices(voices)" in chosen and "return null;" in chosen
    for rel in (r"lexi\web\index.html", r"lexi\web\widget.js"):
        t = (ROOT / rel).read_text(encoding="utf-8")
        assert 'u.lang = "en-US"' in t, rel
        assert "LexiStage.chosenVoice(voices, settings && settings.voice_name)" in t, rel
        assert "/^en/i.test(voices[k].lang" in t, rel
        # Never fall back to whatever voice is first.
        assert "return voices[0]" not in t, rel
    panel = (ROOT / r"lexi\web\index.html").read_text(encoding="utf-8")
    assert "Lexi speaks English only for now" in panel
    assert "Spanish" not in panel.split("setVoice")[1][:400]


def test_language_module_in_installer_and_release_lists():
    iss = (ROOT / "AI-Prowler-Setup.iss").read_text(encoding="utf-8")
    assert 'Source: "lexi\\language.py"' in iss
    rel = (ROOT / "scripts" / "release.py").read_text(encoding="utf-8")
    assert '"lexi/language.py"' in rel
    guide = (ROOT / "COMPLETE_USER_GUIDE.md").read_text(
        encoding="utf-8")
    assert "Lexi supports English only for now" in guide
    assert "answered in Spanish" not in guide
    assert "lee la transcripción" not in guide
