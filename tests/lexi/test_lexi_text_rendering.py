"""Lexi text rendering: markdown strip, spoken summary, caption,
deterministic/manual grounding exemption (2026-12-19 screenshot:
raw **markdown**, unverified appended to help, stage text burying
the avatar). Mocked/sandbox only."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import answers  # noqa: E402
from lexi.session import LexiSession, help_spoken, help_text  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

OWNER = {"id": "ownerA", "name": "Owner", "role": "owner",
         "mode": "personal"}
MD = ("## Jobs\n**Create a job** from `Jobs`:\n"
      "- Tap **New Job**\n- Pick the [customer](https://x.test)\n"
      "> Note job #42\n\n| Step | Where |\n|---|---|\n"
      "| Save | Jobs page |\n<script>alert(1)</script>")


def _sess(tmp_path):
    s = LexiSession(dict(OWNER),
                    store=SettingsStore(tmp_path / "s.json"))
    s.mode = "both"
    return s


def _lexi(events):
    return [e for e in events if e.get("type") == "transcript"
            and e.get("role") == "lexi"]


def test_strip_markdown_keeps_words_and_job_number():
    out = answers.strip_markdown(MD)
    for bad in ("**", "##", "`", "[", "](", "<script>", "|"):
        assert bad not in out, (bad, out)
    assert "Create a job" in out and "New Job" in out
    assert "customer" in out and "#42" in out
    assert "Save, Jobs page" in out


def test_speech_never_says_markdown_symbols():
    out = answers.speech_text(MD + " ## **bold** _it_ ~~gone~~")
    for bad in ("*", "#", "`", ">", "|", "~", "_"):
        assert bad not in out, (bad, out)
    assert "number 42" in out


def test_caption_concise_full_in_transcript(tmp_path):
    s = _sess(tmp_path)
    long_text = " ".join(f"Sentence {i} with enough words to fill "
                         "the stage caption area completely."
                         for i in range(12))
    ev = _lexi(s._reply("**" + long_text + "**"))[0]
    assert "Sentence 11" in ev["text"]
    assert "**" not in ev["text"]
    assert len(ev["caption_text"]) <= 205
    assert "…" not in ev["caption_text"]
    assert "Full text in transcript" not in ev["caption_text"]
    assert ev["caption_text"].endswith(".")
    assert len(ev["spoken_text"]) < len(ev["text"])
    assert "full detail is in the transcript" in ev["spoken_text"]


def test_help_spoken_short_printed_detail_no_unverified(tmp_path):
    s = _sess(tmp_path)

    class Boom:
        def run(self, *a, **k):
            raise AssertionError("operate must not run for help")

        def answer(self, *a, **k):
            raise AssertionError("manual must not run for help")

    s.operate_engine = Boom()
    s.manual_engine = Boom()
    events = s.message("How can you help me to do?")
    ev = _lexi(events)[0]
    assert "Phase 1" in ev["text"] and "Phase 4" in ev["text"]
    assert ev["spoken_text"] == answers.speech_text(help_spoken("en"))
    assert len(ev["spoken_text"]) < len(ev["text"]) // 2
    assert "Phase 1" not in ev["spoken_text"]
    assert len(ev["caption_text"]) <= 205
    blob = str(events).lower()
    assert "unverified" not in blob and "no source" not in blob
    assert not [e for e in events if e.get("type") in
                ("card", "confirmation_request")]
    # English only (2026-12-20): es help renders English.
    assert "Phase 1" in help_text("es")
    assert "Fase 1" not in help_text("es")
    assert help_spoken("es") == help_spoken("en")


def test_deterministic_and_manual_never_unverified():
    for result in ({"deterministic": True}, {"manual": True},
                   {"card": {"type": "manual_answer"}},
                   {"sources": [{"label": "Guide", "tool": "x"}]}):
        out = answers.ground_text("**Steps** here.", result)
        assert out.startswith("Steps here.") and "**" not in out
        assert "unverified" not in out
        card = answers.answer_card(result, "how?")
        assert card["grounded"] is True and card["uncertainty"] == ""


def test_uncheckable_model_answer_still_labelled():
    out = answers.ground_text("**Probably** fine.", {})
    assert out.startswith("Probably fine.")
    assert "unverified" in out
    assert answers.answer_card({}, "q")["grounded"] is False


def test_manual_cited_answer_no_unverified_short_spoken(tmp_path):
    s = _sess(tmp_path)

    class FakeManual:
        def answer(self, session, text, lang="en", surface_id=None,
                   progress=None):
            body = ("## Jobs\n**1. Open Jobs.** " +
                    "Then tap New Job and pick the customer. " * 12 +
                    "(Source: COMPLETE_USER_GUIDE.md, Jobs.)")
            return {"text": body, "deterministic": True,
                    "manual": True,
                    "sources": [{"label": "Guide - Jobs",
                                 "tool": "search_documents"}],
                    "card": {"type": "manual_answer",
                             "grounded": True, "sources": []}}

    s.manual_engine = FakeManual()
    s._howto = lambda *a: None                            # as for a question without a walk-through (howto.py)
    events = s.message("how do I create a job")
    ev = _lexi(events)[0]
    assert "**" not in ev["text"] and "##" not in ev["text"]
    assert "COMPLETE_USER_GUIDE.md" in ev["text"]
    assert "unverified" not in str(events).lower()
    assert "no source" not in str(events).lower()
    assert len(ev["spoken_text"]) < len(ev["text"])
    assert len(ev["caption_text"]) <= 205


def test_operate_markdown_stripped_everywhere(tmp_path):
    s = _sess(tmp_path)

    class FakeOperate:
        def run(self, session, text, surface_id=None, progress=None):
            return {"text": MD + " " + "More detail here. " * 30}

    s.operate_engine = FakeOperate()
    events = s.message("markdown plan please")
    ev = _lexi(events)[0]
    for field in ("text", "spoken_text", "caption_text"):
        assert "**" not in ev[field] and "##" not in ev[field]
    assert "*" not in ev["spoken_text"]
    assert "#" not in ev["spoken_text"]
    caps = [e for e in events if e.get("type") == "caption"]
    assert caps and len(caps[0]["text"]) <= 205


def test_confirmation_speaks_exact_not_summary(tmp_path):
    s = _sess(tmp_path)
    exact = "Please check: " + "send the invoice for job 42. " * 20
    ev = _lexi(s._reply(exact, card={"type": "confirmation_card",
                                     "summary": "**Send** it"}))[0]
    assert "full detail" not in ev["spoken_text"]
    assert ev["spoken_text"].count("send the invoice") == 20
