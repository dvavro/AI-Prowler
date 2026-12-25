"""Phase 4 question answering (Sprint 5, spec 8.3).

Answers are grounded in tools/documents/records the operate loop actually
checked. Every executed read-only tool becomes a cited source with a deep
link where the record is known. If nothing was checked, Lexi says so --
she never presents an unchecked model answer as a verified fact.
Outsider text stays fenced inside the operate loop (Sprint 4).
"""
from __future__ import annotations

import re

from . import language

_QUESTION_START = (
    "what", "when", "who", "where", "why", "how", "which", "is", "are",
    "do", "does", "did", "can", "could", "was", "were", "has", "have",
    "tell me", "show me what", "summarize", "explain",
)
_ADMITS = ("don't know", "do not know", "couldn't check",
           "could not check", "no source", "not sure", "no record",
           "couldn't find", "could not find", "no results")


# --- text rendering (2026-12-19 screenshot: raw **markdown** in the
# transcript/caption, spoken aloud, and a stage caption that buried
# the avatar). One canonical plain-text form server-side; the panel
# and widget repeat the strip defensively for older events. --------
CAPTION_MAX = 180        # stage caption: concise, full text in transcript
SPOKEN_MAX = 340         # longer printed answers get a spoken summary


def strip_markdown(text: str) -> str:
    """Markdown -> safe plain text for transcript/caption/speech.

    Keeps the words, line breaks, numbered steps and bullets (as a
    plain bullet character); drops heading/bold/italic/code/link/
    table syntax. Never emits HTML, so callers can use textContent.
    A job number like #42 is content, not a heading, and survives."""
    t = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    t = re.sub(r"```[^\n]*\n?", "", t)                 # code fences
    t = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", t)   # images -> alt
    t = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", t)    # links -> label
    t = re.sub(r"</?(?:script|style|b|i|strong|em|p|br|div|span|a|"
               r"ul|ol|li|h[1-6]|code|pre|blockquote)[^>]*>", " ", t,
               flags=re.I)  # stray HTML tags, not a < b comparisons
    lines = []
    for line in t.split("\n"):
        s = line.strip()
        if re.fullmatch(r"[|:\-\s]+", s) and "|" in s and "-" in s:
            continue                                    # table separator
        if s.startswith("|") and s.endswith("|") and s.count("|") > 2:
            s = ", ".join(c.strip() for c in s.strip("|").split("|")
                          if c.strip())                 # table row
        s = re.sub(r"^#{1,6}\s+", "", s)                # heading
        s = re.sub(r"^>\s?", "", s)                     # blockquote
        if re.fullmatch(r"([-*_])\1{2,}", s):
            continue                                    # horizontal rule
        s = re.sub(r"^[-*+]\s+", "\u2022 ", s)           # bullet
        s = re.sub(r"^\[([ xX])\]\s+", "", s)          # task checkbox
        lines.append(s)
    t = "\n".join(lines)
    t = re.sub(r"\*\*([^*]+)\*\*", r"\1", t)           # bold
    t = re.sub(r"__([^_]+)__", r"\1", t)
    t = re.sub(r"\*([^\n*]+)\*", r"\1", t)               # italic
    t = re.sub(r"(?<![A-Za-z0-9])_([^_\n]+)_(?![A-Za-z0-9])", r"\1", t)
    t = re.sub(r"~~([^~]+)~~", r"\1", t)                 # strikethrough
    t = t.replace("`", "").replace("**", "")
    t = re.sub(r"[ \t]+", " ", t)
    t = re.sub(r"\n{3,}", "\n\n", t)
    return t.strip()


def speech_text(text: str) -> str:
    """What TTS may say: plain, one flowing line, no markdown symbols
    (** # ` > | etc. are never spoken)."""
    t = strip_markdown(text)
    t = re.sub(r"#(\d)", r"number \1", t)
    t = t.replace("\u2022", " ").replace("--", ", ")
    t = re.sub(r"[*_`~#>|\[\]{}]", " ", t)
    # Paragraph/line breaks are pauses (2026-12-20 pause gating):
    # keep them as punctuation the TTS and the viseme track both
    # pause on, instead of collapsing them to a plain space.
    t = re.sub(r"\n\s*\n", " ... ", t)
    t = re.sub(r"\n", ", ", t)
    t = re.sub(r"\s+", " ", t)
    t = re.sub(r"(,\s*){2,}", ", ", t)
    return t.strip(" ,")


def spoken_summary(text: str, spoken: str = "") -> str:
    """Short spoken form of a printed answer. An explicit summary
    wins; short answers speak in full; long ones speak their opening
    sentences and point at the transcript for the detail."""
    if spoken:
        return speech_text(spoken)
    plain = strip_markdown(text)
    flat = speech_text(plain)
    if len(flat) <= SPOKEN_MAX:
        return flat
    sentences = re.split(r"(?<=[.!?])\s+", flat)
    out = ""
    for s in sentences:
        if out and len(out) + 1 + len(s) > 280:
            break
        out = (out + " " + s).strip()
        if len(out) >= 160:
            break
    if not out:
        out = flat[:280].rsplit(" ", 1)[0]
    return out.rstrip(" ,;:") + " The full detail is in the transcript."


def caption_text(text: str, spoken: str = "") -> str:
    """Concise stage caption: never overwhelms the avatar; the full
    printed answer stays in the transcript. Truncation lands on a
    sentence or clause boundary and ends cleanly -- never an
    ellipsis fragment like "or...... Full text in transcript"
    (David 2026-12-19 repeat-last-message screenshot)."""
    flat = speech_text(spoken or text)
    if len(flat) <= CAPTION_MAX:
        return flat
    window = flat[:CAPTION_MAX]
    # Prefer the last complete sentence in the window.
    ends = [m.end() for m in re.finditer(r"[.!?](?=\s|$)", window)]
    if ends and ends[-1] >= 60:
        return window[:ends[-1]].strip()
    # Else last clause boundary, closed with a period.
    cut = window.rsplit(" ", 1)[0]
    for sep in ("; ", ", ", " -- ", " - "):
        if sep in cut[60:]:
            cut = cut[:cut.rindex(sep)]
            break
    return cut.rstrip(" ,;:") + "."


def is_question(text: str) -> bool:
    low = str(text or "").strip().lower()
    if not low:
        return False
    if low.endswith("?"):
        return True
    return any(low == s or low.startswith(s + " ") for s in _QUESTION_START)


def is_deterministic(result: dict) -> bool:
    """Deterministic help / manual-cited / setup / summary answers are
    grounded by construction: they must never gain an unverified or
    no-source label (2026-12-19 screenshot appended one to help)."""
    if not isinstance(result, dict):
        return False
    if result.get("deterministic") or result.get("manual"):
        return True
    card = result.get("card") or {}
    return card.get("type") in ("manual_answer", "summary",
                                "setup", "help")


def answer_card(result: dict, question: str = "") -> dict:
    """Citation card from an operate result's checked sources."""
    sources = result.get("sources") or []
    grounded = bool(sources) or is_deterministic(result)
    return {"type": "answer", "question": str(question or "")[:300],
            "grounded": grounded, "sources": sources,
            "uncertainty": ("" if grounded else
                            "No source was checked for this answer.")}


def ground_text(text: str, result: dict) -> str:
    """Honesty wrapper: unchecked answers are labelled unchecked.
    Non-answers (timeout/provider failure) pass through untouched:
    they must never gain an unverified-answer label or card."""
    text = strip_markdown(text)
    if result.get("error_kind") or is_deterministic(result):
        return text
    sources = result.get("sources") or []
    if sources:
        names = ", ".join(s.get("label") or s.get("tool", "")
                          for s in sources[:4])
        if "source" not in text.lower():
            text += f" (Checked: {names}.)"
        return text
    if any(p in text.lower() for p in _ADMITS):
        return text
    return (text + " I don't have a checked source for that in "
            "AI-Prowler, so treat it as unverified -- ask me to look "
            "it up in a specific app or document and I will cite "
            "what I find.").strip()


# --- read-the-transcript (2026-12-20) -------------------------------------
# Deterministic, local: session turns only, no model, no tools.
_TRANSCRIPT_EN = {
    "read the full transcript to me", "read the full transcript",
    "read the transcript to me", "read the transcript",
    "read transcript", "read it all", "read the whole transcript",
    "read the whole transcript to me", "read me the transcript",
    "read me the full transcript", "read back the transcript",
    "read the conversation", "read the full conversation",
    # Lexi's read-back feature by its own name (2026-12-20).
    "read back", "read it all back", "read everything back",
    "read back everything", "read back the conversation",
}
_TRANSCRIPT_ES = {
    "lee la transcripcion", "lee la transcripción",
    "leeme la transcripcion", "léeme la transcripción",
    "lee toda la transcripcion", "lee toda la transcripción",
    "lee la conversacion", "lee la conversación",
}


def parse_transcript_request(text: str):
    """'en'/'es'/None for the deterministic read-transcript command.

    Exact-phrase family only: "read the transcript of call 5" is a
    real lookup and must NOT match (it goes to operate as before)."""
    low = re.sub(r"\s+", " ", str(text or "").strip().lower())
    low = low.strip(".!?¡¿")
    if low in _TRANSCRIPT_ES:
        # English only (2026-12-20): gated off; the session's
        # English-only reply handles Spanish input first.
        return "es" if language.spanish_enabled() else None
    if low in _TRANSCRIPT_EN:
        return "en"
    if _fuzzy_transcript(low):
        return "en"
    return None


# --- looser read-back / repeat matching (2026-12-20 "not smart" fix) ----
# Live 11:04: speech-to-text heard "repeat these transcripts" and similar
# variants; the exact sets missed them, the model got the turn and said
# it couldn't make sound. These patterns accept reworded or misheard
# requests about THIS conversation, while anything naming a record
# (call, ticket, job, a number...) still goes to operate.
_RECORD_WORDS = re.compile(
    r"\b(call|calls|ticket|tickets|job|jobs|customer|customers|invoice|"
    r"estimate|estimates|email|emails|text message|sms|voicemail|"
    r"meeting|lead|deal|employee|record|file|document|pdf|of the|from the|"
    r"with)\b"
    r"|\d|#")
_TX_NOUN = re.compile(
    r"\b(transcripts?|transcriptions?|conversation|convo|chat|"
    r"everything (we|i|you) (said|talked about)|what we (said|talked about)|"
    r"(our|this|the) (whole )?(talk|discussion))\b")
_TX_VERB = re.compile(
    r"\b(read|repeat|say|play|go over|recap|read back|read out|speak)\b")
_FILLER = re.compile(
    r"\b(can|could|would|will) you\b|\bplease\b|\blexi\b|\bhey\b|\bok(ay)?\b"
    r"|\bfor me\b|\bto me\b|\bnow\b|\bagain\b|\bout loud\b|\baloud\b")


def _fuzzy_transcript(low: str) -> bool:
    if not low or len(low.split()) > 14 or _RECORD_WORDS.search(low):
        return False
    return bool(_TX_NOUN.search(low) and _TX_VERB.search(low))


_REPEAT_EXACT = {"repeat last message", "repeat that", "say that again",
                 "repeat", "what did you say", "say it again"}
_REPEAT_OBJ = (r"(?:that|it|this|what you (?:just )?said|"
               r"your (?:last )?(?:answer|reply|message|response)|"
               r"the last (?:answer|reply|message|response|thing|part)|"
               r"last (?:answer|reply|message|response))")
_REPEAT_RE = re.compile(
    r"^(?:repeat(?: " + _REPEAT_OBJ + r")?(?: back)?"
    r"|(?:say|read) " + _REPEAT_OBJ + r"(?: back)?"
    r"|what did you (?:just )?say|what was that|come(?: again)?|pardon|"
    r"say what|i (?:didn ?t|did not|couldn ?t|could not) (?:catch|hear|"
    r"understand) (?:that|you|it)|one more time|repeat yourself"
    r"|repeat the last one)$")


def parse_repeat_request(text: str) -> bool:
    """True for 'repeat your last message' in its reworded/misheard forms.
    Read-the-transcript wins over this (checked first by the session)."""
    low = re.sub(r"[^a-z0-9' ]+", " ", str(text or "").lower())
    low = re.sub(r"\s+", " ", low).strip()
    if low in _REPEAT_EXACT:
        return True
    if not low or len(low.split()) > 12:
        return False
    core = re.sub(r"\s+", " ", _FILLER.sub(" ", low)).strip()
    core = core.replace("'", "")
    if core in _REPEAT_EXACT:
        return True
    return bool(_REPEAT_RE.match(core))


def transcript_chunks(turns, lang: str = "en") -> list:
    """Spoken chunks for the session transcript, in order.

    One intro chunk announcing the turn count, then per-turn chunks
    ("You said: ..." / "I said: ...") split on sentence boundaries
    to <=240 chars so the serial speech queue can be Stopped
    between chunks and pause gating applies per chunk. The caller
    excludes the command turn itself."""
    if not language.spanish_enabled():
        lang = "en"  # English only (2026-12-20)
    turns = [t for t in (turns or []) if str(t.get("text") or "").strip()]
    if not turns:
        return [("Todavia no hay nada en la transcripcion."
                 if lang == "es" else
                 "There's nothing in the transcript yet.")]
    if lang == "es":
        chunks = [f"Esta es la transcripcion completa, "
                  f"{len(turns)} turnos. Di alto para parar."]
        labels = {"user": "Tu dijiste", "lexi": "Yo dije"}
    else:
        chunks = [f"Here's the full transcript, {len(turns)} "
                  f"{'turn' if len(turns) == 1 else 'turns'}. "
                  f"Press Stop any time to stop me."]
        labels = {"user": "You said", "lexi": "I said"}
    for t in turns:
        label = labels.get(t.get("role"), labels["lexi"])
        body = speech_text(t.get("text") or "")
        if not body:
            continue
        pieces = re.split(r"(?<=[.!?])\s+", body)
        cur = f"{label}:"
        for piece in pieces:
            piece = piece.strip()
            if not piece:
                continue
            while len(piece) > 220:
                cut = piece.rfind(" ", 0, 220)
                if cut < 80:
                    cut = 220
                head, piece = piece[:cut].strip(), piece[cut:].strip()
                chunks.append(f"{cur} {head}".strip())
                cur = ""
            if cur and len(cur) + 1 + len(piece) > 240:
                chunks.append(cur)
                cur = piece
            else:
                cur = f"{cur} {piece}".strip()
        if cur:
            chunks.append(cur)
    return chunks
