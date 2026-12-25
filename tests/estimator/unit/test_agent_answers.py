"""Reading the agents' JSON answers (compliance/ai.py; 2026-12-24, David's tax lookup: "Extra data: line 1 column 2100"). Nothing is sent."""
import json
import sys
import types

import pytest

from compliance import ai

WHOLE = {"state": "TX", "rate": "0.0825", "trades": [{"trade": "civil", "residential": {"rule": "a, \"b\": {c}"}, "nonresidential": {"rule": "x" * 300}}],
         "rentals": {"rule": "r"}, "sources": [{"title": "t", "url": "https://x"}]}
TEXT = json.dumps(WHOLE)


@pytest.mark.parametrize("text", [
    TEXT, "```json\n" + TEXT + "\n```", "Here it is: " + TEXT + " That's all.", TEXT + " Note: {the local part} wasn't confirmed.",
    TEXT.replace('}}], "rentals"', '}}]}, "rentals"'),                                      # closed too early
    TEXT.replace('}}], "rentals"', '}}]}, "rentals"').replace('"r"}, "sources"', '"r"}}, "sources"'),      # twice
    "Rates {state + local} first. " + TEXT,
])
def test_the_answer_is_found(text):
    assert ai.parse_json(text) == WHOLE


@pytest.mark.parametrize("text", ["", "I couldn't find it.", TEXT[:200], TEXT[40:].replace("]", ")"), '{"a": {"b": 1}, "c": oops ' + "z" * 400 + "}"])
def test_a_piece_of_an_answer_is_not_the_answer(text):
    with pytest.raises(ai.AgentAnswerError):
        ai.parse_json(text)


def test_an_answer_in_pieces_is_put_together(monkeypatch):
    """With web search the text comes in blocks, and the last block can start inside the JSON."""
    i = TEXT.index('{"trade"')
    replies = [[TEXT[:i], TEXT[i:]], ["I'll look {this} up.", TEXT]]
    dp = types.SimpleNamespace(CLAUDE_URL="", _key=lambda p: "k", _post=lambda *a: {"content": [{"type": "text", "text": t} for t in replies[0]], "usage": {}})
    monkeypatch.setitem(sys.modules, "desk_agent_providers", dp)
    while replies:
        assert ai.parse_json(ai._claude_web("s", "u", "m")[0]) == WHOLE
        replies.pop(0)


def test_a_paid_answer_that_cannot_be_read_is_asked_for_as_clean_json_once(tmp_path, monkeypatch):
    calls = []
    broken = TEXT.replace('"rate":', '"rate"')

    def ask(system, user, web):
        calls.append((user, web))
        return ("nope" if len(calls) > 2 else TEXT if len(calls) == 2 else broken), {"input": 1, "output": 1}, "test"
    monkeypatch.setattr(ai, "ASK", ask)
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "runs.db"))
    assert ai.ask_json("a", "s", "u", web=True)[0] == WHOLE
    assert len(calls) == 2 and calls[1][1] is False and broken in calls[1][0]                 # no second search
    calls.append(None)
    with pytest.raises(ai.AgentAnswerError):
        ai.ask_json("a", "s", "u", web=True)
    assert len(calls) == 4                                                                    # words with no JSON at all: nothing to repair
