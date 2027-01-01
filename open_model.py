"""
open_model.py - an open AI model that runs on this PC (Qwen4 and the like), in place of the AI company (2026-12-31).

The model runs in a program of its own (llama.cpp's llama-server, LM Studio, Ollama, Meta's muse-inference): anything
that answers the common "chat completions" format. AI-Prowler talks to its address. open_model_setup.py can download Qwen4 and
its program; then "managed" is on, and AI-Prowler starts and stops it.

    Switched on     the agents, AI tasks, Lexi and the Estimator's written work use it. No key, no cost.
    Pictures        plans, photos and picture attachments stay on the API key in use: they need a larger model than a PC runs.
    Web searches    stay on the API key in use too: a model on this PC can't search the web.
    Switched off    everything is as before.

When the model doesn't answer, the work waits and says why. It never moves to the paid key by itself.

Settings: open_model.json beside the agents' key files {"on", "base_url", "model", "context", "max_tools", "extra"}.
"extra" goes into every request as it is, for a setting that only one server or model knows.
desk_agent_providers knows this model as the runner "open_api".
"""
from __future__ import annotations

import contextlib
import contextvars
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

RUNNER = "open_api"
FILE = "open_model.json"
NAME = "the AI on this PC"
DEFAULTS = {"on": False, "base_url": "http://127.0.0.1:8080/v1", "model": "", "context": 32768, "max_tools": 24, "extra": {},
            "managed": False, "fast_lexi": False, "anyway": False}
READY_SEC = 15              # how long "it answers" is remembered
LOOK_TIMEOUT = 2.0
CALL_TIMEOUT = 900          # a PC can take minutes to read a long question
ANSWER_TOKENS = 8192        # room for one answer; a runaway answer stops here
CHARS_PER_TOKEN = 3.5
_THINK = re.compile(r"<think(?:ing)?>.*?</think(?:ing)?>", re.S | re.I)
_looked: dict = {}          # address -> (when, ok, why)
_hurry = contextvars.ContextVar("open_model_hurry", default=False)


@contextlib.contextmanager
def in_a_hurry():
    """Someone is waiting for this answer (the website chat, a phone call): it doesn't think first.

    2026-12-31, the owner: "Does the Let Qwen think first really work, I am thinking we should just remove it?" Measured on his PC: of 10 money and
    logic questions 8 were right without it (5 s each) and 10 with it (10 s); Lexi's own questions took 18 s instead of 8. So there is no box for it
    any more: Lexi and the live chats never think first, the agents and AI tasks always do."""
    was = _hurry.set(True)
    try:
        yield
    finally:
        _hurry.reset(was)


_trying = contextvars.ContextVar("open_model_trying", default=None)


@contextlib.contextmanager
def trying(**as_if):
    """Inside it, in this thread only, questions go to this model as if it were the one in the settings (a test run, open_model_trial.py).
    limit: the most seconds one answer may take."""
    was = _trying.set(as_if)
    try:
        yield
    finally:
        _trying.reset(was)


class ModelError(RuntimeError):
    def __init__(self, message="", usage=None):
        super().__init__(message)
        self.usage = usage


# ---------------------------------------------------------------- settings

def _path() -> Path:
    import desk_agent_providers as prov          # the same folder as the agents' keys (tests move it)
    return Path(prov.AGENT_KEY_DIR) / FILE


def settings() -> dict:
    return {**_saved(), **{k: v for k, v in (_trying.get() or {}).items() if k in DEFAULTS}}


def _saved() -> dict:
    try:
        got = json.loads(_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        got = {}
    return {**DEFAULTS, **{k: v for k, v in (got if isinstance(got, dict) else {}).items() if k in DEFAULTS}}


def save(**changes) -> dict:
    s = {**_saved(), **{k: v for k, v in changes.items() if k in DEFAULTS}}
    s["base_url"] = clean_url(s["base_url"])
    s["model"] = str(s["model"] or "").strip()[:200]
    path, text = _path(), json.dumps(s, indent=2)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        from safe_save import atomic_write_text
        atomic_write_text(path, text)
    except ImportError:
        path.write_text(text, encoding="utf-8")
    _looked.clear()
    return s


def clean_url(url) -> str:
    """The server's address, ending in /v1. Only this PC or the local network: nothing is sent to the internet from here."""
    u = str(url or "").strip().rstrip("/")
    if u and "://" not in u:
        u = "http://" + u
    p = urllib.parse.urlsplit(u)
    try:
        port = p.port
    except ValueError:
        port = -1
    if p.scheme not in ("http", "https") or not p.hostname or port == -1 or p.username or p.query or p.fragment:
        raise ValueError("The address looks like http://127.0.0.1:8080/v1")
    host = p.hostname
    if host != "localhost":
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError("Use this PC's address (127.0.0.1) or a number address on your own network, like 192.168.1.20.") from None
        if not (ip.is_loopback or ip.is_private) or ip.is_unspecified or ip.is_link_local:
            raise ValueError("That address is on the internet. The model has to run on this PC or your own network.")
    path = re.sub(r"/(chat/completions|completions|models)$", "", p.path.rstrip("/"))
    return f"{p.scheme}://{p.netloc}{path or '/v1'}"


def on() -> bool:
    s = settings()
    return bool(s["on"] and s["model"])


def model() -> str:
    return settings()["model"]


def chat_url() -> str:
    return clean_url(settings()["base_url"]) + "/chat/completions"


def nice_name(name: str = "") -> str:
    """'Qwen4-35B-A3B' from 'C:\\models\\Qwen4-35B-A3B-UD-Q4_K_M.gguf'."""
    n = re.split(r"[\\/]", str(name or model()))[-1]
    n = re.sub(r"\.gguf$", "", n, flags=re.I)
    return re.sub(r"-(?:UD-)?I?Q\d\w*(?:-\d+-of-\d+)?$", "", n, flags=re.I) or "the model"


def estimating_note() -> tuple:
    """(what to say about estimating while this model is switched on, is a key in use?); ("", True) while it's off (2026-12-31, the
    owner: "inform the user when Qwen is enabled that the api key model is highly recommended for estimating and warning if not used")."""
    if not on():
        return "", True
    import desk_agent_providers as prov
    runner = prov.picture_runner()
    if prov.ready(runner)[0]:
        who = {"grok_api": "Grok", "muse_api": "Muse"}.get(runner, "Claude")
        return (f"For estimating, an API key model is highly recommended. Yours is in use: {who} looks at the plans and photos and does "
                "the Inspector's code checks.", True)
    return (f"Estimating without an API key model: a Claude, Grok or Muse key is highly recommended. Without one, AI can't measure from plans "
            f"or photos, and {nice_name().split('-')[0]} on this PC does the Inspector's code checks, where it can miss things. Check every "
            "estimate carefully. To use a key, save it and tick Use in AI-Prowler's 🏢 Small Business tab → 🔑 Agent API Key.", False)


# ---------------------------------------------------------------- talking to the server

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _http(url: str, body: dict | None = None, timeout: float = CALL_TIMEOUT) -> dict:
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "Authorization": "Bearer local"},
                                 method="GET" if body is None else "POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")[:400]
        if "context" in detail.lower() and e.code in (400, 413, 500):
            raise ModelError(f"the question was too long for {nice_name()} (its context size is set in the program that runs it): "
                             f"{detail[:200]}") from None
        raise ModelError(f"{nice_name()} answered with an error (HTTP {e.code}): {detail}") from None
    except (OSError, ValueError) as e:
        if body is None or "timed out" not in str(e) and not isinstance(e, TimeoutError):
            raise ModelError(not_answering()) from None
        raise ModelError(f"{nice_name()} took longer than {int(timeout // 60) or 1} minutes") from None


def not_answering() -> str:
    return (f"{NAME} isn't answering at {settings()['base_url']}. Start the program that runs it, or untick \"Use an AI on this PC\" in "
            "Agent API Key at the top of the Small Business tab")


def models(base_url: str | None = None) -> list:
    """The models the server has, by name."""
    got = _http(clean_url(base_url or settings()["base_url"]) + "/models", timeout=LOOK_TIMEOUT)
    return [str(m.get("id")) for m in got.get("data") or [] if isinstance(m, dict) and m.get("id")]


def ready() -> tuple:
    """(True, '') when the model can work now, else (False, why). Remembered for a few seconds: screens ask often."""
    if not on():
        return False, "the AI on this PC is switched off"
    s = settings()
    url = s["base_url"]
    was = _looked.get(url)
    if was and time.monotonic() - was[0] < READY_SEC:
        return was[1], was[2]
    if s["managed"]:
        import open_model_setup as setup
        state, why, port = setup.ensure()
        if port and url != f"http://127.0.0.1:{port}/v1":
            url = save(base_url=f"http://127.0.0.1:{port}/v1")["base_url"]
        out = (state == "ready", "" if state == "ready" else f"{NAME} isn't answering yet: {why}")
        _looked[url] = (time.monotonic() - (READY_SEC - 3 if state == "starting" else 0), *out)
        return out
    try:
        models()
        out = (True, "")
    except (ModelError, ValueError):
        out = (False, not_answering())
    _looked[url] = (time.monotonic(), *out)
    return out


def _usage(data: dict, messages, text: str) -> dict:
    u = data.get("usage") or {}
    i, o = u.get("prompt_tokens"), u.get("completion_tokens")
    if i is None:
        i = int(len(json.dumps(messages, default=str)) / CHARS_PER_TOKEN)
    if o is None:
        o = int(len(text) / CHARS_PER_TOKEN)
    return {"input": int(i), "output": int(o)}


def read_calls(msg: dict) -> list:
    """[{id, name, args, bad}] - bad says what's wrong with a tool call that can't be read. It's never run with nothing filled in."""
    out = []
    for n, c in enumerate(msg.get("tool_calls") or []):
        fn = (c or {}).get("function") or {}
        raw, args, bad = fn.get("arguments"), {}, ""
        try:
            args = json.loads(raw) if isinstance(raw, str) and raw.strip() else (raw or {})
            if not isinstance(args, dict):
                raise ValueError
        except ValueError:
            args, bad = {}, "the arguments aren't valid JSON, so nothing was run. Send the call again with a JSON object"
        out.append({"id": c.get("id") or f"call_{n}", "name": str(fn.get("name") or ""), "args": args, "bad": bad})
    return out


def chat(messages: list, tools: list | None = None, max_tokens: int = ANSWER_TOKENS, timeout: float = CALL_TIMEOUT, think: bool = False) -> dict:
    """One round: {text, calls, usage, cut, assistant}. tools are {"name", "description", "parameters"}. think: only the model that AI-Prowler
    runs itself can be told; your own LM Studio or Ollama does as it's set there."""
    s = settings()
    way = {"chat_template_kwargs": {"enable_thinking": bool(think)}, **({"temperature": 1.0, "top_p": 0.95} if think else {})} if s["managed"] else {}
    body = {"model": s["model"], "messages": messages, "max_tokens": max_tokens, "stream": False, **way, **(s["extra"] or {})}
    if tools:
        body["tools"] = [{"type": "function", "function": t} for t in tools]
        body["tool_choice"] = "auto"
    data = _http(clean_url(s["base_url"]) + "/chat/completions", body, min(timeout, (_trying.get() or {}).get("limit") or timeout))
    first = (data.get("choices") or [{}])[0]
    msg = first.get("message") or {}
    text = _THINK.sub("", str(msg.get("content") or "")).strip()
    calls = read_calls(msg)
    assistant = {"role": "assistant", "content": text}
    if calls:
        assistant["tool_calls"] = [{"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": json.dumps(c["args"])}}
                                   for c in calls]
    return {"text": text, "calls": calls, "usage": _usage(data, messages, text), "cut": first.get("finish_reason") == "length",
            "assistant": assistant}


def holds(*texts) -> bool:
    """Does this fit in the model's memory, with room for the answer?"""
    return sum(len(t or "") for t in texts) / CHARS_PER_TOKEN <= int(settings()["context"] or DEFAULTS["context"]) - ANSWER_TOKENS


def _last_answer(text: str) -> str:
    """It sometimes answers, writes "Wait, I need to reconsider" and answers again (2026-12-31): the last whole JSON answer counts."""
    blocks = re.findall(r"```(?:json)?\s*\n(.*?)```", text, re.S)
    if len(blocks) > 1:
        try:
            if isinstance(json.loads(blocks[-1]), dict):
                return blocks[-1].strip()
        except ValueError:
            pass
    return text


def ask(system: str, user: str) -> tuple:
    """(text, usage) for one question with no tools: what the agents use."""
    asked, think = [{"role": "system", "content": system}, {"role": "user", "content": user}], not _hurry.get() and settings()["managed"]
    got = chat(asked, think=think)
    if got["cut"] and think:              # its thoughts used up the room (long checklists, 2026-12-31): once more, straight to the answer
        first = got["usage"]
        got = chat(asked)
        got["usage"] = {k: first[k] + got["usage"][k] for k in first}
    if got["cut"]:
        raise ModelError(f"{nice_name()}'s answer was cut off at {ANSWER_TOKENS} tokens", usage=got["usage"])
    if not got["text"]:
        raise ModelError(f"{nice_name()} gave an empty answer", usage=got["usage"])
    return _last_answer(got["text"]), got["usage"]


# ---------------------------------------------------------------- longer work with tools

_ALWAYS = ("search_documents", "multi_query_search", "read_document", "expand_search_result", "search_learnings", "save_analysis_report",
           "record_learning", "read_job_spreadsheet")


def pick_tools(tools: list, text: str, limit: int | None = None) -> list:
    """The tools to offer for this piece of work. A smaller model picks badly from a hundred, and each one fills its memory."""
    limit = int(limit or settings()["max_tools"] or DEFAULTS["max_tools"])
    low = str(text or "").lower()
    words = {w for w in re.findall(r"[a-z]{4,}", low)}

    def score(i_t):
        i, t = i_t
        name = str(t.get("name") or "")
        parts = [w for w in name.split("_") if len(w) > 3]
        hits = sum(any(w == p or w.rstrip("s") == p.rstrip("s") for w in words) for p in parts)
        return (0 if name.lower() in low else 1 if name in _ALWAYS else 2, -hits, i)
    return [t for _i, t in sorted(enumerate(tools), key=score)[:limit]]


def shorten(messages: list, limit: int) -> list:
    """The same conversation inside the model's memory: the oldest tool results go first, the last two stay."""
    def size():
        return sum(len(str(m.get("content") or "")) + len(json.dumps(m.get("tool_calls") or "")) for m in messages)
    results = [m for m in messages if m.get("role") == "tool"]
    for m in results[:-2]:
        if size() <= limit:
            break
        if len(m["content"]) > 200:
            m["content"] = m["content"][:120] + " ... (the rest of this older result was removed to save room; ask again if you need it)"
    for m in results[-2:]:
        if size() > limit:
            m["content"] = m["content"][:max(1500, len(m["content"]) - (size() - limit))] + " ... (cut)"
    return messages


def run_tools(system: str, prompt: str, tools: list, call_tool, *, deadline: float, rounds: int = 40, on_usage=None, log=None) -> tuple:
    """Let the model work with tools until it's done: (ok, its last words). call_tool(name, args) -> text."""
    names = {t["name"] for t in tools}
    messages = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
    room = int((int(settings()["context"] or DEFAULTS["context"]) - ANSWER_TOKENS) * CHARS_PER_TOKEN) - len(json.dumps(tools))
    seen: dict = {}
    for _round in range(rounds):
        left = deadline - time.time()
        if left <= 0:
            return False, "stopped: the run's time limit was reached before the work was finished"
        try:
            got = chat(shorten(messages, max(room, 12000)), tools, timeout=min(CALL_TIMEOUT, max(5.0, left)), think=True)
        except ModelError as e:
            return False, str(e)
        if on_usage:
            on_usage(got["usage"])
        messages.append(got["assistant"])
        if not got["calls"]:
            if got["cut"]:
                return False, "stopped: the answer was cut off. " + got["text"][:3000]
            return (True, got["text"][:4000]) if got["text"] else (False, f"{nice_name()} stopped without an answer")
        for c in got["calls"]:
            key = c["name"] + json.dumps(c["args"], sort_keys=True)
            seen[key] = seen.get(key, 0) + 1
            if c["bad"]:
                out = "ERROR: " + c["bad"]
            elif c["name"] not in names:
                out = f"ERROR: there is no tool called {c['name']}. The tools are: {', '.join(sorted(names))}"
            elif seen[key] > 2:
                out = "ERROR: you already made this exact call twice. Use what it said, or try something different."
            else:
                if log:
                    log(c["name"])
                try:
                    out = str(call_tool(c["name"], c["args"]))
                except Exception as e:  # noqa: BLE001 - the model is told, and goes on
                    out = f"ERROR calling {c['name']}: {e}"
            messages.append({"role": "tool", "tool_call_id": c["id"], "content": out[:20000]})
    return False, f"stopped after {rounds} rounds of tools without a final summary"


# ---------------------------------------------------------------- the Test button

SLOW_SEC = 8                      # the longest the speed question may take. A 12 GB card takes 50 or more (measured 2027-01-01)
GIVE_UP_SEC = 60


def any_pc() -> bool:
    """"Use it anyway" is ticked: also on a PC that is too slow for it (2027-01-01, the owner: "so a user can experiment/try with free open
    source models and we can run our testing regression suite")."""
    return bool(settings()["anyway"])


def _speed_question() -> list:
    """About what an agent sends, 3,000 tokens to read and 200 to write. The number in front keeps the program from remembering the last one."""
    lines = [f"Ticket {n}: the customer at house {n * 7 % 900} asked for window cleaning on day {n % 28 + 1}, {n % 9 + 2} windows, and wants a call first."
             for n in range(1, 91)]
    return [{"role": "user", "content": f"List {time.time_ns() % 10 ** 9}.\n" + "\n".join(lines) + "\n\nWrite a 200-word summary of this list."}]


def _context(base_url: str) -> int:
    """How much the model can hold at once, when the server says (llama-server does)."""
    try:
        got = _http(base_url.rsplit("/v1", 1)[0] + "/props", timeout=LOOK_TIMEOUT)
        return int((got.get("default_generation_settings") or {}).get("n_ctx") or 0)
    except (ModelError, ValueError, TypeError):
        return 0


def test(base_url: str, name: str = "") -> dict:
    """Try the model: {ok, model, lines, context}. Nothing real is read or changed; the "tool" is a pretend one."""
    base_url = clean_url(base_url)
    lines, out = [], {"ok": False, "slow": False, "model": name.strip(), "lines": None, "context": 0}
    out["lines"] = lines
    try:
        have = models(base_url)
    except ModelError as e:
        first = f"No model answers at {base_url}." if "isn't answering" in str(e) else str(e)
        lines.append(("no", first + " Start the program that runs it, then test again."))
        return out
    if not out["model"]:
        out["model"] = have[0] if have else ""
    if not out["model"]:
        lines.append(("no", "The program answers, but it has no model loaded."))
        return out
    if have and out["model"] not in have:
        lines.append(("no", f"There is no model called {out['model']} there. It has: {', '.join(have[:6])}."))
        return out
    lines.append(("ok", f"{nice_name(out['model'])} answers."))
    out["context"] = _context(base_url)
    if out["context"] and out["context"] < 16000:
        lines.append(("warn", f"It can hold {out['context']:,} tokens at once. Searching your documents needs at least 16,000; 32,000 is better."))
    was, url = settings(), base_url
    body = {"model": out["model"], "stream": False, "max_tokens": 4096, **(was["extra"] or {})}

    def one(timeout=CALL_TIMEOUT, **kw):
        t0 = time.monotonic()
        data = _http(url + "/chat/completions", {**body, **kw}, timeout)
        msg = ((data.get("choices") or [{}])[0]).get("message") or {}
        return msg, _usage(data, kw["messages"], str(msg.get("content") or "")), max(0.01, time.monotonic() - t0)
    try:
        weather = {"name": "get_ticket", "description": "Look up one service ticket.",
                   "parameters": {"type": "object", "properties": {"ticket_id": {"type": "string"}}, "required": ["ticket_id"]}}
        msg, _u, _s = one(messages=[{"role": "user", "content": "Use the tool to look up ticket T-0042."}],
                          tools=[{"type": "function", "function": weather}], tool_choice="auto")
        calls = read_calls(msg)
        tools_ok = bool(calls) and calls[0]["name"] == "get_ticket" and "42" in str(calls[0]["args"].get("ticket_id"))
        lines.append(("ok", "It uses tools: Lexi and AI tasks can run on it.") if tools_ok else
                     ("no", "It didn't use a tool when asked to. Lexi and AI tasks need that. For llama-server, start it with --jinja."))
        msg, _u, _s = one(messages=[{"role": "system", "content": 'Reply with only this JSON shape: {"actions": [{"action": "note", "body": "..."}], "summary": "..."}'},
                                    {"role": "user", "content": "A customer asks when we open. We open at 8 AM. Write one short note."}])
        import desk_agent_providers as prov
        try:
            json_ok = bool(prov.parse_actions(_THINK.sub("", str(msg.get("content") or "")))[0])
        except Exception:  # noqa: BLE001
            json_ok = False
        lines.append(("ok", "It answers in the form the agents need.") if json_ok else
                     ("no", "Its answer wasn't in the form the agents need, so their work would often fail."))
        try:
            took = one(timeout=GIVE_UP_SEC, messages=_speed_question(), max_tokens=200)[2]
        except ModelError as e:
            if "took longer" not in str(e):
                raise
            took = GIVE_UP_SEC
        late = took > SLOW_SEC
        out["slow"] = late and not any_pc()
        said = f"{took:.0f} seconds" if took < GIVE_UP_SEC else "more than a minute"
        lines.append(("no", f"It's too slow on this PC: a test question took {said}, and {SLOW_SEC} is the most. Everyone using AI-Prowler would be "
                            "waiting for it. Use a Claude, Grok or Muse API key instead.") if out["slow"] else
                     ("warn", f"Speed: a test question took {said}. More than {SLOW_SEC} is too slow for everyday work, so use it only to experiment.") if late else
                     ("ok", f"Speed: a test question took {max(took, 0.1):.1f} seconds."))
        out["ok"] = tools_ok and json_ok and not out["slow"]
    except ModelError as e:
        lines.append(("no", str(e)))
    return out
