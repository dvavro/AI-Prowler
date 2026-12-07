"""Set B (paid) Estimator tests - spec "AI-Prowler Estimator - Human-Style Test Plan (Playwright)" §6.

    Estimator_api_key_tests.bat                 everything, asks first, headless
    Estimator_api_key_tests.bat --dry           the whole path with recorded replies - free
    Estimator_api_key_tests.bat --yes --budget 10
    Estimator_api_key_tests.bat -k electrical
    Estimator_api_key_tests.bat --feature inspector
    Estimator_api_key_tests.bat --record
    Estimator_api_key_tests.bat --compare

These tests spend real money (one model call per check, about 60 calls for a
full run, §6.3), so they live in their own folder with their own launcher and
are never collected by any other run:

- Without AIPROWLER_ESTIMATOR_API_TESTS=1 the paid tests are DESELECTED at
  collection (pytest_collection_modifyitems below) - not merely skipped - so a
  bare `pytest tests\\estimator` collects zero of them. That deselect, not a
  skip mark, is what makes "zero collected" true.
- The launcher sets ESTIMATOR_BROWSER=1 (Playwright) and the §3 sandbox vars,
  and passes `-c tests\\estimator\\api_key\\pytest.ini --rootdir <repo>`.
- The browser harness is reused the same way Set A reuses it
  (tests\\estimator\\human\\conftest.py loads tests\\estimator\\browser\\conftest.py
  by path and re-exports its fixtures); the parent tests\\estimator\\conftest.py
  fixtures (estimator_sandbox, db) are re-exported the same way, so this folder
  also works when pytest is run from inside it with its own ini (where the
  parent conftests do not load). Where both load, the nearer definition wins;
  the code is identical either way.

Cost control (§6.3), in the order it happens:

1. BUDGET. --budget dollars (default $5) is the run's cap. There is no single
   sandbox DB to set it in once at session start: every test gets its own
   throwaway DB (the parent conftest's estimator_sandbox is function-scoped),
   so the session-scoped api_budget fixture holds the cap and the spent total,
   and the autouse _api_budget_guard applies the cap to EACH test's DB
   (agent_budgets is the cap, spend is tracked in agent_usage - recon §2:
   `INSERT ... ON CONFLICT(company_id) DO UPDATE ...`, daily = monthly = cap,
   so the app's own budget check, roles.budget_left, stops calls inside a test
   when that test's DB has spent the cap). Between tests the guard adds the
   test's agent_usage spend to the session total, and the next test SKIPS with
   "budget used up" instead of failing when the session cap is spent.
2. KEY CHECK. In live mode, before asking anything, providers.ready is checked
   (recon §1: a key file is non-empty). --provider checks that provider; with
   no --provider at least one of the three API keys must be saved. No key stops
   the run with a plain message. --dry skips the check entirely.
3. ASK-FIRST. In live mode (unless --yes) the planned tests are printed with
   an estimated cost from the last run's AI Log (test_logs\\api_key\\<run>\\
   ai_log.csv: the last run's total spend, split per test where the last run
   recorded it; the first run has no previous run to estimate from), then
   "Spend about $X? [y/N]" is asked on stdin. Anything but y/yes cancels the
   run before anything is spent. The bat passes -s (no capture) so the
   question is visible and answerable on the console; run without -s and
   without --yes, the question cannot be read and the run is cancelled
   rather than spending blind.
4. RUN PART. -k already exists; --feature maps to one test file (FEATURE_FILES).

Default provider (§6.3: "whatever the Agent API Key setting uses"): there is
NO global default provider - it is per role, stored in agent_roles, and every
role starts Off (recon §1: roles.get_role, roles.py:70-74; no row -> "off").
So "the default" is resolved the way the app does it, per role:
resolve_role_provider(conn, role) reads that role's provider from the test's
sandbox DB. --provider overrides it: the autouse _api_roles_setup forces the
five working AI roles (llm_takeoff, inspector, reviewer, bid_writer,
follow_up) onto that provider for the run, the same update_role pattern the
off-tests use. In --dry the roles are forced to claude_api (the provider the
recordings were captured with) so the app lets the fake provider answer at
all. Live with no --provider turns them on to the first saved Agent API key,
in API_PROVIDERS order (SB4): a fresh sandbox DB has every role Off, and an
Off role refuses before any provider is called, so leaving the roles as the
app has them failed all 70 live AI tests at the role gate on the first paid
run (2026-12-06, $0.03 spent) - the dry run never saw it, because --dry
forces the roles on.

--compare runs the same tests on each provider. It is expanded by the BAT,
not by pytest: one pytest invocation per provider (--provider claude_api,
then grok_api, then muse_api), each with its own run folder and report.
Passed to pytest directly it is a no-op (this run then uses each role's own
provider, as above).

Prompt-hash scheme (shared contract with the seed-recordings worker, §6.4):
prompt_hash = sha256 hex of the reader's prompt TEMPLATE source text - the
static template string as found in the reader module, NOT the runtime-filled
prompt (no sheet id, no sheet label, no estimate data). In practice that is
inspect.getsource() of the function that builds the prompt (e.g. a reader's
read_prompt), or the system-prompt constant itself where the prompt is a
constant. A recording stores that hash alongside the reply, the date and the
model; recording_is_current(feature, trade) recomputes it from today's code
and compares - a prompt change flags every recording that answers it as
stale, so Set A re-records instead of trusting an old reply. Where a
feature template is not pinned yet (the Director briefing prompt),
PROMPT_TEMPLATES has no entry and prompt_template_source raises a ValueError
naming the feature and trade - add the module + template there, then
re-record; never silently hash the wrong thing. Two templates are not a
single getsource target: the Reviewer system string is inline in
collab._ai_summary (the function source is the template), and the Bid
Writer / Follow-up prompts are files (a file: module in PROMPT_TEMPLATES,
read in queue.prompt order). Calibrate has a second key, calibrate_pin, for
its PIN step.

Recordings live in tests\\estimator\\human\\recordings\\<feature>\\<trade>.json
(§6.4, §7); load_recording raises FileNotFoundError naming the missing file.

Run output: pytest_sessionfinish writes test_logs\\api_key\\<run>\\ai_log.csv
(every AI call from every test's sandbox DB - prompt, reply, tokens, cost;
dollars are cost_micros/1e6, recon §3) and summary.txt ("58 passed, 2 failed,
$3.41 spent"), and prints the same line. The run folder is
$AIPROWLER_API_KEY_RUN_DIR when the bat sets it, else
test_logs\\api_key\\<yyyymmdd_hhmmss>. The dump happens in-process at
sessionfinish because each test's sandbox DB is its own tmp_path folder, not
the bat's ESTIMATOR_DATA_DIR - there is no single DB file for the bat to dump
after pytest exits.
"""
from __future__ import annotations

import csv
import hashlib
import importlib
import importlib.util
import inspect
import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# The browser harness and the parent Estimator fixtures, loaded by path the
# way tests\estimator\human\conftest.py does it (they are not packages).
_BROWSER = HERE.parent / "browser"
for _p in (HERE, _BROWSER):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

_spec = importlib.util.spec_from_file_location("estimator_browser_harness", _BROWSER / "conftest.py")
_harness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_harness)
browser = _harness.browser
site = _harness.site

_spec = importlib.util.spec_from_file_location("estimator_parent_conftest", HERE.parent / "conftest.py")
_parent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_parent)
estimator_sandbox = _parent.estimator_sandbox
db = _parent.db

ENV_VAR = "AIPROWLER_ESTIMATOR_API_TESTS"
RUN_DIR_ENV = "AIPROWLER_API_KEY_RUN_DIR"
RECORDINGS_DIR = ROOT / "tests" / "estimator" / "human" / "recordings"
COMPANY_ID = "default"  # personal_context().company_id (estimator/context.py:11)
REAL_PORT = 8770
REAL_DATA_DIR = Path.home() / "AI-Prowler"

FEATURE_FILES = {
    "autorun": "test_key_autorun.py",
    "inspector": "test_key_inspector.py",
    "ai_design": "test_key_ai_design.py",
    "text": "test_key_text.py",
    "calibrate": "test_key_calibrate.py",
    "photo_fill": "test_key_photo_fill.py",
}

# The AI roles the paid tests use (roles.py ROLES with works_now True).
AI_ROLES = ("llm_takeoff", "inspector", "reviewer", "bid_writer", "follow_up")

# Session state: the budget total and the per-test sandbox DBs for the AI Log dump.
_SESSION = {"spent_micros": 0, "dbs": []}  # dbs: [(nodeid, db_path), ...]
_BUDGET = None  # the _ApiBudget for this session, once the fixture has run


# ------------------------------------------------------------------ prompt hash
# (feature, trade) -> (reader module, template). The template is a function
# name (its source is the template) or a string-constant name (the constant
# is the template), or a tuple of both. Concrete has no read_prompt: its read
# prompt is built inline in run_llm_takeoff (llm_takeoff.py:625-640) under
# READ_SYSTEM, so both are hashed. Inspector reviews every trade with the
# same build_prompt; photo fill answers from prompt_for for any module.
_AUTORUN_TRADES = ("concrete", "electrical", "plumbing", "hvac", "flooring", "roofing",
                   "framing", "windows_doors", "insulation", "demolition", "drywall",
                   "siding", "fencing", "masonry", "asphalt", "excavation", "steel",
                   "landscaping", "painting")
_INSPECTOR_TRADES = ("electrical", "concrete", "demolition", "drywall", "fencing",
                     "flooring", "framing", "hvac", "insulation", "landscaping",
                     "plumbing", "roofing", "siding", "windows_doors", "garage_doors",
                     "masonry", "asphalt", "excavation", "steel")
PROMPT_TEMPLATES = {}
for _t in _AUTORUN_TRADES:
    if _t == "concrete":
        PROMPT_TEMPLATES[("autorun", _t)] = ("estimator.takeoff.llm_takeoff",
                                             ("READ_SYSTEM", "run_llm_takeoff"))
    else:
        PROMPT_TEMPLATES[("autorun", _t)] = (f"estimator.takeoff.llm_{_t}", "read_prompt")
for _t in _INSPECTOR_TRADES:
    PROMPT_TEMPLATES[("inspector", _t)] = ("estimator.estimating.inspection_review", "build_prompt")
for _t in ("roofing", "flooring", "fencing"):
    PROMPT_TEMPLATES[("photo_fill", _t)] = ("estimator.estimating.photo_fill", "prompt_for")
# ai_design, calibrate and text were unmapped when the harness landed (Set B
# step 6): their templates are pinned here the same way - a function whose
# source is the template, a string constant, or a tuple of both.
PROMPT_TEMPLATES[("ai_design", "electrical")] = ("estimator.design.electrical",
                                                 ("design_prompt", "SHAPE", "CODE_RULES"))
PROMPT_TEMPLATES[("ai_design", "plans")] = ("estimator.design.describe",
                                            ("design_prompt", "SHAPE", "RULES"))
# Calibrate reads a sheet twice: FIND lists the dimensions (FIND_SYSTEM plus
# the user prompt built inline in ai_dimensions), then PIN pins each end in a
# close-up (PIN_SYSTEM plus the user prompt built inline in _pin). One
# (feature, trade) key holds one template, so the PIN step has its own key;
# recording_is_current checks the FIND hash, prompt_hash_for("calibrate_pin",
# trade) checks the PIN hash (the recording stores it as pin_prompt_hash).
for _t in ("quarter", "site"):
    PROMPT_TEMPLATES[("calibrate", _t)] = ("estimator.takeoff.auto_calibrate",
                                           ("FIND_SYSTEM", "ai_dimensions"))
    PROMPT_TEMPLATES[("calibrate_pin", _t)] = ("estimator.takeoff.auto_calibrate",
                                               ("PIN_SYSTEM", "_pin"))
# Text: the Reviewer builds its prompt in collab._ai_summary (the system
# string is inline there, so the function source is the template - a logic
# change in that function also flags the recording stale, which is the safe
# direction). The Bid Writer and Follow-up prompts are files: queue.prompt
# reads prompts/<role>.md + prompts/rules.md in that order (see the file
# branch in prompt_template_source below).
PROMPT_TEMPLATES[("text", "reviewer")] = ("estimator.collab", "_ai_summary")
PROMPT_TEMPLATES[("text", "bid_writer")] = ("file:estimator/agents/prompts",
                                            ("bid_writer.md", "rules.md"))
PROMPT_TEMPLATES[("text", "follow_up")] = ("file:estimator/agents/prompts",
                                           ("follow_up.md", "rules.md"))
del _t


def recording_path(feature, trade):
    return RECORDINGS_DIR / feature / f"{trade}.json"


def load_recording(feature, trade):
    """The recorded reply for (feature, trade) as a dict. Raises
    FileNotFoundError naming the missing file when there is no recording -
    capture one with Estimator_api_key_tests.bat --record (Set B step 7)."""
    path = recording_path(feature, trade)
    if not path.is_file():
        raise FileNotFoundError(
            f"no recording for {feature}/{trade}: expected {path} - "
            "capture one with Estimator_api_key_tests.bat --record (Set B step 7)")
    return json.loads(path.read_text(encoding="utf-8"))


def prompt_template_source(feature, trade):
    """The reader's prompt TEMPLATE source text for (feature, trade): the
    static template as found in the reader module, not the runtime-filled
    prompt. Raises ValueError when no template is mapped for this feature."""
    key = (feature, trade)
    if key not in PROMPT_TEMPLATES:
        raise ValueError(
            f"no prompt template mapped for feature={feature!r} trade={trade!r} - add it to "
            "PROMPT_TEMPLATES in tests\\estimator\\api_key\\conftest.py (module + the template "
            "function/constant), then re-record")
    module_name, attr = PROMPT_TEMPLATES[key]
    parts = attr if isinstance(attr, tuple) else (attr,)
    if module_name.startswith("file:"):
        # A prompt that lives in files, not Python: queue.prompt(role) reads
        # prompts/<role>.md + prompts/rules.md. The template is the files
        # contents in the order the app assembles them, so editing either file
        # flags the recording stale.
        base = ROOT / module_name[5:]
        return "\n".join((base / name).read_text(encoding="utf-8") for name in parts).replace("\r\n", "\n")
    module = importlib.import_module(module_name)
    texts = []
    for name in parts:
        obj = getattr(module, name)
        if isinstance(obj, str):
            texts.append(obj)
        elif callable(obj):
            texts.append(inspect.getsource(obj))
        else:
            raise ValueError(f"prompt template {module_name}.{name} is a {type(obj).__name__}, "
                             "not a string constant or a function")
    return "\n".join(texts).replace("\r\n", "\n")


def prompt_hash_for(feature, trade):
    """prompt_hash = sha256 hex of the prompt template source text (§6.4)."""
    return hashlib.sha256(prompt_template_source(feature, trade).encode("utf-8")).hexdigest()


def recording_is_current(feature, trade):
    """True when the recording's stored prompt_hash matches today's template
    hash. False when the recording has no hash or the prompt changed since it
    was captured (re-record). Raises FileNotFoundError when there is no
    recording at all (see load_recording)."""
    rec = load_recording(feature, trade)
    stored = rec.get("prompt_hash")
    if not stored:
        return False
    return stored == prompt_hash_for(feature, trade)


# ------------------------------------------------------------------ --record (SB5)
# --record was a no-op when the harness landed (step 6): the api_record
# fixture existed and the bat passed the flag through, but no test read it
# and no code wrote a recording, so the first paid run (2026-12-06)
# re-recorded 0 of 48. The flag is now wired to pytest_sessionfinish: after
# the AI Log dump, record_passing_replies writes one recording per
# (feature, trade) whose test passed, from that test's AI Log rows. Only
# passing tests are recorded - a failed test's reply is not a golden reply.
# The reply is the reader's first call for that test (the shape the seed
# recordings already use: concrete's slab read, not its footer/check calls);
# ai_design takes the design call, calibrate takes FIND plus the PIN calls.
# The reply is the RAW response text (_raw_reply), not the AI Log's
# parsed_json: parsed_json is the reader's NORMALISED output (electrical
# wraps the counts in a "counts" key, fencing renames fence_runs to runs,
# landscaping extracts structure from reasoning text), and replaying it
# fails the reader - the first --record run's 5 autorun re-recordings
# failed dry on exactly this. Calibrate's FIND endpoints are rescaled to
# the recording's canonical 3600 x 2400 image (see _reply_for_recording).
# No API key or customer data is stored: the replies are for the Smith
# fixture, and the AI Log rows carry no key material. In --dry the flag is
# ignored - the replies are fakes, not live answers.


def _recording_for_nodeid(nodeid):
    """(feature, trade) whose reply this test captures, or None. UI-only and
    harness tests capture no reply. The inspector's two zips share one
    recording per trade; calibrate's end_to_end and ai_dimensions share one
    recording per sheet."""
    if "_ui" in nodeid:
        return None
    if "test_key_autorun_trade[" in nodeid:
        return ("autorun", nodeid.split("[", 1)[1].rstrip("]"))
    if "test_key_inspector_trade_zip[" in nodeid:
        return ("inspector", nodeid.split("[", 1)[1].rstrip("]").split("-", 1)[1])
    if "test_key_ai_design_electrical" in nodeid:
        return ("ai_design", "electrical")
    if "test_key_ai_design_plans_fence" in nodeid:
        return ("ai_design", "plans")
    if "test_key_text_reviewer" in nodeid:
        return ("text", "reviewer")
    if "test_key_text_bid_writer" in nodeid:
        return ("text", "bid_writer")
    if "test_key_text_follow_up" in nodeid:
        return ("text", "follow_up")
    if "test_key_calibrate_ai_dimensions[" in nodeid:
        return ("calibrate", nodeid.split("[", 1)[1].rstrip("]"))
    if "test_key_calibrate_end_to_end[" in nodeid:
        return ("calibrate", nodeid.split("[", 1)[1].rstrip("]"))
    if "test_key_photo_fill[" in nodeid:
        return ("photo_fill", nodeid.split("[", 1)[1].rstrip("]"))
    return None


def _ok_rows(rows, nodeid):
    """This test's successful AI Log rows, in call order. ok is 1/0 in the
    DB dump and "1"/"0" when read back from the CSV."""
    return [r for r in rows
            if r.get("test") == nodeid and str(r.get("ok")) == "1"]


def _parsed(row):
    """The row's parsed_json as a dict, or None when it is not a JSON object."""
    try:
        value = json.loads(row.get("parsed_json") or "")
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


def _raw_reply(row):
    """The reply as the reader received it: the JSON object the raw response
    text contains (a dict), else the raw string. The AI Log's parsed_json is
    the reader's NORMALISED output, not what the reader was given -
    electrical wraps the counts in a "counts" key, fencing renames
    fence_runs to runs, landscaping extracts structure from reasoning text -
    so recording parsed_json replays a shape the reader does not accept.
    The model often answers with reasoning followed by the JSON object
    (electrical and landscaping both do), so a whole-text json.loads fails
    and the object is extracted from the first '{' that starts one; a reply
    with no JSON object at all is returned as the raw string (the fake
    replays a string verbatim, so reasoning text replays the way the reader
    parsed it live - but the autorun fake json.dumps a string reply, so a
    string recording only works for the text feature, not for a reader)."""
    text = row.get("response_text") or ""
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        pass
    decoder = json.JSONDecoder()
    start = 0
    while True:
        i = text.find("{", start)
        if i < 0:
            return text
        try:
            value, _end = decoder.raw_decode(text, i)
        except (ValueError, TypeError):
            start = i + 1
            continue
        if isinstance(value, dict):
            return value
        start = i + 1


def _reply_for_recording(feature, trade, rows):
    """(reply, model, pin_replies) for (feature, trade) from its AI Log rows,
    or None when there is no usable reply. reply is the RAW reply (see
    _raw_reply) of the reader's first call for that test - the shape the seed
    recordings already use (concrete's slab read, not its footer/check
    calls); ai_design takes the design call's raw reply; calibrate takes the
    FIND dict with its endpoints rescaled to the recording's canonical
    3600 x 2400 image (the live FIND endpoints are in the prepared image's
    space, and the calibrate fake rescales from 3600 x 2400 - recording them
    unscaled made the dry scale 1.5x too large), and pin_replies are the PIN
    dicts, in order."""
    if not rows:
        return None
    model = rows[0].get("model") or ""
    if feature == "calibrate":
        find = next((r for r in rows
                     if (r.get("purpose") or "").startswith(
                         "Auto-calibrate: find the written dimensions")), None)
        find_reply = _raw_reply(find) if find is not None else None
        if not isinstance(find_reply, dict) or "dimensions" not in find_reply:
            return None
        m = re.search(r"This image is (\d+) x (\d+) pixels", find.get("user_prompt") or "")
        if m:
            iw, ih = int(m.group(1)), int(m.group(2))
            if (iw, ih) != (3600, 2400):
                for d in find_reply.get("dimensions") or []:
                    for key in ("end1", "end2"):
                        end = d.get(key)
                        if isinstance(end, (list, tuple)) and len(end) == 2:
                            d[key] = [end[0] * 3600.0 / iw, end[1] * 2400.0 / ih]
        pins = [_parsed(r) for r in rows
                if (r.get("purpose") or "").startswith("Auto-calibrate: pin down")]
        pins = [p for p in pins if p and "x" in p and "y" in p]
        if not pins:
            return None
        return find_reply, model, pins
    if feature == "ai_design":
        design = next((r for r in rows
                       if (r.get("purpose") or "").startswith("AI design:")
                       and "read the building" not in (r.get("purpose") or "")
                       and "fix" not in (r.get("purpose") or "").lower()), None)
        reply = _raw_reply(design) if design is not None else None
        return (reply, model, []) if reply else None
    if feature == "text":
        reply = rows[0].get("response_text") or ""
        return (reply, model, []) if reply else None
    reply = _raw_reply(rows[0])
    return (reply, model, []) if reply else None


def record_passing_replies(rows, passed_nodeids, run_name, recordings_dir=None):
    """Write one recording per (feature, trade) whose test passed, from that
    test's AI Log rows. rows are the _dump_ai_log dicts; passed_nodeids are
    the nodeids of the tests that passed. When a (feature, trade) has more
    than one passing test, the inspector prefers the Florida zip and
    calibrate prefers ai_dimensions over end_to_end. Fixture metadata that
    does not change (sheet, module_id, endpoints_px_at) is carried over from
    the existing recording. Returns the sorted list of (feature, trade)
    written."""
    if recordings_dir is None:
        recordings_dir = RECORDINGS_DIR
    by_pair = {}
    for nodeid in passed_nodeids:
        pair = _recording_for_nodeid(nodeid)
        if pair is None:
            continue
        if "test_key_inspector_trade_zip[10001-" in nodeid:
            preference = 1
        elif "test_key_calibrate_end_to_end[" in nodeid:
            preference = 1
        else:
            preference = 0
        by_pair.setdefault(pair, []).append((preference, nodeid))
    today = datetime.now(timezone.utc).date().isoformat()
    written = []
    for (feature, trade), candidates in sorted(by_pair.items()):
        candidates.sort()
        nodeid = candidates[0][1]
        got = _reply_for_recording(feature, trade, _ok_rows(rows, nodeid))
        if got is None:
            continue
        reply, model, pins = got
        try:
            old = load_recording(feature, trade)
        except FileNotFoundError:
            old = {}
        env = {
            "feature": feature,
            "trade": trade,
            "date": today,
            "model": model,
            "prompt_hash": prompt_hash_for(feature, trade),
            "source": f"Set B paid run {run_name} ({model}); live reply, re-recorded {today}",
            "reply": reply,
        }
        if old.get("sheet"):
            env["sheet"] = old["sheet"]
        if feature == "calibrate":
            env["pin_prompt_hash"] = prompt_hash_for("calibrate_pin", trade)
            env["pin_replies"] = pins
        if old.get("endpoints_px_at"):
            env["endpoints_px_at"] = old["endpoints_px_at"]
        if old.get("module_id"):
            env["module_id"] = old["module_id"]
        path = Path(recordings_dir) / feature / f"{trade}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(env, indent=2) + "\n", encoding="utf-8")
        written.append((feature, trade))
    return written


# ------------------------------------------------------------------ options

def pytest_addoption(parser):
    # dest= is explicit: without it argparse derives the dest from the flag
    # (--budget -> "budget"), and every getoption("api_key_...") below would
    # raise "no option named ..." (caught live 2026-12-05).
    parser.addoption("--dry", dest="api_key_dry", action="store_true", default=False,
                     help="run the whole path with recorded replies - free, no key, no question")
    parser.addoption("--record", dest="api_key_record", action="store_true", default=False,
                     help="also refresh Set A's recordings from passing replies (§6.4)")
    parser.addoption("--budget", dest="api_key_budget", default="5.00",
                     help="spend cap for the run in dollars (default 5.00, §6.3)")
    parser.addoption("--provider", dest="api_key_provider",
                     choices=["claude_api", "grok_api", "muse_api"], default=None,
                     help="run every AI role on this provider (default: each role's own setting)")
    parser.addoption("--compare", dest="api_key_compare", action="store_true", default=False,
                     help="run the same tests on each provider - expanded by Estimator_api_key_tests.bat "
                          "into one run per provider; a no-op when passed to pytest directly")
    parser.addoption("--feature", dest="api_key_feature", default=None,
                     help="run one feature only: " + ", ".join(sorted(FEATURE_FILES)))
    parser.addoption("--yes", dest="api_key_yes", action="store_true", default=False,
                     help="skip the ask-first question (live mode only)")


def _opt(config, name, default=None):
    """config.getoption that tolerates this conftest loading after option
    parsing: a broad `pytest tests\\estimator` loads it mid-collection, so its
    pytest_addoption never ran there and the options simply do not exist.
    Every getoption in this file goes through here."""
    try:
        return config.getoption(name)
    except ValueError:
        return default


def _budget_dollars(config):
    raw = _opt(config, "api_key_budget", "5.00")
    try:
        dollars = float(raw)
    except (TypeError, ValueError):
        raise pytest.UsageError(f"--budget {raw!r} is not a number of dollars (e.g. --budget 5.00)")
    if not 0 < dollars <= 10_000:
        raise pytest.UsageError(f"--budget {raw!r} must be more than $0 and at most $10000")
    return dollars


def pytest_configure(config):
    _budget_dollars(config)


def _is_api_key_item(item):
    return ("tests" + os.sep + "estimator" + os.sep + "api_key") in str(item.fspath)


def pytest_collection_modifyitems(config, items):
    if os.environ.get(ENV_VAR) != "1":
        # Without the variable the paid tests are not collected at all, so no
        # other run can collect them as failures (and --collect-only shows zero).
        items[:] = [i for i in items if not _is_api_key_item(i)]
        return
    feature = _opt(config, "api_key_feature")
    if feature:
        want = FEATURE_FILES.get(feature)
        if want is None:
            pytest.exit(f"unknown --feature {feature!r} (known: {', '.join(sorted(FEATURE_FILES))})",
                        returncode=2)
        items[:] = [i for i in items
                    if not _is_api_key_item(i) or Path(str(i.fspath)).name == want]


# ------------------------------------------------------------------ key check + ask-first

def _last_run_estimate():
    """(total_usd, calls, run_name, {nodeid: usd}) from the most recent run's
    ai_log.csv, else None (no previous run to estimate from). The current run's
    folder is skipped - it has no AI Log yet at ask time."""
    base = ROOT / "test_logs" / "api_key"
    if not base.is_dir():
        return None
    current = os.environ.get(RUN_DIR_ENV) or ""
    cands = sorted((p for p in base.glob("*/ai_log.csv")
                    if p.is_file() and str(p.parent) != current),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    for csv_path in cands:
        try:
            with csv_path.open(newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        except OSError:
            continue
        if not rows:
            continue
        total, per_test = 0.0, {}
        for row in rows:
            try:
                usd = float(row.get("cost_usd") or 0) or float(row.get("cost_micros") or 0) / 1e6
            except ValueError:
                usd = 0.0
            total += usd
            test = row.get("test") or ""
            per_test[test] = per_test.get(test, 0.0) + usd
        return total, len(rows), csv_path.parent.name, per_test
    return None


def _estimate_for_planned(items, estimate):
    """Estimated cost for the planned tests: what those tests cost last run,
    plus the last run's average per test for any planned test with no last-run
    cost. Falls back to the last run's total when nothing matches."""
    total, _calls, _name, per_test = estimate
    if not per_test:
        return total
    known = sum(per_test.get(item.nodeid, 0.0) for item in items)
    unknown = sum(1 for item in items if item.nodeid not in per_test)
    avg = total / max(len(per_test), 1)
    return known + avg * unknown


def pytest_collection_finish(session):
    items = [i for i in session.items if _is_api_key_item(i)]
    if not items or session.config.option.collectonly:
        return
    config = session.config
    if _opt(config, "api_key_dry", False):
        return  # --dry: no key check, no question, no money
    if _opt(config, "api_key_compare", False) and not _opt(config, "api_key_provider"):
        print("[api_key] --compare is expanded by Estimator_api_key_tests.bat into one run per "
              "provider; this pytest run uses each role's own provider.")
    # Key check FIRST, via providers.ready (recon §1), before asking.
    from estimator.agents import providers
    wanted = _opt(config, "api_key_provider")
    where_keys_go = ("\U0001f511 Agent API Key at the top of AI-Prowler's Small Business tab")
    if wanted:
        ok, why = providers.ready(wanted)
        if not ok:
            pytest.exit(f"No {providers.PROVIDER_LABELS[wanted]} saved ({why}). Set B needs a real "
                        f"key - save one under {where_keys_go}, or run with --dry to check the "
                        "setup for free.", returncode=1)
    else:
        ready = {p: providers.ready(p)[0] for p in providers.API_PROVIDERS}
        if not any(ready.values()):
            pytest.exit("No Agent API key saved (no Claude, Grok or Muse key). Set B needs a real "
                        f"key - save one under {where_keys_go}, or run with --dry to check the "
                        "setup for free.", returncode=1)
    if _opt(config, "api_key_yes", False):
        return
    # Ask-first (§6.3): planned tests + estimated cost from the last run's AI Log.
    dollars = _budget_dollars(config)
    print(f"[api_key] Set B plans {len(items)} test(s)"
          + (f" on {wanted}" if wanted else " (each role's own provider)")
          + f", budget ${dollars:.2f}.")
    estimate = _last_run_estimate()
    if estimate is None:
        print("[api_key] No previous run to estimate from (no test_logs\\api_key\\<run>\\ai_log.csv "
              "yet) - the first run has no AI Log to estimate from.")
        est = None
    else:
        total, calls, run_name, _per_test = estimate
        est = _estimate_for_planned(items, estimate)
        print(f"[api_key] Last run ({run_name}) spent ${total:.2f} on {calls} AI call(s).")
        print(f"[api_key] Estimated cost for this run: about ${est:.2f}.")
    question = (f"Spend about ${est:.2f}? [y/N] " if est is not None
                else f"Spend up to ${dollars:.2f} (the budget cap)? [y/N] ")
    try:
        answer = input(question)
    except (EOFError, OSError):
        # stdin is not a console (pytest is capturing it, or the run is not
        # interactive): never spend without a yes. Run via
        # Estimator_api_key_tests.bat (it passes -s) or add --yes.
        print("[api_key] Could not read an answer from the console, so nothing will be spent. "
              "Run via Estimator_api_key_tests.bat, or pass --yes to skip the question.")
        pytest.exit("Set B run cancelled before spending anything (no answer to the ask-first "
                    "question).", returncode=2)
    if answer.strip().lower() not in ("y", "yes"):
        # A cancelled run must not exit 0: the bat prints PASSED for exit 0,
        # and a run that spent nothing because the person said no is not a pass.
        pytest.exit("Set B run cancelled before spending anything.", returncode=2)


# ------------------------------------------------------------------ budget

class _ApiBudget:
    """The run's spend cap (session-scoped). cents is the cap in cents;
    spent_micros is the session total, summed from each test's agent_usage
    by _api_budget_guard. 1 cent = 10,000 micros (roles.py:90)."""

    def __init__(self, dollars):
        self.dollars = dollars
        self.cents = int(round(dollars * 100))
        self.spent_micros = 0

    @property
    def used_up(self):
        return self.spent_micros >= self.cents * 10_000

    @property
    def spent_dollars(self):
        return self.spent_micros / 1_000_000

    def check(self):
        if self.used_up:
            pytest.skip("budget used up")


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _agent_usage_micros(conn):
    try:
        row = conn.execute("SELECT COALESCE(SUM(cost_micros), 0) FROM agent_usage "
                           "WHERE company_id = ?", (COMPANY_ID,)).fetchone()
        return int(row[0] or 0)
    except Exception:  # noqa: BLE001 - table not there yet in a fresh DB
        return 0


@pytest.fixture(scope="session")
def api_budget(pytestconfig):
    """The run's spend cap: --budget dollars as an _ApiBudget (cents, spent
    total, used_up). The cap itself is applied to each test's sandbox DB by
    _api_budget_guard; this fixture only holds the session total."""
    global _BUDGET
    _BUDGET = _ApiBudget(_budget_dollars(pytestconfig))
    _BUDGET.spent_micros = _SESSION["spent_micros"]
    return _BUDGET


@pytest.fixture
def api_dry(pytestconfig):
    return bool(_opt(pytestconfig, "api_key_dry", False))


@pytest.fixture
def api_record(pytestconfig):
    return bool(_opt(pytestconfig, "api_key_record", False))


@pytest.fixture(scope="session")
def api_provider(pytestconfig):
    """The --provider for this run, or None = each role's own setting. There
    is no global default provider (recon §1); see resolve_role_provider."""
    return _opt(pytestconfig, "api_key_provider")


def resolve_role_provider(conn, role, company_id=COMPANY_ID):
    """One role's provider the way the app resolves it (roles.get_role,
    roles.py:70-74): the agent_roles row, or 'off' with no row. Returns None
    when the role is off or chat_only - no API provider to run."""
    from estimator.agents import providers, roles
    provider = roles.get_role(conn, company_id, role)["provider"]
    return provider if provider in providers.API_PROVIDERS else None


def set_role_providers(conn, provider, roles_to_set=AI_ROLES):
    """Force these roles onto one provider (the off-tests' update_role pattern,
    roles.py:130, confirm=True). Returns the roles set."""
    from estimator.agents import roles
    from estimator.context import personal_context
    ctx = personal_context()
    for role in roles_to_set:
        roles.update_role(conn, ctx, role, {"provider": provider}, confirm=True)
    return list(roles_to_set)


@pytest.fixture(autouse=True)
def _api_budget_guard(api_budget, db, estimator_sandbox, request):
    """Per-test half of the budget (§6.3): the cap goes into this test's
    throwaway DB (agent_budgets is the cap, recon §2), so the app's own
    budget check stops calls inside the test when spent; after the test the
    test's agent_usage spend joins the session total, and the next test skips
    with 'budget used up' instead of failing when the session cap is spent."""
    api_budget.check()
    db.execute("INSERT INTO agent_budgets (company_id, daily_cents, monthly_cents, updated_by, updated_at)"
               " VALUES (?, ?, ?, 'api_key_tests', ?) ON CONFLICT(company_id) DO UPDATE SET"
               " daily_cents = excluded.daily_cents, monthly_cents = excluded.monthly_cents,"
               " updated_by = excluded.updated_by, updated_at = excluded.updated_at",
               (COMPANY_ID, api_budget.cents, api_budget.cents, _now_iso()))
    start = _agent_usage_micros(db)
    _SESSION["dbs"].append((request.node.nodeid, str(Path(estimator_sandbox) / "estimator.db")))
    yield
    spent = max(_agent_usage_micros(db) - start, 0)
    api_budget.spent_micros += spent
    _SESSION["spent_micros"] = api_budget.spent_micros


def _roles_provider_for_run(pytestconfig):
    """Which provider the five AI roles are turned on to for this run (SB4):
    --provider wins; --dry forces claude_api (the recordings' provider);
    live with no --provider uses the first saved Agent API key, in
    API_PROVIDERS order. A fresh sandbox DB has every role Off, and an Off
    role refuses before any provider is called, so leaving the roles as the
    app has them fails every live AI test at the role gate. Returns None
    when no key is saved - the key check in pytest_collection_finish stops
    the run before any test runs, so the roles are never needed then."""
    explicit = _opt(pytestconfig, "api_key_provider")
    if explicit:
        return explicit
    if _opt(pytestconfig, "api_key_dry", False):
        return "claude_api"
    from estimator.agents import providers
    for provider in providers.API_PROVIDERS:
        if providers.ready(provider)[0]:
            return provider
    return None


@pytest.fixture(autouse=True)
def _api_roles_setup(db, pytestconfig):
    """Turn the five AI roles the paid tests use on, to one provider:
    --provider forces that provider; --dry forces claude_api (the
    recordings' provider) so the app lets the fake provider answer; live
    with no --provider uses the first saved key (see
    _roles_provider_for_run). A fresh sandbox DB has every role Off, and an
    Off role refuses before any provider is called."""
    provider = _roles_provider_for_run(pytestconfig)
    if provider:
        set_role_providers(db, provider)


# ------------------------------------------------------------------ sandbox guard + browser

def _check_sandbox(data_dir=None, base_url=None):
    """§3, mirroring human.check_sandbox (tests\\estimator\\human\\human.py:43-61):
    refuse a data folder that is not the throwaway one, and the real app's port."""
    if data_dir is not None:
        data = Path(data_dir)
        if not os.environ.get("ESTIMATOR_DATA_DIR"):
            raise pytest.fail("ESTIMATOR_DATA_DIR isn't set, so the tests would use the real "
                              "Estimator data. Run them with Estimator_api_key_tests.bat.")
        try:
            inside = data.resolve().is_relative_to(REAL_DATA_DIR.resolve())
        except (OSError, ValueError):
            inside = False
        if inside:
            raise pytest.fail(f"The test data folder {data} is inside the real AI-Prowler install "
                              "({REAL_DATA_DIR}). The paid tests only run on a throwaway folder.")
    if base_url is not None:
        from urllib.parse import urlparse
        port = urlparse(base_url).port
        if port is None:
            raise pytest.fail(f"The test web address {base_url} has no port, so it may be the real app.")
        if port == REAL_PORT:
            raise pytest.fail(f"The test web address {base_url} is the real Estimator (port {REAL_PORT}). "
                              "The paid tests start their own copy on a free port.")


@pytest.fixture(autouse=True)
def _api_sandbox_guard(estimator_sandbox):
    _check_sandbox(data_dir=str(estimator_sandbox))


@pytest.fixture
def page(browser, site):
    _check_sandbox(base_url=site)  # never the real app's port 8770
    yield from _harness._watched_page(browser, site, viewport={"width": 1400, "height": 950},
                                      locale="en-US")


@pytest.fixture
def phone(browser, site):
    _check_sandbox(base_url=site)
    yield from _harness._watched_page(browser, site, viewport={"width": 390, "height": 844},
                                      has_touch=True, is_mobile=True, device_scale_factor=2,
                                      locale="en-US")


# ------------------------------------------------------------------ recordings / fake provider

class _RecordedProvider:
    """A providers.set_provider fake (providers.py:35-43) that replays one
    recording's reply. cost() is 0.0, so a dry run spends nothing and the AI
    Log records $0.00 for its calls."""

    def __init__(self, reply, usage, model):
        self.reply = reply
        self.usage = dict(usage)
        self.model = model
        self.calls = []

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return self.model

    def ask(self, provider, system, user, model=""):
        self.calls.append(("ask", provider, system, user, model))
        return self.reply, dict(self.usage)

    def ask_vision(self, provider, system, user, images, model=""):
        self.calls.append(("ask_vision", provider, system, user, len(images), model))
        return self.reply, dict(self.usage)

    def cost(self, model, usage):
        return 0.0


@pytest.fixture
def recorded_reply():
    """Factory: recorded_reply(feature, trade) -> the recording dict from
    tests\\estimator\\human\\recordings\\<feature>\\<trade>.json."""
    return load_recording


@pytest.fixture
def fake_provider_for(request):
    """Factory: fake_provider_for(feature, trade) -> a fake provider
    satisfying the providers.set_provider contract (ask, ask_vision, ready,
    model_for, cost), returning that recording's reply for every call. It is
    installed with providers.set_provider(fake) and restored to None after
    the test, the off-tests' pattern (test_human_inspector_off.py:99-124)."""
    from estimator.agents import providers

    def make(feature, trade):
        rec = load_recording(feature, trade)
        reply = rec.get("reply") or rec.get("response_text") or rec.get("text")
        if isinstance(reply, dict):
            # STRICT JSON readers store the parsed reply object; the provider
            # contract returns text, so replay the serialised JSON.
            reply = json.dumps(reply)
        if not isinstance(reply, str) or not reply:
            raise ValueError(f"recording {recording_path(feature, trade)} has no reply text "
                             "(expected a 'reply' string)")
        usage = rec.get("usage") or {"input": 3000, "output": 200}
        fake = _RecordedProvider(reply, usage, rec.get("model") or "recorded")
        providers.set_provider(fake)
        request.addfinalizer(lambda: providers.set_provider(None))
        return fake

    return make


# ------------------------------------------------------------------ run output: ai_log.csv + summary

_AI_LOG_COLS = ("id", "created_at", "provider", "model", "role", "purpose", "auto_run_id",
                "task_id", "estimate_id", "input_tokens", "output_tokens", "cost_micros",
                "duration_ms", "ok", "error", "system_prompt", "user_prompt", "response_text",
                "parsed_json")


def _run_dir():
    override = os.environ.get(RUN_DIR_ENV) or ""
    if override:
        return Path(override)
    return ROOT / "test_logs" / "api_key" / datetime.now().strftime("%Y%m%d_%H%M%S")


def _dump_ai_log(dbs, out_path):
    """Every AI Log row from every test's sandbox DB, via SQL (no built-in CSV
    export exists - recon §3). Dollars are cost_micros/1e6, not /1e4. Returns
    (rows, total_spent_usd)."""
    rows_out = []
    for nodeid, db_path in dbs:
        path = Path(db_path)
        if not path.is_file():
            continue
        try:
            conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=30)
        except sqlite3.Error:
            continue
        try:
            cur = conn.execute("SELECT " + ",".join(_AI_LOG_COLS) + " FROM ai_log ORDER BY id")
            for row in cur.fetchall():
                entry = dict(zip(_AI_LOG_COLS, row))
                entry["test"] = nodeid
                entry["cost_usd"] = round((entry["cost_micros"] or 0) / 1_000_000, 6)
                rows_out.append(entry)
        except sqlite3.Error:
            pass  # no ai_log table yet - this test made no AI call
        finally:
            conn.close()
    fields = ["test"] + list(_AI_LOG_COLS) + ["cost_usd"]
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows_out)
    return rows_out, sum(r["cost_usd"] for r in rows_out)


def pytest_sessionfinish(session, exitstatus):
    dbs = list(_SESSION["dbs"])
    if not dbs:
        return
    run_dir = _run_dir()
    tr = session.config.pluginmanager.get_plugin("terminalreporter")
    _rows = []
    try:
        run_dir.mkdir(parents=True, exist_ok=True)
        _rows, spent = _dump_ai_log(dbs, run_dir / "ai_log.csv")
    except Exception as exc:  # noqa: BLE001 - a failed dump must never mask the results
        if tr:
            tr.write_line(f"[api_key] could not write ai_log.csv: {exc}")
        spent = 0.0
    # SB5: --record refreshes Set A's recordings from the passing replies.
    # Dry mode is skipped - the replies are fakes, not live answers.
    if _opt(session.config, "api_key_record", False):
        if _opt(session.config, "api_key_dry", False):
            if tr:
                tr.write_line("[api_key] --record ignored in --dry mode (the replies are fakes).")
        else:
            try:
                stats_now = (session.config.pluginmanager.get_plugin(
                    "terminalreporter").stats if tr else {})
                passed_ids = {r.nodeid for r in stats_now.get("passed", [])}
                written = record_passing_replies(_rows, passed_ids, run_dir.name)
                if tr:
                    tr.write_line("[api_key] --record: re-recorded "
                                  + (", ".join(f"{f}/{t}" for f, t in written)
                                     if written else "nothing (no passing reply)"))
            except Exception as exc:  # noqa: BLE001 - recording must never mask the results
                if tr:
                    tr.write_line(f"[api_key] --record failed: {exc}")
    stats = tr.stats if tr else {}
    passed = len(stats.get("passed", []))
    failed = len(stats.get("failed", [])) + len(stats.get("error", []))
    skipped = len(stats.get("skipped", []))
    line = f"{passed} passed, {failed} failed, ${spent:.2f} spent"
    if skipped:
        line += f", {skipped} skipped"
    try:
        (run_dir / "summary.txt").write_text(line + "\n", encoding="utf-8")
    except OSError:
        pass
    if tr:
        tr.write_line(f"[api_key] {line}  (report: {run_dir / 'report.html'}; "
                      f"AI Log: {run_dir / 'ai_log.csv'})")
