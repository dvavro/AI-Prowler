"""I2 (2026-12-05, human walk of the "off switches"): every "it's off - turn it on" message names the one place the
switch really is - AI-Prowler's 🏗 Estimator tab → 🤖 AI agents and budget (on the desktop). Before, the messages said
"🤖 AI agents (Setup)", "🤖 AI agents (Estimator tab)" or just "🤖 AI agents" - and the web app has a screen called
🤖 AI agents that can't switch anything on, so people were sent to the wrong place.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3] / "estimator"
WHERE = "Estimator tab → 🤖 AI agents and budget"
# a "turn ... on in 🤖 AI agents" that isn't the full desktop path
WRONG = re.compile(r"(Setup|Estimator tab)\)|on in 🤖 AI agents|🤖 AI agents \((Setup|Estimator tab)\)")


def _sources():
    for p in list(ROOT.rglob("*.py")) + list((ROOT / "ui" / "web").glob("*.js")):
        if ".bak" not in p.name and "__pycache__" not in p.parts:
            yield p


def test_every_off_message_names_the_desktop_switch():
    bad = []
    for p in _sources():
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            s = line.strip()
            if s.startswith(("#", "//", '"""')):
                continue
            if WRONG.search(line) and "turn" in line.lower():
                bad.append(f"{p.name}:{n}: {s[:120]}")
    assert not bad, "\n".join(bad)


def test_every_trades_auto_run_off_message_says_where():
    """The running strings, not the source lines - a message split over two lines can't slip by."""
    from estimator.api.autorun_api import STRATEGIES
    bad = [mid for mid, s in STRATEGIES.items() if WHERE not in s["llm_off"]]
    assert not bad, bad
    assert len(STRATEGIES) >= 19


def test_the_messages_that_were_fixed_say_where():
    web = ROOT / "ui" / "web"
    for path, needle in [(web / "estimates.js", "The Inspector is off — turn it on in AI-Prowler's 🏗 " + WHERE),
                         (web / "estimates.js", "inspector-off-hint"),
                         (web / "review.js", "AI measuring is off — turn it on in AI-Prowler's 🏗 " + WHERE),
                         (ROOT / "design" / "runs.py", WHERE.split(" and ")[0]),
                         (ROOT / "estimating" / "inspection_review.py", "🏗 Estimator tab → 🤖 AI agents"),
                         (ROOT / "estimating" / "photo_fill.py", "🏗 Estimator tab → 🤖 AI agents and"),
                         (ROOT / "api" / "autorun_api.py", "🏗 " + WHERE),
                         # Au1: an AI-off auto-run is a plain note, not a red "failed"
                         (web / "review.js", "AI measuring is off, so nothing was measured"),
                         # T1: the drawing box says the AI is off before a picture is picked
                         (web / "job_pictures.js", 'id: "quick-drawing-off"'),
                         (ROOT / "api" / "router.py", 'out["ai_off"]')]:
        assert needle in path.read_text(encoding="utf-8"), (path.name, needle)
