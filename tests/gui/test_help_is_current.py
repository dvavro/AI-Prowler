"""Help > Quick Start, Help > About and the user guide speak of this version (2026-12-30: Quick Start had no Lexi, Estimator or CRM and
"99 tools"; the guide ended with "Version 9.1.0")."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APPS = ("Lexi", "Estimator", "CRM", "Service Desk")


def test_quick_start(gui):
    import rag_gui
    t = gui.app.get_quick_start_content()
    assert f"Version {rag_gui.APP_VERSION}" in t and all(a in t for a in APPS)
    assert "Add a service" in t and "Set up AI-Prowler" in t and "Windows 11" in t
    assert not re.search(r"\b\d+ (personal-mode )?(MCP )?tools\b", t) and "Windows 10" not in t


def test_about(gui):
    t = "\n".join(x for _k, x in gui.app.get_about_content())
    assert all(a in t for a in APPS)


def test_the_guide_says_one_version():
    t = (ROOT / "COMPLETE_USER_GUIDE.md").read_text(encoding="utf-8")
    assert f"## Version {(ROOT / 'VERSION').read_text().strip()} " in t[:200]
    assert not re.search(r"^\*Version \d", t, re.M), "the version is at the top only, where release.py changes it"
    first = t.split("### Key Capabilities", 1)[1].split("###", 1)[0]
    assert all(a in first for a in APPS)


def test_the_readme_asks_for_windows_11():
    t = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Windows 11" in t and not re.search(r"Windows 10|10/11", t)
