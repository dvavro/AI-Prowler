"""Help and tours (human-style test plan §5.3, 2026-12-05): every tour step points at a control the app really draws.

A tour step whose control isn't on the screen is skipped silently (tour.js), so a control renamed or removed in a
later sprint quietly shortens the tour. This finds every `#id` a step names and checks some screen script draws an
element with that id (or that id's prefix, for ids built as "prefix-" + something).
"""
import re

from estimator.api import router

WEB = router.WEB_DIR


def _sources() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(WEB.glob("*.js"))) + \
        (WEB / "index.html").read_text(encoding="utf-8")


def _tour_selectors():
    js = (WEB / "tour.js").read_text(encoding="utf-8")
    return re.findall(r'\bsel:\s*"((?:[^"\\]|\\.)*)"', js)


def _drawn(src: str, ident: str) -> bool:
    if re.search(r'id:\s*"' + re.escape(ident) + r'"', src) or f'id="{ident}"' in src:
        return True
    # ids made from a prefix: id: "use-" + sec.module_id, "bp-tab-" + k ...
    for cut in range(len(ident) - 1, 2, -1):
        if ident[cut - 1] in "-_" and re.search(r'"' + re.escape(ident[:cut]) + r'"\s*\+', src):
            return True
    return False


def test_walk_fixes_stay_in_place():
    """H1, H2, C1, Mo1 (human-style test plan §12, 2026-12-05)."""
    tour = (WEB / "tour.js").read_text(encoding="utf-8")
    app = (WEB / "app.js").read_text(encoding="utf-8")
    mobile = (WEB / "mobile.js").read_text(encoding="utf-8")
    # H1: only the steps whose control is on the screen are numbered
    assert "def.steps.filter(s => s.go || !s.sel || document.querySelector(s.sel))" in tour
    # H2: Company assemblies has a walkthrough
    assert '{ id: "assemblies", title: "Company assemblies"' in tour and 'assemblies: "assemblies" }' in tour
    # C1: presence's first beat waits for the sheet page instead of stopping the timer for good
    assert 'if (!line) { setTimeout(beat, 300); return; }' in app and "setTimeout(beat, 300);" in app
    # Mo1: the phone approves the sure ones in one step
    assert 'id: "mrev-approve-sure"' in mobile and ">= 0.8" in mobile


def test_every_tour_step_names_a_real_control():
    src = _sources()
    sels = _tour_selectors()
    assert len(sels) > 40
    missing = []
    for sel in sels:
        for ident in re.findall(r"#([A-Za-z][\w-]*)", sel.replace('\\"', '"')):
            if not _drawn(src, ident):
                missing.append((sel, ident))
    assert not missing, missing
