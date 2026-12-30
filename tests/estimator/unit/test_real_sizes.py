"""The size people read is the real one; dirt, height and material only change the price (2026-12-29, the owner: "Why do you not only show the real
Square feet, where does the 12,161 come from?" - 10,575 x 1.15 for normal dirt)."""
import re
from pathlib import Path

import pytest

from estimator.agents import queue
from estimator.bids import service as bids
from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.modules import get_registry
from estimator.runner import runner

CTX = personal_context()


def priced(db, module, answers):
    e = service.create_estimate(db, CTX, "Job")
    e = service.add_trade(db, CTX, e["id"], module, e["rev"])
    quick.answer(db, CTX, e["id"], module, answers, e["rev"])
    return service.get_estimate(db, CTX, e["id"])


def test_the_owners_sidewalks(db):
    est = priced(db, "pressure_washing", {"driveway_sqft": 10575, "condition": "normal"})
    ln = est["sections"][0]["lines"][0]
    assert ln["quantity"] == "12161.25" and service.shown(ln) == ("10,575", "sq ft")                  # the price is what it was
    assert runner.project_status(db, CTX, est["id"])["trades"][0]["headline"] == ["Driveway / flatwork wash: 10,575 sq ft"]
    said = queue._estimate_pack(db, CTX, est["id"], get_registry())["sections"][0]["lines"][0]
    assert (said["quantity"], said["unit"], said["priced_as"]) == ("10,575", "sq ft", "12161.25 sqft")
    db.execute("UPDATE estimates SET status = 'approved' WHERE id = ?", (est["id"],))
    b = bids.generate(db, CTX, est["id"])
    html, text = Path(b["html_path"]).read_text(encoding="utf-8"), bids.preview(db, CTX, b["id"])["text"]
    for out in (html, text):
        assert "10,575 sq ft" in out and "12161" not in out and "12,161" not in out


def test_every_pressure_washing_line(db):
    every = {"driveway_sqft": 600, "deck_sqft": 200, "roof_sqft": 1800, "roof_type": "tile", "fence_lf": 1, "fence_type": "vinyl", "gutters_lf": 150,
             "stories": 2, "condition": "heavy", "seal_driveway": True}
    got = {ln["calc"]["rule"]: " ".join(service.shown(ln)) for ln in priced(db, "pressure_washing", {**every, "house_size": "medium"})["sections"][0]["lines"]}
    assert got == {"driveway": "600 sq ft", "house_medium": "1 home", "deck": "200 sq ft", "roof": "1,800 sq ft", "fence": "1 ft", "gutters": "150 ft",
                   "sealer": "600 sq ft"}
    est = priced(db, "pressure_washing", {"house_siding_sqft": 2400.5, "stories": 3})
    assert " ".join(service.shown(est["sections"][0]["lines"][0])) == "2,400.5 sq ft"


def test_a_rush_job_doesnt_say_more_hours(db):
    est = priced(db, "generic_service", {"hours": 4, "crew_size": 2, "urgency": "same_day"})
    ln = next(x for x in est["sections"][0]["lines"] if x["calc"]["rule"] == "labor")
    assert float(ln["quantity"]) == 12 and service.shown(ln) == ("8", "hours")


def test_a_line_changed_by_hand(db):
    from estimator.estimating import assemblies
    est = priced(db, "pressure_washing", {"driveway_sqft": 1000})
    ln = est["sections"][0]["lines"][0]
    assemblies.update_line_item(db, CTX, est["id"], est["rev"], ln["id"], unit_cost_cents=20, reason="my price", confirm=True)
    ln = service.get_estimate(db, CTX, est["id"])["sections"][0]["lines"][0]
    assert service.shown(ln) == ("1,000", "sq ft")                                                    # the size is still the size
    assemblies.update_line_item(db, CTX, est["id"], service.get_estimate(db, CTX, est["id"])["rev"], ln["id"], quantity="1300", reason="more", confirm=True)
    assert service.shown(service.get_estimate(db, CTX, est["id"])["sections"][0]["lines"][0])[0] == "1300"      # typed in: what they typed


@pytest.mark.parametrize("mod", [m for m in get_registry().modules.values() if m.category == "service"], ids=lambda m: m.id)
def test_no_service_prices_by_a_factor_without_showing_the_real_count(mod):
    """A line multiplied by a choice (how dirty, how big...) has to say what's really there. house_cleaning's is a time worked out from the home."""
    factors = {q.id for q in mod.questions if q.type == "choice"} | {"stories"}
    factors -= {"exact_unit", "visits"}                        # square feet or acres, and how often: real counts, not a mark-up
    def names_in(formula):
        return set(re.findall(r"[a-z_][a-z0-9_]*", str(formula))) & {q.id for q in mod.questions}
    for ln in mod.lines:
        used = names_in(ln.quantity) & factors
        if used and len(names_in(ln.quantity)) > 1 and ln.show is None and ln.unit not in ("hr", "lb"):
            pytest.fail(f"{mod.id}: {ln.id} prices by {ln.quantity} and shows that number; give it show and show_unit")
