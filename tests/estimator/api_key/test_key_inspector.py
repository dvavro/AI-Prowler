"""Set B (spec section 6.1): code review of one priced estimate per trade with a checklist.

19 trades (the 18 auto-run trades with checklists plus garage_doors; painting
has no checklist, so no test for painting), each at two zips: 32168 New Smyrna
Beach FL (the seed recordings) and 10001 New York NY (non-Florida). Both zips
are seeded in zip_cache, so the lookup never touches the network.

Dry mode: the seed recording for the trade is replayed through a local
trade-checked fake (conftest fake_provider_for only accepts string replies;
the inspector recordings store dict replies). Live mode: no fake, the real
key answers, and the same checks apply.

Passes when: every checklist item is answered (pass, flag or missing); every
code_ref is one of the trade list for that trade and state (no invented code
sections); the jurisdiction items say verify or confirm; the stored review
carries the right zip, city and state; and the Florida review names the 2020
NEC.

SB6 (2026-12-06): the review is checked by item ID, not by exact code_ref
string. The first version checked code_ref membership and failed 37 of 38
live reviews; a live check of those replies showed the membership check was
the wrong tool in three ways: the model paraphrases citations ("Local fee
schedule" for the listed "local fee schedule", "IECC R402.2.3" for the listed
"R402.2.3"), so the ref check is a case-insensitive substring match against
the listed ref for that id; the reference list itself tells the model to name
the editions in force for the jurisdiction items (the listed code_ref is
literally "state / local adoption"), so those items are exempt from the ref
check; and "must be verified" does not contain the substring "verify", so the
wording check looks for "verif" or "confirm" and applies only to
jurisdiction_codes - only that item's list note asks for it. A listed ref
with no digits is a placeholder the model fills in (New York "state
contractor licensing", "local fee schedule"), so it matches any non-empty
citation; a citable ref (a section number or statute) must appear in the
model's citation. An item whose id is not listed still fails, as does a
trade item citing a section that is not the listed one for that id. The
revised check passes 35 of the 38 live checklists from the first paid run;
the three that still fail are real findings: flooring 32168
jurisdiction_codes names the editions but says nothing about verifying them,
drywall 10001 has no checklist at all (the app rejected the review), and
framing 10001 adds an "inspections" item (IRC R109, a real section the lists
do not cover) - whether the Inspector may add items beyond the lists is an
open contract decision, not a test bug.

Dry-mode limit, stated plainly: the fake returns the same Florida-flavoured
recording for the New York zip, so the 10001 dry check verifies structure and
the verify wording, not the non-Florida edition text. In live mode the real
answer is checked the same way.

Not asserted: recording currency (see test_key_autorun.py - the stored
prompt hashes match no recomputed template hash).
"""
import json
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "human"))
from human import Walk  # noqa: E402

from estimator.agents import providers, roles
from estimator.context import personal_context
from estimator.estimating import inspection_refs, inspection_review, quick, service
from estimator.modules import get_registry
from e2e_helpers import dismiss_tour  # noqa: E402

CTX = personal_context()
REG = get_registry()
ADDR = "1500 Shadow Pines Dr, New Smyrna Beach, FL 32168"
NOW = "2026-12-05T10:00:00+00:00"
REC = Path(__file__).resolve().parents[1] / "human" / "recordings"

REVIEWABLE = inspection_refs.reviewable_trades()
ZIPS = [
    ("32168", "New Smyrna Beach", "Florida", "FL", "29.0258", "-80.9270", "Volusia County", "12127"),
    ("10001", "New York", "New York", "NY", "40.7484", "-73.9967", "New York County", "36061"),
]


class _TradeFake:
    """Replays one dict recording reply for one trade, and refuses to answer
    for any other trade (the system prompt must name the trade). Same
    five-method contract as the off-tests FakeText; cost is 0.0."""

    def __init__(self, reply, trade, display):
        self.reply, self.trade, self.display = reply, trade, display
        self.calls = []

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        self.calls.append(("ask", provider, system, user, model))
        norm = lambda s: s.lower().replace("_", "").replace(" ", "").rstrip("s")
        assert norm(self.trade) in norm(system) or norm(self.display) in norm(system), (
            f"review asked for the wrong trade (expected {self.trade}): {system[:200]}")
        return json.dumps(self.reply), {"input": 3000, "output": 200}

    def ask_vision(self, *a, **k):
        raise AssertionError("the inspection review must not use vision")

    def cost(self, model, usage):
        return 0.0


def _golden(mid):
    return yaml.safe_load((REG.get(mid).folder / "tests" / "golden.yaml").read_text(encoding="utf-8"))[0]["answers"]


def _cache_zip(db, zip_code, city, state, state_abbr, lat, lng, county, fips):
    db.execute("INSERT OR IGNORE INTO zip_cache (zip_code, city, state, state_abbr, latitude, longitude, county,"
               " county_fips, looked_up_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
               (zip_code, city, state, state_abbr, lat, lng, county, fips, NOW))
    db.commit()


def _estimate(db, name, mids):
    e = service.create_estimate(db, CTX, name, address=ADDR)
    for mid in mids:
        e = quick.answer(db, CTX, e["id"], mid, _golden(mid), service.get_estimate(db, CTX, e["id"])["rev"], REG)
    db.commit()
    return e["id"]


def _norm(s):
    """Lowercase and collapse whitespace, so "Local fee schedule" matches the
    listed "local fee schedule"."""
    return " ".join(str(s).lower().split())


def _listed_refs(mid, state_abbr):
    """{item id: {listed code_refs}} for this trade and state: the trade list
    plus the jurisdiction and permit lists."""
    out = {}
    for items in (inspection_refs.code_requirements(mid, state_abbr),
                  inspection_refs.jurisdiction_requirements(mid),
                  inspection_refs.permit_requirements(mid, state_abbr)):
        for item in items or []:
            if item.get("id"):
                out.setdefault(str(item["id"]), set())
                if item.get("code_ref"):
                    out[str(item["id"])].add(str(item["code_ref"]))
    return out


def _check_review(trade, zip_code, city, state_abbr, row):
    assert row["status"] == "complete", f"{trade} {zip_code}: review status {row['status']}"
    assert row["zip_code"] == zip_code, f"{trade}: stored zip {row['zip_code']}, expected {zip_code}"
    jur = json.loads(row["jurisdiction_json"] or "{}")
    assert jur.get("city") == city, f"{trade} {zip_code}: jurisdiction {jur}"
    assert jur.get("state_abbr") == state_abbr, f"{trade} {zip_code}: jurisdiction {jur}"
    edition = row["nec_edition"] or ""
    if state_abbr == "FL":
        want = "2020" if trade == "electrical" else "8th Edition"
        assert edition == want, f"{trade} {zip_code}: edition {edition}, want {want}"
    else:
        assert edition == "", f"{trade} {zip_code}: edition {edition}, want blank (not in the local table)"
    checklist = json.loads(row["checklist_json"] or "[]")
    assert checklist, f"{trade} {zip_code}: empty checklist"
    # The dry recording is Florida-flavoured for both zips (the seed has one
    # recording per trade), so the non-Florida run is checked against either
    # jurisdiction list; a live run would cite the local list only.
    # SB6: each item is checked by id against the listed ids for the trade
    # (unioned with FL for the dry flavour), and its code_ref must match a
    # listed ref for that id after normalisation - the model cites the
    # listed section and adds context ("IECC R402.2.3" for "R402.2.3"). A
    # listed ref with no digits is a placeholder the model fills in (New
    # York "state contractor licensing"), so it matches any non-empty
    # citation; a listed ref that is empty cannot be matched, so the id
    # check carries those items. Jurisdiction items are exempt from the ref
    # check (the list tells the model to name the editions in force); only
    # jurisdiction_codes must say verify or confirm, because only that
    # item's list note asks for it, and "verified" counts ("verif").
    listed = _listed_refs(trade, state_abbr)
    if state_abbr != "FL":
        for item_id, refs in _listed_refs(trade, "FL").items():
            listed.setdefault(item_id, set()).update(refs)
    for item in checklist:
        assert item.get("status") in ("pass", "flag", "missing"), f"{trade} {zip_code}: unanswered item {item}"
        assert item.get("description"), f"{trade} {zip_code}: item with no description {item}"
        item_id = str(item.get("id") or "")
        assert item_id in listed, f"{trade} {zip_code}: invented checklist item {item_id}"
        if item_id.startswith("jurisdiction"):
            if item_id == "jurisdiction_codes":
                note = (item.get("note") or "").lower()
                assert "verif" in note or "confirm" in note, (
                    f"{trade} {zip_code}: jurisdiction item {item_id} does not say verify: {item}")
            continue
        ref = _norm(str(item.get("code_ref") or ""))
        assert ref, f"{trade} {zip_code}: item {item_id} cites no section"
        want_refs = {_norm(r) for r in listed[item_id] if _norm(r)}
        assert not want_refs or any(
            (not any(ch.isdigit() for ch in w)) or w in ref for w in want_refs), (
            f"{trade} {zip_code}: invented code section {item.get('code_ref')} (item {item_id})")


@pytest.mark.parametrize("trade", REVIEWABLE, ids=REVIEWABLE)
@pytest.mark.parametrize("zip_row", ZIPS, ids=[z[0] for z in ZIPS])
def test_key_inspector_trade_zip(db, api_dry, trade, zip_row):
    zip_code, city, state, state_abbr, lat, lng, county, fips = zip_row
    _cache_zip(db, zip_code, city, state, state_abbr, lat, lng, county, fips)
    eid = _estimate(db, f"Key inspector - {trade} - {zip_code}", [trade])
    fake = None
    if api_dry:
        rec = json.loads((REC / "inspector" / f"{trade}.json").read_text(encoding="utf-8"))
        fake = _TradeFake(rec["reply"], trade, REG.get(trade).name)
        providers.set_provider(fake)
        roles.update_role(db, CTX, "inspector", {"provider": "claude_api"}, confirm=True)
        db.commit()
    try:
        out = inspection_review.run_review(db, CTX, eid, zip_code=zip_code, module_id=trade)
    finally:
        providers.set_provider(None)
    db.rollback()
    assert len(out["reviews"]) == 1, f"{trade} {zip_code}: {len(out['reviews'])} reviews, expected 1"
    if api_dry:
        assert len(fake.calls) == 1, f"{trade} {zip_code}: {len(fake.calls)} AI calls, expected 1"
    row = db.execute("SELECT * FROM inspection_reviews WHERE estimate_id = ? AND module_id = ?",
                     (eid, trade)).fetchone()
    assert row is not None, f"{trade} {zip_code}: no stored review"
    _check_review(trade, zip_code, city, state_abbr, dict(row))


def test_key_inspector_ui_electrical(db, page, api_dry):
    """The same review through the web app: press Run inspection review, the
    checklist draws. The browser path is covered once (electrical); the 38
    in-process tests above cover every trade and zip."""
    _cache_zip(db, *ZIPS[0])
    eid = _estimate(db, "Key inspector - electrical UI", ["electrical"])
    fake = None
    if api_dry:
        rec = json.loads((REC / "inspector" / "electrical.json").read_text(encoding="utf-8"))
        fake = _TradeFake(rec["reply"], "electrical", REG.get("electrical").name)
        providers.set_provider(fake)
        roles.update_role(db, CTX, "inspector", {"provider": "claude_api"}, confirm=True)
        db.commit()
    try:
        w = Walk(page, "inspector", "Inspector (recorded reply)", "feature", "on")
        w.goto(f"#/estimates/{eid}", "#inspection-run-electrical", "open the estimate")
        assert page.locator("#inspector-off-hint").count() == 0
        assert not page.is_disabled("#inspection-run-electrical")
        w.click("#inspection-run-electrical", "#inspection-checklist-electrical", "run the review", "electrical")
        if api_dry:
            assert len(fake.calls) == 1, f"{len(fake.calls)} AI calls, expected 1"
        card = page.inner_text("#inspection-checklist-electrical")
        for word in ("AFCI", "GFCI"):
            assert word in card, f"checklist card does not name {word}: {card[:400]}"
        w.reached("the checklist draws for the recorded review")
    finally:
        providers.set_provider(None)


def _seed_row(trade="electrical", zip_code="32168", city="New Smyrna Beach", state_abbr="FL"):
    """A _check_review row built from the seed recording's own checklist, so
    the SB6 locking tests exercise the real item shapes."""
    rec = json.loads((REC / "inspector" / f"{trade}.json").read_text(encoding="utf-8"))
    return {
        "status": "complete",
        "zip_code": zip_code,
        "jurisdiction_json": json.dumps({"city": city, "state_abbr": state_abbr}),
        "nec_edition": ("2020" if trade == "electrical" else "8th Edition") if state_abbr == "FL" else "",
        "checklist_json": json.dumps(rec["reply"]["checklist"]),
    }


def test_sb6_jurisdiction_item_may_name_the_edition():
    """SB6: a jurisdiction item citing a named edition ("FBC 8th Edition
    (2023)") with a verify note passes - the first paid run's 37 failures
    were real answers, not invented sections."""
    row = _seed_row()
    checklist = json.loads(row["checklist_json"])
    for item in checklist:
        if str(item.get("id") or "").startswith("jurisdiction"):
            item["code_ref"] = "FBC 8th Edition (2023); F.S. 553.73"
            item["note"] = "Verify the edition in force with the building department."
    row["checklist_json"] = json.dumps(checklist)
    _check_review("electrical", "32168", "New Smyrna Beach", "FL", row)


def test_sb6_invented_trade_section_still_fails():
    """SB6: the exemption is jurisdiction-only - a trade item citing a
    section that is not in any list still fails."""
    row = _seed_row()
    checklist = json.loads(row["checklist_json"])
    for item in checklist:
        if not str(item.get("id") or "").startswith("jurisdiction"):
            item["code_ref"] = "FAKE 999.9"
            break
    row["checklist_json"] = json.dumps(checklist)
    with pytest.raises(AssertionError, match="invented code section"):
        _check_review("electrical", "32168", "New Smyrna Beach", "FL", row)


def test_sb6_unlisted_jurisdiction_id_still_fails():
    """SB6: a jurisdiction-flavoured item whose id is not in the trade's
    jurisdiction list still fails."""
    row = _seed_row()
    checklist = json.loads(row["checklist_json"])
    checklist.append({"id": "jurisdiction_made_up", "description": "A made-up item",
                      "code_ref": "FBC 8th Edition (2023)", "status": "pass",
                      "note": "Verify with the building department."})
    row["checklist_json"] = json.dumps(checklist)
    with pytest.raises(AssertionError, match="invented checklist item"):
        _check_review("electrical", "32168", "New Smyrna Beach", "FL", row)


def test_sb6_ref_match_is_case_insensitive():
    """SB6: "Local fee schedule" matches the listed "local fee schedule" -
    29 of the 38 live reviews failed on this capitalisation alone."""
    row = _seed_row()
    checklist = json.loads(row["checklist_json"])
    for item in checklist:
        if str(item.get("id")) == "permit_fee":
            item["code_ref"] = "Local fee schedule"
    row["checklist_json"] = json.dumps(checklist)
    _check_review("electrical", "32168", "New Smyrna Beach", "FL", row)


def test_sb6_ref_may_add_context():
    """SB6: "IECC R402.2.3" cites the listed "R402.2.3" with the code book
    named - the live insulation reviews answered this way."""
    row = _seed_row(trade="insulation")
    checklist = json.loads(row["checklist_json"])
    for item in checklist:
        if str(item.get("id")) == "eave_baffle":
            item["code_ref"] = "IECC R402.2.3"
    row["checklist_json"] = json.dumps(checklist)
    _check_review("insulation", "32168", "New Smyrna Beach", "FL", row)


def test_sb6_verified_counts_as_verify():
    """SB6: a jurisdiction_codes note saying "must be verified with the AHJ"
    passes - "verified" does not contain the substring "verify"."""
    row = _seed_row()
    checklist = json.loads(row["checklist_json"])
    for item in checklist:
        if str(item.get("id")) == "jurisdiction_codes":
            item["note"] = "The editions in force must be verified with the AHJ."
    row["checklist_json"] = json.dumps(checklist)
    _check_review("electrical", "32168", "New Smyrna Beach", "FL", row)


def test_sb6_other_jurisdiction_items_need_no_verify_wording():
    """SB6: only jurisdiction_codes must say verify - the design-loads item
    carries no such instruction in the list, so a plain factual note passes."""
    row = _seed_row(trade="framing")
    checklist = json.loads(row["checklist_json"])
    for item in checklist:
        if str(item.get("id")) == "jurisdiction_design_loads":
            item["note"] = "Typical values for coastal Volusia County."
    row["checklist_json"] = json.dumps(checklist)
    _check_review("framing", "32168", "New Smyrna Beach", "FL", row)


def test_sb6_unlisted_item_id_still_fails():
    """SB6: an item whose id is in no list fails, even with a plausible
    code_ref - the id check is what catches invented items now."""
    row = _seed_row()
    checklist = json.loads(row["checklist_json"])
    checklist.append({"id": "made_up_item", "description": "A made-up item",
                      "code_ref": "NEC 210.12", "status": "pass",
                      "note": "Verify with the building department."})
    row["checklist_json"] = json.dumps(checklist)
    with pytest.raises(AssertionError, match="invented checklist item"):
        _check_review("electrical", "32168", "New Smyrna Beach", "FL", row)


def test_sb6_placeholder_ref_matches_any_citation():
    """SB6: the New York permit_contractor ref is the placeholder "state
    contractor licensing", so the model's own wording ("State/city
    contractor licensing") passes - 8 of the 38 live reviews failed on
    this before the placeholder rule."""
    row = _seed_row(trade="electrical", zip_code="10001", city="New York", state_abbr="NY")
    checklist = json.loads(row["checklist_json"])
    for item in checklist:
        if str(item.get("id")) == "permit_contractor":
            item["code_ref"] = "State/city contractor licensing"
    row["checklist_json"] = json.dumps(checklist)
    _check_review("electrical", "10001", "New York", "NY", row)
