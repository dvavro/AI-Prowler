"""Small Business tab -> CRM: Licenses, insurance & bonds + Can we bid? (2026-12-16, David). The plain functions,
then the real section in a Tk window: add / edit / retire, and the bid list re-ranking as credentials change."""

import datetime

import pytest

import crm_bids
import crm_gui_credentials as gc
from compliance import geo

TODAY = datetime.date.today()


def day(n):
    return (TODAY + datetime.timedelta(days=n)).isoformat()


ZIPS = {"32168": (29.02, -80.93), "32720": (29.03, -81.30)}


def fake_fetch(url, headers=None):
    if "zippopotam" in url:
        z = url.rsplit("/", 1)[-1]
        if z in ZIPS:
            lat, lon = ZIPS[z]
            return {"places": [{"latitude": str(lat), "longitude": str(lon), "state abbreviation": "FL",
                                "state": "FL", "place name": "x"}]}
        return {}
    if "coordinates" in url:
        return {"result": {"geographies": {"States": [{"STUSAB": "FL", "STATE": "12", "NAME": "FL"}],
                                           "Counties": [{"GEOID": "12127", "NAME": "Volusia County"}]}}}
    return None


@pytest.fixture
def db(db_path, monkeypatch):
    monkeypatch.setattr(geo, "FETCH", fake_fetch)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    crm_bids.save_settings(db_path, home_zip="32168", radius_miles="50", trades="window cleaning")
    return db_path


def _bid(db, ref="B-1", reqs=None):
    reqs = reqs if reqs is not None else [
        {"item": "General liability insurance $2,000,000", "kind": "insurance", "amount": "$2,000,000"},
        {"item": "Performance bond $50,000", "kind": "bond", "amount": "$50,000"}]
    return crm_bids.save_bid(db, None, {"title": "Ocean Center window cleaning", "external_ref": ref,
                                        "agency": "Volusia County", "due_at": day(20), "site_zip": "32720",
                                        "scope": "window cleaning", "requirements": reqs})["bid_id"]


# -- plain functions -----------------------------------------------------------------------------------

def test_expiry_and_rows():
    t = datetime.date(2026, 12, 16)
    assert gc.expiry_status("2026-12-01", t).startswith("EXPIRED")
    assert gc.expiry_status("2026-12-26", t) == "expires in 10 days"
    assert gc.expiry_status("2027-06-01", t) == "" and gc.expiry_status("", t) == ""
    r = gc.credential_row({"kind": "insurance", "name": "General liability", "number": "GL-9", "limit_each": 1e6,
                           "limit_total": 2e6, "expires_on": "2027-06-01"}, t)
    assert r == ("Insurance", "General liability", "GL-9", "$1,000,000 / $2,000,000", "2027-06-01", "")


def test_form_to_fields_checks_input():
    f = gc.form_to_fields({"kind": "Insurance", "name": " General liability ", "limit_each": "1M",
                           "limit_total": "2,000,000", "expires_on": "2027-03-31", "print_on_bids": True})
    assert f["kind"] == "insurance" and f["name"] == "General liability"
    assert f["limit_each"] == 1_000_000 and f["limit_total"] == 2_000_000 and f["expires_on"] == "2027-03-31"
    lic = gc.form_to_fields({"kind": "License", "name": "Roofing", "holder_role": "Owner - qualifies the company",
                             "license_level": "State certified", "valid_area": "12, 12127"})
    assert lic["holder_role"] == "owner_qualifier" and lic["license_level"] == "state_certified"
    assert lic["valid_area"] == ["12", "12127"]
    for bad, words in (({"kind": "", "name": "x"}, "Pick what it is"), ({"kind": "Bond", "name": ""}, "Give it a name"),
                       ({"kind": "Bond", "name": "x", "limit_each": "lots"}, "give an amount"),
                       ({"kind": "Bond", "name": "x", "expires_on": "3/31/27"}, "YYYY-MM-DD")):
        with pytest.raises(ValueError, match=words):
            gc.form_to_fields(bad)
    back = gc.credential_to_form({"kind": "license", "name": "Roofing", "holder_role": "owner_qualifier",
                                  "valid_area": ["12"], "limit_each": None, "print_on_bids": True})
    assert back["kind"] == "License" and back["holder_role"] == "Owner - qualifies the company"
    assert back["valid_area"] == "12" and back["print_on_bids"] is True


def test_save_rechecks_bids(db):
    bid = _bid(db)
    assert crm_bids.verdict(crm_bids.get_bid(db, bid)) == "missing"
    text = gc.save_credential(db, {"kind": "Insurance", "name": "General liability", "limit_each": "2M"})
    assert text.startswith("Added General liability.") and "Re-checked 1 bid" in text
    gc.save_credential(db, {"kind": "Bond", "name": "Bonding capacity", "limit_each": "100000"})
    b = crm_bids.get_bid(db, bid)
    assert [q["met"] for q in b["requirements"]] == ["yes", "yes"] and crm_bids.verdict(b) == "ready"
    c = next(x for x in gc.load_credentials(db) if x["kind"] == "bond")
    assert "Retired" in gc.retire(db, c["credential_id"])
    assert crm_bids.get_bid(db, bid)["requirements"][1]["met"] == "no"


def test_crm_app_bids_page_says_can_we_bid(db):
    """2026-12-17 (David): "Can we bid?" lives on the CRM app's Public bids page - counted over the bids that list shows."""
    import crm_pwa_bids
    crm_bids.save_settings(db, min_fit="0")                               # list every bid in the area
    b1 = _bid(db, "B-1")
    b2 = _bid(db, "B-2", reqs=[{"item": "General liability insurance $500,000", "kind": "insurance", "amount": "$500,000"}])
    out = crm_pwa_bids.bids(db)
    rd = out["readiness"]
    assert rd["count"] == 2 and rd["totals"]["missing"] == 2 and rd["credentials"] == 0
    assert rd["gaps"][0].startswith("Insurance - 2 bids need more") and "Small Business tab → CRM" in rd["where"]
    assert {c["bid_id"]: c["verdict"] for c in out["bids"]} == {b1: "missing", b2: "missing"}
    gc.save_credential(db, {"kind": "Insurance", "name": "General liability", "limit_each": "1M"})
    out = crm_pwa_bids.bids(db)
    assert {c["bid_id"]: c["verdict"] for c in out["bids"]} == {b1: "missing", b2: "ready"}
    assert out["readiness"]["totals"]["ready"] == 1 and "you have $1,000,000" in out["readiness"]["gaps"][-1]


# -- the real section ----------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def tk_root():
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError as e:
        pytest.skip(f"no display: {e}")
    root.withdraw()
    yield root
    root.destroy()


class _App:
    def __init__(self, root):
        self.root = root


def test_section_add_edit_retire(db, tk_root, monkeypatch):
    import tkinter as tk
    from tkinter import messagebox
    bid = _bid(db)
    win = tk.Toplevel(tk_root)
    try:
        s = gc.build_section(_App(tk_root), win, db)
        assert s["frame"].cget("text").startswith("🤝 CRM — Licenses, insurance & bonds")
        assert "bids_tree" not in s and "summary" not in s                 # settings only: Can we bid? is in the app
        assert s["tree"].get_children() == ("empty",)

        s["open_form"]()                                                  # add: a bad amount keeps the window
        v = s["form_vars"]
        v["kind"].set("Insurance")
        v["name"].set("General liability")
        v["limit_each"].set("lots")
        assert s["form_save"]() is False and "give an amount" in s["form_error"].get()
        v["limit_each"].set("1,000,000")
        v["expires_on"].set(day(10))
        assert s["form_save"]() is True and "Added General liability" in s["message"].get()
        (iid,) = s["tree"].get_children()
        vals = s["tree"].item(iid)["values"]
        assert vals[1] == "General liability" and vals[5] == "expires in 10 days"
        assert "soon" in s["tree"].item(iid)["tags"]
        assert crm_bids.get_bid(db, bid)["requirements"][0]["met"] == "no"   # still short of the $2M asked

        s["tree"].selection_set(iid)                                      # edit: raise the limit
        s["edit"]()
        assert s["form_vars"]["limit_each"].get() == "1,000,000"
        s["form_vars"]["limit_each"].set("2,000,000")
        assert s["form_save"]() is True
        assert crm_bids.get_bid(db, bid)["requirements"][0]["met"] == "yes"  # re-checked on save

        s["tree"].selection_set(s["tree"].get_children()[0])              # retire
        monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: True)
        s["retire"]()
        assert s["tree"].get_children() == ("empty",) and "Retired" in s["message"].get()
        s["recheck"]()
        assert "Re-checked 1 bid" in s["message"].get()
    finally:
        win.destroy()
