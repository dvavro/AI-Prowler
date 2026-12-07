"""A1/A3 (2026-12-05, human-style step 5): the company's own assemblies are offered where a person starts a job.

* company_assemblies.matching: a request's words against each assembly's name (2) and description (1);
* the Director's Start preview lists them (assembly_offers) and says so; intake with assembly_key starts a project
  and routes to its estimate with that assembly open (no trade question added to the project);
* a job's status lists the ones that fit until one is added.
"""
import pytest

from estimator.context import personal_context
from estimator.director import engine as director
from estimator.errors import NotFound
from estimator.estimating import company_assemblies as ca
from estimator.estimating import service

CTX = personal_context()


@pytest.fixture
def pads(db):
    ca.save(db, CTX, from_starter="cc_ac_pad", confirm=True)          # "Concrete pad for an AC unit"
    ca.save(db, CTX, from_starter="fl_bath_lvp", confirm=True)        # "Bathroom floor, LVP"
    db.commit()


@pytest.mark.parametrize("request_text, want", [
    ("pour an AC pad for the new condenser", ["cc_ac_pad"]),
    ("AC pads x2", ["cc_ac_pad"]),
    ("new LVP in the hall bathroom floor", ["fl_bath_lvp"]),
    ("pour a concrete driveway", []),                                  # one name word only: the trade, not the pad
    ("wash the house", []),
])
def test_matching(db, pads, request_text, want):
    assert [a["key"] for a in ca.matching(db, CTX, request_text)] == want


def test_start_preview_offers_the_assembly(db, pads):
    p = director.intake(db, CTX, "pour an AC pad", preview=True)
    assert [a["key"] for a in p["assembly_offers"]] == ["cc_ac_pad"]
    assert "own assembly for this: Concrete pad for an AC unit" in p["say"]


def test_start_with_the_assembly_opens_it_on_a_new_project(db, pads):
    out = director.intake(db, CTX, "pour an AC pad", customer={"name": "Lopez"}, assembly_key="cc_ac_pad")
    eid = out["estimate"]["id"]
    assert out["route"] == f"#/estimates/{eid}?assembly=cc_ac_pad"
    assert "Concrete pad for an AC unit assembly open" in out["say"]
    assert "_trade" not in out["job"]["answers"]                       # the assembly is the scope, not Concrete's questions


def test_start_with_an_unknown_assembly_is_refused(db, pads):
    with pytest.raises(NotFound):
        director.intake(db, CTX, "pour an AC pad", assembly_key="no_such_assembly")


def test_a_job_offers_the_assembly_until_it_is_added(db, pads):
    out = director.intake(db, CTX, "pour an AC pad", assembly_key="cc_ac_pad")
    jid, eid = out["job"]["id"], out["estimate"]["id"]
    offers = director.status(db, CTX, jid)["assembly_offers"]
    assert [(a["key"], a["added"]) for a in offers] == [("cc_ac_pad", False)]
    assert offers[0]["route"] == f"#/estimates/{eid}?assembly=cc_ac_pad"
    rev = service.get_estimate(db, CTX, eid)["rev"]
    ca.apply(db, CTX, eid, rev, "cc_ac_pad", confirm=True)
    db.commit()
    assert [(a["key"], a["added"]) for a in director.status(db, CTX, jid)["assembly_offers"]] == [("cc_ac_pad", True)]


def test_the_pages_offer_assemblies():
    from estimator.api import router
    app = (router.WEB_DIR / "app.js").read_text(encoding="utf-8")
    est = (router.WEB_DIR / "estimates.js").read_text(encoding="utf-8")
    for needle in ('id: "add-assembly-link"', '"?assembly=1"', 'label: "Your assemblies"', "function quickAssembly",
                   "function askAssembly", "assembly_key: st.assembly", 'id: "job-assembly-offers"',
                   # A2: the form editor (the text stays, under Advanced)
                   "async function assemblyForm", 'id: "asm-inputs-edit"', 'id: "asm-lines-edit"', '"data-insert"',
                   'id: "asm-advanced"',
                   # a live update never redraws a page the person moved on to, or one asking them a question
                   "if (location.hash !== scheduledOn) return;", 'if ($("main").querySelector(".confirm")) return;'):
        assert needle in app, needle
    assert 'q.get("assembly")' in est and "companyAssemblyForm(d, " in est
