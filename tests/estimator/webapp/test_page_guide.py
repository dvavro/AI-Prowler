"""What Lexi says when someone asks what to do next on the open page (director/page_guide.py, 2026-12-23)."""
import re
import sys
from pathlib import Path

import pytest

from estimator.context import RequestContext, personal_context
from estimator.director import engine, page_guide
from estimator.drawing_model import store
from estimator.estimating import service

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plan_engine"))
from pdfmaker import make_pdf  # noqa: E402

CTX = personal_context()
WEB = Path(page_guide.__file__).resolve().parents[1] / "ui" / "web"


def ask(db, eid, page="projects/{}", ctx=CTX):
    return page_guide.guide(db, ctx, "/estimator/#/" + page.format(eid))


def keys(g):
    return [s["key"] for s in g["steps"]]


@pytest.fixture
def make(db, tmp_path):
    def build(rows, trades=("plumbing",)):
        eid = service.create_estimate(db, CTX, "School drainage")["id"]
        if trades:
            engine.set_project_trades(db, CTX, eid, list(trades))
        for i, (no, title, scale) in enumerate(rows):
            f = make_pdf(tmp_path / f"p{eid}_{i}.pdf", [{"texts": [(1, 1, 12, f"PAGE {eid} {i}")]}])
            ps = store.upload(db, CTX, eid, str(f), confirm=True)["plan_set_id"]
            store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": no, "title": title, "discipline": "civil", "units": "paper_in", "width": 36,
                                                         "height": 24, "viewports": [{"key": "p", "label": "PLAN", "scale_ratio": scale}], "objects": []}]}, "fake")
        db.commit()
        return eid
    return build


def test_a_new_project_starts_with_the_trades(db, make):
    g = ask(db, make([], trades=()))
    assert g["label"] == "Project home" and g["state"] == "working" and g["project"]["title"] == "School drainage"
    assert keys(g)[:2] == ["trades", "plans"] and g["here"] and g["steps"][0]["target"] == "director-trades-save"


def test_the_plans_page_scales_first_as_the_director_says(db, make):
    eid = make([("1", "PLAN", None), (None, None, 360), ("1", "PROFILE", 360)])
    g = ask(db, eid, "projects/{}/plans")
    assert [s["key"] for s in g["here"]] == ["scale", "names", "same_no"]
    scale, names, twice = g["here"]
    assert names["text"].startswith("Name 1 sheet that has") and "🏷 Name the sheets" in names["how"] and names["target"] == "names-start"
    assert twice["text"].endswith("more than one sheet: 1") and "📏 Read the scales" in scale["how"]
    later = [s for s in g["steps"] if not s["here"]]
    assert later[0]["key"] == "measure" and later[0]["where"] == "Measure" and later[0]["link"] == f"#/takeoffs/{eid}"


def test_a_trade_the_ai_cannot_count_is_measured_by_hand(db, make):
    for trade, words in (("garage_doors", "📏 Length"), ("electrical", "🤖 AI Auto Measure/Count"), ("civil", "🤖 AI Auto Measure/Count")):
        g = ask(db, make([("1", "PLAN", 360)], trades=(trade,)), "takeoffs/{}")
        assert g["label"] == "Measure" and [s["key"] for s in g["here"]] == ["measure"] and words in g["here"][0]["how"], trade
        assert trade != "garage_doors" or "AI Auto" not in str(g["here"][0]["text"])


def test_a_sheet_says_its_own_scale_is_missing(db, make):
    eid = make([("1", "PLAN", None), ("2", "PROFILE", 360)])
    a, b = [r[0] for r in db.execute("SELECT id FROM sheets ORDER BY id")]
    assert ask(db, a, "sheets/{}")["here"][0]["key"] == "sheet_scale"
    g = ask(db, b, "sheets/{}")
    assert not g["here"] and g["project"]["id"] == eid and "scale" in keys(g)


def test_pages_with_no_project_offer_the_open_ones(db, make):
    eid = make([], trades=())
    engine.adopt(db, CTX, eid)
    for page, label in (("", "the Dashboard"), ("price-book", "the Price Book"), ("made-up", "the Dashboard"), ("settings", "Settings")):
        g = page_guide.guide(db, CTX, "/estimator/#/" + page.replace("price-book", "price_book"))
        assert g["label"] == label and g["state"] == "no_project" and g["projects"][0]["link"] == f"#/projects/{eid}"
    assert page_guide.guide(db, CTX, "")["page"] == "dashboard" and ask(db, 9999)["project"] is None


def test_field_crew_and_other_companies(db, make):
    eid = make([(None, None, None)])
    field = RequestContext(company_id=CTX.company_id, user_id="f", role="field", mode="server")
    assert ask(db, eid, ctx=field)["state"] == "look_only" and not ask(db, eid, ctx=field)["steps"]
    assert ask(db, eid, "quick/{}", ctx=field)["state"] == "not_allowed"
    other = RequestContext(company_id="another", user_id="x", role="owner", mode="server")
    g = ask(db, eid, "projects/{}/plans", ctx=other)
    assert g["project"] is None and not g["steps"] and "School" not in str(g)


def test_asking_changes_nothing_on_the_project(db, make):
    eid = make([(None, None, None)])
    ask(db, eid)
    def state():
        return [db.execute(q).fetchall() and [tuple(r) for r in db.execute(q)] for q in
                ("SELECT id, status, rev FROM estimates", "SELECT id, sheet_no, title FROM sheets", "SELECT id, stage, estimate_id FROM director_jobs")]
    before = state()
    for p in ("projects/{}", "projects/{}/plans", "takeoffs/{}", "estimates/{}", "plan-estimate/{}", "quantities/{}", "projects/{}/quotes", "projects/{}/symbols"):
        assert ask(db, eid, p)["state"] == "working", p
    assert state() == before


def test_no_words_meant_for_an_ai():
    assert page_guide._people("Approve it (approve=true). Make it a job? (convert=true, confirm=true once they say yes)") == "Approve it. Make it a job?"
    assert page_guide._people("Checked (2 lines) (est_director_next(job_id, send=true, confirm=true)).") == "Checked (2 lines)."


def test_every_button_it_points_at_is_on_a_page():
    web = "".join(p.read_text(encoding="utf-8") for p in WEB.glob("*.js"))
    src = Path(page_guide.__file__).read_text(encoding="utf-8")
    targets = {t for _, t in page_guide.HOW.values()} | set(re.findall(r'"target": "([a-z-]+)"', src)) | {"bp-bulk", "bp-tools", "bp-auto-run"}
    assert targets and not [t for t in targets if f'id: "{t}"' not in web]
    for words in ("🏷 Name the sheets", "📏 Read the scales", "📖 Upload and read", "🔄 Update from the plans"):
        assert words in web, words
    assert set(page_guide.HERE) <= set(page_guide.ABOUT) and {p[1] for p in page_guide._PAGES} <= set(page_guide.ABOUT)


def test_the_director_and_lexi_always_agree(db, make):
    """2026-12-23 (David): the Director's "Set the scale" link opened the upload box while Lexi pointed at 📏 Read the scales."""
    for rows, trades in (([], ()), ([], ("civil",)), ([("1", "PLAN", None), (None, None, 360)], ("civil",)), ([("1", "PLAN", 360)], ("electrical",)), ([(None, None, 360)], ("civil", "concrete"))):
        eid = make(rows, trades=trades)
        ns = engine.adopt(db, CTX, eid)["next_step"]
        todo = [t for t in ns["todo"] if not t["done"]]
        first = next(t for t in todo if t["key"] == ns["next_key"])
        steps = {s["key"]: s for s in ask(db, eid)["steps"]}
        assert next(iter(steps)) == first["key"], (rows, trades)
        for t in todo:
            assert (steps[t["key"]]["link"], steps[t["key"]]["how"], steps[t["key"]]["target"]) == (t["link"], t["how"], t["target"])


def test_the_scale_step_opens_the_drawings_not_the_upload_box(db, make):
    eid = make([("1", "PLAN", None)])
    t = {x["key"]: x for x in engine.adopt(db, CTX, eid)["next_step"]["todo"]}["scale"]
    assert t["link"] == f"#/projects/{eid}/plans" and t["target"] == "scales-start" and "📏 Read the scales" in t["how"]
    assert page_guide.page_of("/estimator/" + t["link"])[0] == "project_plans"
