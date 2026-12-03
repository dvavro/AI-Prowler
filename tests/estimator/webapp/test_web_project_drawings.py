"""The project page lists the drawings the app made (2026-12-02, David: the wiring schematic was buried under
Measure -> the electrical drawing -> wiring; "all the drawing should be there easy to find ... for all trades")."""
import sys
from pathlib import Path

import pytest

pytest.importorskip("ezdxf")
from estimator.context import personal_context  # noqa: E402
from estimator.drawing_model import engine, store  # noqa: E402
from estimator.estimating import service  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit"))
from test_wiring import _panel, _plan  # noqa: E402

API = "/estimator-api"


@pytest.fixture
def job(db, tmp_path):
    ctx = personal_context()
    est = service.create_estimate(db, ctx, "Wired shed")
    service.add_trade(db, ctx, est["id"], "electrical", est.get("rev", 1))
    for f in (_plan(tmp_path), _panel(tmp_path)):
        ps = store.upload(db, ctx, est["id"], f, confirm=True)["plan_set_id"]
        engine.start(db, ctx, ps, confirm=True)
    db.commit()
    return est["id"]


def test_wiring_drawings_are_listed_with_view_and_download_links(call, job):              # PDW-01
    assert call("GET", f"{API}/drawings/{job}").json()["drawings"] == []        # nothing made yet
    assert call("POST", f"{API}/wiring/{job}", {}).status == 200
    rows = call("GET", f"{API}/drawings/{job}").json()["drawings"]
    by = {r["key"]: r for r in rows}
    assert set(by) == {"wiring-dxf", "wiring-schematic"}
    sch = by["wiring-schematic"]
    assert sch["title"] == "Wiring schematic" and sch["trade"] == "electrical" and sch["made_at"]
    for r in rows:                                                              # the links work
        assert call("GET", API + r["svg"]).content_type == "image/svg+xml"
        d = call("GET", API + r["dxf"])
        assert d.status == 200 and d.content_type == "application/dxf"
        assert "path" not in r                                                  # no file paths in the list


def test_each_drawing_is_saved_in_the_projects_drawings_folder(call, job):                # PDW-03
    """2026-12-02 (David): "can these DXF drawings always be downloaded automatically to ... project database folders
    like uploaded plans and pictures" - a copy goes to projects/estimate_NNNN/drawings when the wiring run makes them."""
    from estimator import project_drawings
    from estimator.takeoff import wiring_run
    assert call("POST", f"{API}/wiring/{job}", {}).status == 200
    folder = project_drawings.folder(job)
    assert folder.parent.name == f"estimate_{job:04d}" and folder.parent.parent.name == "projects"
    names = sorted(p.name for p in folder.iterdir())
    assert names == ["Wiring drawing.dxf", "Wiring schematic.dxf"]
    assert (folder / "Wiring schematic.dxf").read_bytes() == wiring_run.schematic_path(job).read_bytes()
    assert call("GET", f"{API}/drawings/{job}").json()["folder"] == str(folder)
    assert project_drawings.save_copies(job) == []                              # unchanged: nothing copied again


def test_each_drawing_downloads_as_a_pdf_too_kept_in_the_drawings_folder(call, job, monkeypatch):  # PDW-04
    """2026-12-02 (David): "give the option to download not only the DXF drawing but also a PDF of the same drawing"."""
    from estimator import project_drawings
    from estimator.bids import render
    printed = []

    def fake_print(html_path, pdf_path, **k):                 # the headless browser, as the quotes' PDFs use it
        page = html_path.read_text(encoding="utf-8")
        printed.append(page)
        pdf_path.write_bytes(b"%PDF-1.4 drawing")
        return None
    monkeypatch.setattr(render, "write_pdf", fake_print)
    assert call("POST", f"{API}/wiring/{job}", {}).status == 200
    r = call("GET", f"{API}/drawings/{job}/wiring-schematic/pdf")
    assert r.status == 200 and r.content_type == "application/pdf" and r.body.startswith(b"%PDF")
    assert 'filename="Wiring schematic.pdf"' in r.headers["Content-Disposition"]
    page = printed[0]
    assert "Wired shed — Wiring schematic" in page and "data:image/svg+xml;base64," in page and "17in 11in" in page
    assert (project_drawings.folder(job) / "Wiring schematic.pdf").read_bytes() == b"%PDF-1.4 drawing"
    call("GET", f"{API}/drawings/{job}/wiring-schematic/pdf")
    assert len(printed) == 1                                   # unchanged drawing: the kept PDF, not printed again
    assert call("GET", f"{API}/drawings/{job}/no-such-drawing/pdf").status == 404


def test_without_a_browser_the_pdf_says_why_and_the_dxf_still_works(call, job, monkeypatch):  # PDW-05
    from estimator.bids import render
    monkeypatch.setattr(render, "write_pdf", lambda *a, **k: "no browser found to make the PDF (the HTML bid is ready)")
    assert call("POST", f"{API}/wiring/{job}", {}).status == 200
    r = call("GET", f"{API}/drawings/{job}/wiring-dxf/pdf")
    assert r.status == 400 and "Microsoft Edge or Google Chrome" in r.json()["message"]
    assert "bid" not in r.json()["message"] and "DXF download still works" in r.json()["message"]
    assert call("GET", f"{API}/wiring/{job}/dxf").status == 200


def test_drawings_of_another_companys_project_are_not_found(call):                       # PDW-02
    assert call("GET", f"{API}/drawings/999999").status == 404
