"""The job's pictures in the quote (2026-12-29, the owner: "add an option when generating the quote that the attached pictures can be included in the
quote as a reference"). Nothing is emailed: send_email is a stand-in."""
import base64
import io
from pathlib import Path

import pytest
from PIL import Image

from estimator.bids import render
from estimator.bids import service as bids
from estimator.context import RequestContext, personal_context
from estimator.director import engine
from estimator.errors import InvalidInput, PermissionDenied
from estimator.estimating import job_pictures, service
from estimator.integrations import host

CTX = personal_context()


def shot(color=(90, 140, 80), size=(60, 40)):
    out = io.BytesIO()
    Image.new("RGB", size, color).save(out, "PNG")
    return "data:image/png;base64," + base64.b64encode(out.getvalue()).decode()


@pytest.fixture
def job(db):
    r = engine.start(db, CTX, "Pressure wash the driveway", answers={"driveway_sqft": 1000})
    eid = r["job"]["estimate_id"]
    a = job_pictures.add(db, CTX, eid, shot(size=(1500, 900)), name="Satellite <map>", source="satellite")["id"]
    job_pictures.mark(db, CTX, eid, a, marked=shot((255, 255, 0), (1500, 900)), marks=[{"t": "strip"}])
    b = job_pictures.add(db, CTX, eid, shot((10, 20, 200)), name="Front")["id"]
    db.commit()
    return {"job": r["job"]["id"], "eid": eid, "a": a, "b": b}


def approve(db, job):
    engine.next_step(db, CTX, job["job"], approve=True, confirm_sample_prices=True)
    return bids.latest_for_estimate(db, CTX, job["eid"])


def page(bid):
    return Path(bid["html_path"]).read_text(encoding="utf-8")


def test_none_unless_ticked(db, job):
    st = bids.quote_pictures(db, CTX, job["eid"])
    assert [p["name"] for p in st["pictures"]] == ["Satellite <map>", "Front"] and st["chosen"] == [] and st["bid"] is None and not st["stale"]
    bid = approve(db, job)
    assert bid["snapshot"]["job_pictures"] == [] and "Pictures of the job" not in page(bid)


def test_ticked_before_it_is_approved(db, job):
    bids.set_quote_pictures(db, CTX, job["eid"], [job["a"]])
    bid = approve(db, job)
    pics = bid["snapshot"]["job_pictures"]
    assert [p["id"] for p in pics] == [job["a"]] and pics[0]["marked"]
    with Image.open(io.BytesIO(base64.b64decode(pics[0]["uri"].split(",")[1]))) as im:
        assert max(im.size) == 1200 and im.getpixel((5, 5))[2] < 60                                # smaller, and the one with the highlights
    html = page(bid)
    assert html.count("<figure>") == 1 and 'class="photos one"' in html and "Satellite &lt;map&gt; (highlighted: the work this quote is for)" in html
    assert html.index("Accepted by (customer)") < html.index("Pictures of the job")                # after the quote itself
    assert "Pictures of the job with this quote: Satellite <map>" in bids.preview(db, CTX, bid["id"])["text"]


def test_a_draft_quote_is_made_again_a_sent_one_stays(db, job):
    bid = approve(db, job)
    st = bids.set_quote_pictures(db, CTX, job["eid"], "all")
    now = bids.latest_for_estimate(db, CTX, job["eid"])
    assert st["chosen"] == [job["a"], job["b"]] and not st["stale"] and st["bid"]["id"] == bid["id"]
    assert now["number"] == bid["number"] and now["total_cents"] == bid["total_cents"] and page(now).count("<figure>") == 2
    job_pictures.mark(db, CTX, job["eid"], job["b"], marked=shot((255, 0, 0)), marks=[{"t": "area"}])
    assert bids.quote_pictures(db, CTX, job["eid"])["stale"]                                       # the picture changed after the quote
    assert not bids.set_quote_pictures(db, CTX, job["eid"], [job["a"], job["b"]])["stale"]
    db.execute("UPDATE bids SET status = 'sent' WHERE id = ?", (bid["id"],))
    before = page(bid)
    st = bids.set_quote_pictures(db, CTX, job["eid"], "none")
    assert st["chosen"] == [] and page(bid) == before                                              # what the customer has isn't changed


def test_a_new_version_shows_the_same_ones(db, job):
    bids.set_quote_pictures(db, CTX, job["eid"], [job["b"]])
    approve(db, job)
    new = service.create_revision(db, CTX, job["eid"], "one more walk")["id"]
    ids = [p["id"] for p in job_pictures.listing(db, CTX, new)]
    assert job_pictures.chosen(db, CTX, new) == [ids[1]]


def test_the_server_copy_knows_which_ones(db, job):
    from estimator import project_sync
    bids.set_quote_pictures(db, CTX, job["eid"], [job["b"]])
    approve(db, job)
    db.commit()
    server = RequestContext(company_id="acme", user_id="boss", role="owner")
    got = project_sync.receive_bundle(db, server, project_sync.build_bundle(db, CTX, job["eid"])["path"])
    st = bids.quote_pictures(db, server, got["estimate_id"])
    assert [p["name"] for p in st["pictures"] if p["id"] in st["chosen"]] == ["Front"] and not st["stale"]


def test_what_cant_be_chosen(db, job):
    for bad in ([999], ["x"], "front"):
        with pytest.raises(InvalidInput):
            bids.set_quote_pictures(db, CTX, job["eid"], bad)
    with pytest.raises(PermissionDenied):
        bids.set_quote_pictures(db, RequestContext(company_id=CTX.company_id, user_id="v", role="viewer"), job["eid"], [job["a"]])
    job_pictures.remove(db, CTX, job["eid"], job["b"])
    assert bids.set_quote_pictures(db, CTX, job["eid"], str(job["a"]))["chosen"] == [job["a"]]


def test_the_email_has_them_in_the_pdf(db, job, monkeypatch):
    sent = []
    monkeypatch.setattr(host, "call", lambda name, **kw: (sent.append(kw), "ok")[1])
    monkeypatch.setattr(render, "write_pdf", lambda h, p, *a, **k: Path(p).write_bytes(b"%PDF") and None)
    bids.set_quote_pictures(db, CTX, job["eid"], "all")
    bid = approve(db, job)
    assert bid["pdf_path"]
    out = bids.send(db, CTX, bid["id"], to="a@example.com", confirm=True)
    assert sent[0]["attachment_path"] == bid["pdf_path"] and not out["warnings"]
    assert "2 pictures are in the attached PDF" in sent[0]["body_html"] and "<figure>" not in sent[0]["body_html"]


def test_the_email_without_a_pdf_says_so(db, job, monkeypatch):
    sent = []
    monkeypatch.setattr(host, "call", lambda name, **kw: (sent.append(kw), "ok")[1])
    bids.set_quote_pictures(db, CTX, job["eid"], "all")
    bid = approve(db, job)
    out = bids.send(db, CTX, bid["id"], to="a@example.com", confirm=True)
    assert "attachment_path" not in sent[0] and sent[0]["body_html"].count("<figure>") == 2 and "no PDF" in out["warnings"][0]


def test_from_the_chat(db, job):
    import json

    from estimator.mcp_tools import est_tools as t
    db.commit()
    r = json.loads(t.est_director_next(job["job"], approve=True, confirm_sample_prices=True, quote_pictures="all"))
    assert r["ok"] and len(bids.latest_for_estimate(db, CTX, job["eid"])["snapshot"]["job_pictures"]) == 2
    r = json.loads(t.bid_generate(job["eid"], pictures=str(job["b"])))
    assert r["ok"] and [p["id"] for p in bids._load(db, CTX, r["id"])["snapshot"]["job_pictures"]] == [job["b"]]
