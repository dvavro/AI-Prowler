"""A job made from a quote shows that project's marked-up maps in the Jobs app (2026-12-29, the owner: "so the crew can see them there too")."""
import base64
import io

import pytest
from PIL import Image

from estimator.bids import service as bids
from estimator.context import RequestContext, personal_context
from estimator.estimating import job_pictures, quick, service
from estimator.modules.registry import ModuleRegistry

CTX, REG = personal_context(), ModuleRegistry().load()
JANE = {"name": "Jane Smith", "email": "jane@example.com", "address": "42 Main St"}


def _picture(color="green"):
    f = io.BytesIO()
    Image.new("RGB", (60, 40), color).save(f, "JPEG")
    return "data:image/jpeg;base64," + base64.b64encode(f.getvalue()).decode()


@pytest.fixture
def won(db, fake_host):
    e = service.create_estimate(db, CTX, "Smith clean")
    e = quick.answer(db, CTX, e["id"], "house_cleaning", {"bedrooms": 3, "bathrooms": 2, "sqft": 1800}, e["rev"], REG)
    job_pictures.add(db, CTX, e["id"], _picture(), name="Satellite map", source="satellite")
    service.set_status(db, CTX, e["id"], service.get_estimate(db, CTX, e["id"])["rev"], "approved")
    b = bids.generate(db, CTX, e["id"], customer=JANE)
    bids.send(db, CTX, b["id"], confirm=True)
    return e, b


def test_none_before_there_is_a_job(db, won):
    assert job_pictures.for_job(db, CTX, "JOB-0001") == [] and job_pictures.for_job(db, CTX, "JOB-0001", won[1]["number"]) == []


def test_the_job_and_the_next_visits(db, won, fake_host):
    e, b = won
    job = bids.convert_to_job(db, CTX, b["id"], confirm=True)["job_id"]
    names = lambda *a: [(p["estimate_id"], p["name"]) for p in job_pictures.for_job(db, CTX, *a)]
    assert names(job) == names(job, b["number"]) == [(e["id"], "Satellite map")]
    assert names("JOB-0777", b["number"].lower()) == [(e["id"], "Satellite map")]            # the next visit: another number, the quote is in its notes
    assert b["number"] in fake_host.named("create_job")[0]["updates"]["Service Details / Notes"]
    assert names("JOB-0777") == names("JOB-0777", "Q-9999-1") == names("") == []
    job_pictures.add(db, CTX, e["id"], _picture("red"), name="Later")                       # the project's own, not a copy
    assert [n for _, n in names(job)] == ["Satellite map", "Later"]


def test_another_companys_never(db, won):
    e, b = won
    job = bids.convert_to_job(db, CTX, b["id"], confirm=True)["job_id"]
    other = RequestContext(company_id="other", user_id="x", role="owner", mode="server")
    assert job_pictures.for_job(db, other, job, b["number"]) == []
