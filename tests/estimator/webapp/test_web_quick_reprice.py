"""Web app: Price it again on the same quick estimate updates the project it made (human-style test B1, approved by
David 2026-12-04). A quote already approved stays as it was, and pricing again makes a new project."""
API = "/estimator-api"


def _price(call, area, job_id=None, **more):
    body = {"module_id": "pressure_washing", "answers": {"driveway_sqft": area, **more}, "title": "Reprice test"}
    if job_id:
        body["job_id"] = job_id
    return call("POST", f"{API}/quick", body)


def test_price_it_again_updates_the_same_project(call):
    first = _price(call, 800)
    assert first.status == 201, first.body
    a = first.json()
    again = _price(call, 1200, a["job"]["id"])
    assert again.status == 200, again.body
    b = again.json()
    assert b["updated"] is True and b["created"] is False
    assert b["id"] == a["id"] and b["job"]["id"] == a["job"]["id"]                 # the same project and job
    assert b["totals"]["total_cents"] > a["totals"]["total_cents"]                 # priced with the new answer
    assert b["next_step"]["stage"] == a["next_step"]["stage"]                      # the Director worked it out again


def test_a_cleared_answer_is_gone_on_the_second_price(call):
    a = _price(call, 800, oil_stains=3).json()
    b = _price(call, 800, a["job"]["id"]).json()                                   # oil stains left blank this time
    assert b["id"] == a["id"] and b["totals"]["total_cents"] < a["totals"]["total_cents"]


def test_an_approved_quote_is_not_changed(call):
    a = _price(call, 800).json()
    r = call("POST", f"{API}/jobs/{a['job']['id']}/next", {"approve": True, "confirm_sample_prices": True})
    assert r.status == 200, r.body
    again = _price(call, 1200, a["job"]["id"])
    assert again.status == 201, again.body                                         # a new project instead
    assert again.json()["id"] != a["id"]
    assert call("GET", f"{API}/estimates/{a['id']}").json()["totals"]["total_cents"] == a["totals"]["total_cents"]


def test_a_job_for_another_service_is_not_used(call):
    a = _price(call, 800).json()
    other = call("POST", f"{API}/quick", {"module_id": "window_cleaning", "answers": {"windows": 10},
                                           "job_id": a["job"]["id"]})
    assert other.status == 201 and other.json()["id"] != a["id"]
