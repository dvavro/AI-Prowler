"""GET /estimates/<id>/quantities says which trades the project quotes (2026-12-23), and the Estimator lets floating Lexi speak."""
from estimator.context import personal_context
from estimator.director import engine as director
from estimator.estimating import service

CTX = personal_context()
API = "/estimator-api"


def test_quantities_name_the_projects_trades(call, db):
    est = service.create_estimate(db, CTX, "NSB Shed")["id"]
    get = lambda: call("GET", f"{API}/estimates/{est}/quantities").json()  # noqa: E731
    assert get()["project_trades"] == []
    before = db.execute("SELECT COUNT(*) FROM director_jobs").fetchone()[0]
    get()
    assert db.execute("SELECT COUNT(*) FROM director_jobs").fetchone()[0] == before          # looking makes nothing
    director.set_project_trades(db, CTX, est, ["electrical", "concrete"])
    db.commit()
    b = get()
    assert [t["id"] for t in b["project_trades"]] == ["electrical", "concrete"] and b["project_trades"][0]["name"] == "Electrical"
    assert len(b["trades"]) == 13                                             # your AI still gets every trade's answers


def test_lexis_voice_may_play_in_the_estimator_and_nothing_else_is_loosened(call):
    csp = call("GET", "/estimator/").headers["Content-Security-Policy"]
    rules = {r.split()[0]: r.split()[1:] for r in csp.split(";")}
    assert rules["media-src"] == ["'self'", "blob:"]
    assert rules["default-src"] == rules["script-src"] == rules["style-src"] == rules["connect-src"] == ["'self'"]
