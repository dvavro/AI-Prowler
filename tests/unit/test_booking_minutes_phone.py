"""2026-12-01 (David's window-cleaning booking test): a service's visit length can be set in Web forms → Services
offered online (Minutes), and the phone assistant can quote and book every service booked online — at its list
price when the Phone tab has no rules for it (no screen sets phone rules yet).
Run: run_tests.bat tests\\unit\\test_booking_minutes_phone.py
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import booking_db as bdb  # noqa: E402
import desk_gui_settings as dgs  # noqa: E402
import desk_voice_quote as vq  # noqa: E402


@pytest.fixture
def jobs(tmp_path):
    from db_access import get_connection, init_db
    p = str(tmp_path / "jobs.db")
    init_db(p)
    c = get_connection(p)
    c.execute("INSERT INTO service_pricing (service_code, name, base_price) VALUES ('WIN-EXT', 'Exterior windows', 150)")
    c.execute("INSERT INTO service_pricing (service_code, name, base_price) VALUES ('WIN-INOUT', 'Inside and out', 250)")
    c.execute("INSERT INTO service_pricing (service_code, name, base_price) VALUES ('SSD', 'Mini server', 700)")
    c.execute("INSERT INTO service_pricing (service_code, name, base_price) VALUES ('HIDDEN', 'Not online', 99)")
    c.close()
    bdb.sync_services(p)
    bdb.update_service(p, "WIN-EXT", online=True)
    bdb.update_service(p, "WIN-INOUT", online=True)
    bdb.update_service(p, "SSD", online=True, mode="request")          # a product
    return p


def test_minutes_are_saved_and_checked(jobs):
    assert bdb.service(jobs, "WIN-INOUT").minutes == 60                # the old fixed length
    ok, msg = dgs.set_minutes(jobs, "WIN-INOUT", "180")
    assert ok and "180 minutes" in msg and bdb.service(jobs, "WIN-INOUT").minutes == 180
    assert not dgs.set_minutes(jobs, "WIN-INOUT", "abc")[0]
    assert not dgs.set_minutes(jobs, "WIN-INOUT", "5")[0]
    assert not dgs.set_minutes(jobs, "WIN-INOUT", "900")[0]
    assert not dgs.set_minutes(jobs, "SSD", "60")[0]                    # a product has no visit
    assert bdb.service(jobs, "WIN-INOUT").minutes == 180


def test_the_minutes_column_is_on_the_web_forms_table():
    src = (ROOT / "desk_gui_settings.py").read_text(encoding="utf-8")
    assert '"Outdoor", "Minutes",' in src and "set_minutes(jobs_db" in src


def test_phone_quotes_every_online_service_at_list_price(jobs, monkeypatch):
    monkeypatch.setattr(vq, "_jobs_db", lambda: jobs)
    codes = {s["code"]: s for s in vq.catalog("", {"voice_services": {}})}
    assert set(codes) == {"WIN-EXT", "WIN-INOUT"}                       # not the product, not the hidden one
    assert codes["WIN-EXT"]["rule"] == {}
    assert vq.price(codes["WIN-EXT"], {})["price"] == pytest.approx(codes["WIN-EXT"]["base"])
    assert vq.missing_question(codes["WIN-EXT"], {}) is None            # nothing to ask
    text = vq.catalog_text("", {})
    assert "WIN-EXT: Exterior windows — questions: none" in text


def test_booking_shows_service_price_length_and_how_it_was_booked(jobs):
    # 2026-12-01 (David: the ticket didn't show the service, cost, details or where it was booked)
    import booking_flow as bf
    dgs.set_minutes(jobs, "WIN-EXT", "120")
    s = bf.service_summary(jobs, "WIN-EXT")
    assert s == {"line": "Service: Exterior windows (WIN-EXT) — $150, about 120 min", "price": 150.0}
    assert bf.service_summary(jobs, "WIN-EXT", price=135)["line"].endswith("$135, about 120 min")
    assert bf.booked_via("") == "Booked by: the customer, on the website booking page."
    assert bf.booked_via("phone assistant") == "Booked by: the phone assistant, on a call."
    assert "staff booking" in bf.booked_via("Vicki Vavro")
    src = (ROOT / "booking_flow.py").read_text(encoding="utf-8")
    assert "waiting for approval.\")" not in src                       # no stale "waiting" note on the job
    portal = (ROOT / "desk_portal.py").read_text(encoding="utf-8")
    assert 'made.get("summary", "")' in portal and 'made.get("via", "")' in portal


def test_booking_rules_can_be_set_in_web_forms(tmp_path):
    # 2026-12-01: the 24-hour lead time had no screen, so tomorrow could never be booked in a test
    import desk_db
    import desk_rules as r
    db = str(tmp_path / "tickets_database" / desk_db.DEFAULT_DB_FILENAME)
    desk_db.init_db(db)
    vals = {"booking_lead_hours": "2", "booking_horizon_days": "14", "booking_window_minutes": "90",
            "booking_max_per_day": "4", "booking_full_pct": "90"}
    assert dgs.save_booking_rules(db, vals, r.SOLO) == (True, "Saved.")
    s = desk_db.get_settings(db)
    assert (s["booking_lead_hours"], s["booking_horizon_days"], s["booking_window_minutes"],
            s["booking_max_per_day"], s["booking_full_pct"]) == (2, 14, 90, 4, 90)
    ok, msg = dgs.save_booking_rules(db, dict(vals, booking_lead_hours="soon"), r.SOLO)
    assert not ok and "whole number" in msg
    ok, msg = dgs.save_booking_rules(db, dict(vals, booking_window_minutes="5"), r.SOLO)
    assert not ok and "booking_window_minutes" in msg
    src = (ROOT / "desk_gui_settings.py").read_text(encoding="utf-8")
    assert "save_booking_rules(db, {k: v.get() for k, v in rule_vars.items()}, edition)" in src


def test_phone_rules_still_apply_where_set(jobs, monkeypatch):
    monkeypatch.setattr(vq, "_jobs_db", lambda: jobs)
    rules = {"WIN-EXT": {"questions": [{"id": "windows", "ask": "How many windows?", "kind": "count", "each": 6.0}]}}
    svc = next(s for s in vq.catalog("", {"voice_services": rules}) if s["code"] == "WIN-EXT")
    assert vq.missing_question(svc, {})["id"] == "windows"


# ── a day the caller names (2026-12-02, David: "I told it I wanted to book next week Monday … it said I could not
# view that far, it only found 3 open slots today and tomorrow") ────────────────────────────────────────────────

import datetime as _dt  # noqa: E402

TODAY = _dt.date(2026, 12, 2)                     # a Wednesday
MON = _dt.date(2026, 12, 7)


def _fake_calendar(open_days):
    """windows_fn: 9-11 and 13-15 on each open day, between from and to (to=None: three weeks)."""
    calls = []

    def fn(f, t):
        calls.append((f, t))
        t = t or TODAY + _dt.timedelta(days=21)
        out = []
        d = f
        while d <= t:
            if d in open_days:
                for s, e in (("09:00", "11:00"), ("13:00", "15:00")):
                    out.append({"key": f"{d.isoformat()}T{s}-{e}", "date": d.isoformat(), "start": s, "end": e,
                                "label": f"{d.strftime('%a %d %b')}, {s}–{e}"})
            d += _dt.timedelta(days=1)
        return out
    fn.calls = calls
    return fn


SVC = {"code": "WIN-EXT", "name": "Exterior windows"}


def test_offer_times_searches_the_day_the_caller_names():
    fn = _fake_calendar({TODAY, TODAY + _dt.timedelta(days=1), MON})
    q = {}
    text = vq.times_text({}, SVC, {"date": "2026-12-07"}, "business", q, today=TODAY, windows_fn=fn)
    assert fn.calls[0][0] == MON                                       # starts on Monday, not today
    assert text.startswith("I have first, Mon 07 Dec") and "Wed 02" not in text
    assert q["offered"][0].startswith("2026-12-07T09:00")
    q = {}
    text = vq.times_text({}, SVC, {"date": "2026-12-07", "part": "afternoon"}, "business", q, today=TODAY,
                         windows_fn=fn)
    assert q["offered"] == ["2026-12-07T13:00-15:00"]
    assert vq.times_text({}, SVC, {}, "business", {}, today=TODAY, windows_fn=fn).startswith("I have first, Wed 02")


def test_a_full_day_offers_the_closest_after_it():
    fn = _fake_calendar({_dt.date(2026, 12, 9)})
    q = {}
    text = vq.times_text({}, SVC, {"date": "2026-12-07"}, "business", q, today=TODAY, windows_fn=fn)
    assert text.startswith("Monday the 7th is full. The closest I have are: first, Wed 09 Dec")
    nothing = vq.times_text({}, SVC, {"date": "2026-12-07"}, "business", {}, today=TODAY,
                            windows_fn=_fake_calendar(set()))
    assert "I don't see an open time on Monday the 7th" in nothing


def test_past_the_booking_horizon_says_so():
    q = {"offered": ["old"]}
    text = vq.times_text({"booking_horizon_days": 14}, SVC, {"date": "2027-01-15"}, "business", q, today=TODAY,
                         windows_fn=_fake_calendar({MON}))
    assert "only book up to 14 days ahead" in text and "Wednesday the 16th" in text and "offered" not in q


def test_the_assistant_is_told_todays_date():
    line = vq.date_line({"booking_horizon_days": 21}, today=TODAY)
    assert "TODAY is Wednesday 02 December 2026" in line and "through Wednesday 23 December 2026" in line
    assert "offer_times as date YYYY-MM-DD" in line
    src = (ROOT / "desk_voice.py").read_text(encoding="utf-8")
    assert "offer_times {service, date, part}" in src and "vq.booking_line(settings)" in src
    # 2026-12-16: the date line while 'Book a service' is on; otherwise the assistant is told booking is off
    assert vq.booking_line({"booking_paths": ["book"], "booking_horizon_days": 21}).startswith("TODAY is")
    off = vq.booking_line({"booking_paths": ["buy", "problem"]})
    assert off.startswith("BOOKING IS OFF") and "never use offer_times or pick_time" in off
