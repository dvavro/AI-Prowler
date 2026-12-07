"""Screening the address and lining up visits in the same area (2026-12-03, David: "before booking a service it needs to
look at the ZIP code, mileage … if someone calls from Daytona, the AI should try and line up an open spot when other
jobs are being performed in the same area within 10 miles; if that's not possible, default to the allowed radius").

booking_flow.nearby_first / booking_db.visits_by_day, the booking page's /windows with an address, and the phone
assistant's address words. Fixed booking clock: Monday 1 Mar 2027, 06:00. No real map lookups (a fake geocoder).
Run: run_tests.bat tests\\unit\\test_booking_nearby.py
"""
import datetime as dt
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import booking_db as bdb  # noqa: E402
import booking_flow as bf  # noqa: E402
import desk_db  # noqa: E402
import desk_portal as p  # noqa: E402
import desk_rules as r  # noqa: E402
import desk_voice_quote as vq  # noqa: E402
from db_access import get_connection, init_db  # noqa: E402

NOW = dt.datetime(2027, 3, 1, 6, 0)
T7 = "2027-03-02T07:00-09:00"
JOB_AT = {"street": "12 Ocean Ave", "city": "New Smyrna Beach", "state": "FL", "zip": "32169"}
NEAR = {"street": "7 Park Ave", "city": "Edgewater", "state": "FL", "zip": "32132"}          # ~3 miles from the job
DAYTONA = {"street": "1 Beach St", "city": "Daytona Beach", "state": "FL", "zip": "32114"}   # ~13 miles
ORLANDO = {"street": "5 Main St", "city": "Orlando", "state": "FL", "zip": "32801"}          # ~45 miles
START = "100 Flagler Ave, New Smyrna Beach, FL 32169"
MAP = {START.lower(): (29.026, -80.918),
       "12 ocean ave, new smyrna beach, fl 32169": (29.040, -80.905),
       "7 park ave, edgewater, fl 32132": (29.000, -80.905),
       "1 beach st, daytona beach, fl 32114": (29.210, -81.020),
       "5 main st, orlando, fl 32801": (28.541, -81.379)}


@pytest.fixture
def env(tmp_path):
    tickets = str(tmp_path / "tickets_database" / desk_db.DEFAULT_DB_FILENAME)
    desk_db.init_db(tickets)
    desk_db.set_setting(tickets, "portal_enabled", True, edition=r.SOLO)
    desk_db.set_setting(tickets, "booking_paths", ["book", "new", "problem"], edition=r.SOLO)
    jobs = str(tmp_path / "jobs.db")
    init_db(jobs)
    conn = get_connection(jobs)
    conn.execute("INSERT INTO service_pricing (service_code, name, base_price) VALUES ('WIN-EXT', 'Exterior windows', 150)")
    conn.close()
    bdb.sync_services(jobs)
    bdb.update_service(jobs, "WIN-EXT", online=True, minutes=105, buffer_min=15)
    sent, looked = [], []
    p.send_fn = lambda ch, to, subj, text: sent.append((ch, to, text)) or True
    p.channels_fn = lambda: {"email": True, "sms": True}
    p.jobs_db_fn = lambda: jobs
    bf.clock = lambda: NOW
    bdb.GEOCODE = lambda a: looked.append(a) or MAP.get(" ".join(a.lower().split()))
    yield tickets, jobs, sent, looked
    p.send_fn = p.channels_fn = p.jobs_db_fn = None
    bf.clock = None
    bdb.GEOCODE = None


def api(db, method, path, body=None, q=None, ip="1.2.3.4"):
    st, ct, out = p.route(method, "/support-api" + path, query=q or {}, body=json.dumps(body or {}).encode(),
                          content_type="application/json", ip=ip, db_path=db, edition=r.SOLO,
                          base_url="https://x.example", business="Blue Wave")
    return st, (json.loads(out) if ct.startswith(b"application/json") else out)


def book_at_ocean_ave(env):
    """A booking waiting for approval on Tue 2 Mar, 7-9, at 12 Ocean Ave (its held window is a visit that day)."""
    tickets, _jobs, sent, _l = env
    st, h = api(tickets, "POST", "/hold", {"service_code": "WIN-EXT", "window_key": T7})
    assert st == 200, h
    st, d = api(tickets, "POST", "/start", {"name": "Maria Lopez", "phone": "386-555-0142"})
    code = re.search(r"\b(\d{6})\b", [t for _c, _to, t in sent if "code is" in t][-1]).group(1)
    st, d = api(tickets, "POST", "/verify", {"contact_id": d["contact_id"], "code": code, "path": "book",
                                             "service_code": "WIN-EXT", "service": "Exterior windows",
                                             "address": JOB_AT, "hold_id": h["hold_id"], "window_key": T7})
    assert st in (200, 201) and d["ok"], d


def windows(env, address=None, **settings):
    tickets = env[0]
    for k, v in settings.items():
        desk_db.set_setting(tickets, k, v, edition=r.SOLO)
    st, d = api(tickets, "GET", "/windows", q={"service": "WIN-EXT", "from": "2027-03-02", **(address or {})})
    assert st == 200, d
    return d


def test_days_we_are_already_near_come_first_and_are_marked(env):
    book_at_ocean_ave(env)
    d = windows(env, NEAR)
    ws = d["windows"]
    assert d["area"] == {"in_area": True, "why": "no service area set"} and d["cluster_miles"] == 10
    near = [w for w in ws if w["nearby"]]
    assert near and {w["date"] for w in near} == {"2027-03-02"} and all(w["near_miles"] < 4 for w in near)
    assert ws[:len(near)] == near                                    # nearby first …
    rest = [w["key"] for w in ws[len(near):]]
    assert rest == sorted(rest) and not any(w["nearby"] for w in ws[len(near):])   # … then the others, in date order
    assert T7 not in [w["key"] for w in ws]                          # the booked window itself stays taken


def test_nothing_within_the_grouping_distance_keeps_the_normal_order(env):
    book_at_ocean_ave(env)
    ws = windows(env, DAYTONA)["windows"]                            # ~13 miles from the visit: not "nearby"
    assert ws and not any(w["nearby"] for w in ws)
    assert [w["key"] for w in ws] == sorted(w["key"] for w in ws)
    assert next(w for w in ws if w["date"] == "2027-03-02")["near_miles"] > 10


def test_grouping_off_and_no_address_change_nothing(env):
    book_at_ocean_ave(env)
    ws = windows(env, NEAR, booking_cluster_miles=0)["windows"]
    assert not any(w["nearby"] for w in ws) and [w["key"] for w in ws] == sorted(w["key"] for w in ws)
    d = windows(env)                                                   # no address yet: the page as before
    assert d["area"] is None and "nearby" not in d["windows"][0]


def test_an_address_outside_the_service_area_gets_no_times(env):
    conn = get_connection(env[1])
    for k, v in (("Start/End Street Address", "100 Flagler Ave"), ("Start/End City", "New Smyrna Beach"),
                 ("Start/End State", "FL"), ("Start/End ZIP", "32169")):
        conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (k, v))
    conn.commit()
    conn.close()
    d = windows(env, ORLANDO, booking_area_miles=10)
    assert d["windows"] == [] and d["area"]["in_area"] is False and "outside the 10-mile area" in d["area"]["why"]
    d = windows(env, NEAR)                                             # inside the 10 miles: times as usual
    assert d["windows"] and d["area"]["in_area"] is True


def test_visits_use_stored_map_points_and_skip_cancelled_jobs(env):
    _t, jobs, _s, looked = env
    conn = get_connection(jobs)
    conn.execute("INSERT INTO jobs (job_id, service_date, job_status, latitude, longitude) "
                 "VALUES ('JOB-9001', '2027-03-03', 'Scheduled', 29.21, -81.02)")
    conn.execute("INSERT INTO jobs (job_id, service_date, job_status, street_address, city, state, zip) "
                 "VALUES ('JOB-9002', '2027-03-04', 'Cancelled', '12 Ocean Ave', 'New Smyrna Beach', 'FL', '32169')")
    conn.commit()
    conn.close()
    v = bdb.visits_by_day(jobs, dt.date(2027, 3, 2), dt.date(2027, 3, 5))
    assert v == {"2027-03-03": [(29.21, -81.02)]} and looked == []   # stored point: no lookup; cancelled: ignored
    ws = bf.nearby_first(jobs, {}, [{"key": "2027-03-02T07:00-09:00", "date": "2027-03-02"},
                                    {"key": "2027-03-03T07:00-09:00", "date": "2027-03-03"}], DAYTONA)
    assert [w["date"] for w in ws] == ["2027-03-03", "2027-03-02"] and ws[0]["nearby"] and ws[0]["near_miles"] == 0.0


def test_the_phone_hears_the_address_and_offers_nearby_days_first(env):
    book_at_ocean_ave(env)
    assert vq.parse_address("It's 7 Park Avenue Edgewater three two one three two") == \
        {"street": "7 Park Avenue Edgewater", "zip": "32132"}
    assert vq.parse_address("123 Main Street, Daytona Beach 3 2 1 1 4") == {"street": "123 Main Street, Daytona Beach",
                                                                              "zip": "32114"}
    assert vq.parse_address("Riverside Drive", digits="32168") == {"street": "Riverside Drive", "zip": "32168"}
    assert vq.parse_address("um") == {"street": "um", "zip": ""} and vq.parse_address("") == {"street": "", "zip": ""}
    assert vq.address_words({"street": "7 Park Ave", "city": "Edgewater", "zip": "32132"}) == \
        "7 Park Ave, Edgewater, ZIP 3 2 1 3 2"
    s = desk_db.get_settings(env[0])
    q = {"place": list(MAP["7 park ave, edgewater, fl 32132"])}
    svc = {"code": "WIN-EXT", "name": "Exterior windows"}
    text = vq.times_text(s, svc, {}, r.SOLO, q, today=dt.date(2027, 3, 1), jobs_db=env[1],
                         windows_fn=lambda f, t: bf.windows(env[1], s, "WIN-EXT", r.SOLO, from_date=f, to_date=t))
    assert text.startswith("We'll already be working near you then") and "Tue 02 Mar" in text
    assert all(k.startswith("2027-03-02") for k in q["offered"])
