"""
crm_bids.py - AI Prowler CRM: public bids (2026-12-09, spec 9.11).

The bid sites to search (crm_bid_sources), the bids found (crm_bids), the
owner's Bid Scout settings, the work area check, the requirements screen,
the fit score, statuses, Today items and the hand-off to the Estimator
("Go after it"). No AI here - the Bid Scout agent (crm_bid_scout) finds the
sites and the bids and calls save_bid().

Rules (spec 9.11.9): the owner approves every bid site before it is searched;
a bid outside the work area never reaches Today and is never scored; the
official solicitation always wins over the agent's summary; nothing is ever
submitted, signed or registered by the CRM.
"""

from __future__ import annotations

import datetime
import json
import math
import re
from typing import Optional

from crm_db import CRMError, reading, transaction
from crm_schema import utcnow_iso

LEVELS = ("federal", "state", "county", "city", "school", "college", "district", "utility", "company", "contractor",
          "private")
# 2026-12-09 (David: "what about public companies, do they have their own bid sites?"): utility = public / co-op
# utilities and authorities; company = a large company's supplier (vendor) portal; contractor = a general
# contractor's bid board / sub-bid invitations; private = any other private buyer (hospital, property manager...).
READ_METHODS = ("api", "page", "email_alert", "manual")
SOURCE_STATUSES = ("proposed", "approved", "paused", "retired")
STATUSES = ("found", "reviewing", "pursuing", "estimating", "submitted", "won", "lost", "no_bid", "expired", "removed")
# 2026-12-15 (David: "add a delete button ... remove this and not list it again if found again"): "removed" keeps the
# bid's record, so the Bid Scout finding it again (same site and number, or the same number from another site / email)
# updates that record and it stays off every list. Any bid can be removed by hand - even one being worked on (David:
# "don't delete bids that were submitted and actively worked on unless the user hits trash/delete button manually");
# its status before is kept (crm_meta "bid_removed_from:<id>") so ↩ Put back restores it.
WORKED_STATUSES = ("pursuing", "estimating", "submitted")
OPEN_STATUSES = ("found", "reviewing")
REQ_KINDS = ("license", "insurance", "bond", "registration", "certification", "experience", "other")

SETTINGS = {                       # crm_meta key "bid_scout:<name>" -> default
    "on": "off",                   # the agent runs by itself (on / off)
    "trades": "",                  # comma list picked in the CRM (Settings > Trades & services); TRADE_CATALOG names
    "keywords": "",                # extra words to search for
    "home_zip": "",                # blank = the business address's ZIP
    "radius_miles": "50",
    "states": "",                  # comma list of state codes; blank = the home state
    "extra_areas": "",             # ZIP codes or county FIPS always inside
    "excluded_areas": "",          # ZIP codes or county FIPS never bid
    "multi_site": "all",           # all / any
    "no_site": "skip",             # skip / show
    "unknown_location": "show",    # show / skip
    "min_fit": "60",
    "min_days": "5",
    "size_min": "",
    "size_max": "",
    "refresh_days": "90",          # how often the site list is rebuilt
    # 2026-12-09 (David: "Can the bid scout run times be set like daily, weekly, monthly?"):
    "schedule": "daily",           # daily / weekdays / weekly / monthly - how often it searches
    "run_day": "",                 # weekly: mon..sun (default mon); monthly: 1-28 (default 1)
    # 2026-12-13 (David): a strong match gets its documents read (crm_bid_docs) - the fit at which the scout does it.
    "doc_read_fit": "75",          # 1-100, or off
}

SCHEDULES = ("daily", "weekdays", "weekly", "monthly")
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _run_day(s: dict) -> str:
    v = _s(s.get("run_day")).lower()
    if s.get("schedule") == "weekly":
        return v[:3] if v[:3] in WEEKDAYS else "mon"
    if s.get("schedule") == "monthly":
        return str(min(28, max(1, int(v)))) if v.isdigit() else "1"
    return ""


def _last_planned(s: dict, today: datetime.date) -> datetime.date | None:
    """The most recent day on or before today the schedule asks for a search (None: weekdays on a weekend)."""
    sch = s.get("schedule") or "daily"
    if sch == "weekdays":
        return today if today.weekday() < 5 else None
    if sch == "weekly":
        back = (today.weekday() - WEEKDAYS.index(_run_day(s))) % 7
        return today - datetime.timedelta(days=back)
    if sch == "monthly":
        d = int(_run_day(s))
        if today.day >= d:
            return today.replace(day=d)
        prev = today.replace(day=1) - datetime.timedelta(days=1)
        return prev.replace(day=d)
    return today


def search_due(s: dict, last_search: str, today: datetime.date | None = None) -> bool:
    """Is a scheduled search due? A search the PC missed (it was off on the day) runs at the next chance."""
    today = today or datetime.date.today()
    planned = _last_planned(s, today)
    if planned is None:
        return False
    return not last_search or last_search[:10] < planned.isoformat()


def next_search(s: dict, last_search: str, today: datetime.date | None = None) -> str:
    """The date of the next scheduled search (today when one is due), or '' when Bid Scout is off."""
    if s.get("on") != "on":
        return ""
    today = today or datetime.date.today()
    if search_due(s, last_search, today):
        return today.isoformat()
    for n in range(1, 62):
        d = today + datetime.timedelta(days=n)
        if _last_planned(s, d) == d:
            return d.isoformat()
    return ""


def schedule_words(s: dict) -> str:
    sch = s.get("schedule") or "daily"
    if sch == "weekly":
        return "every " + {"mon": "Monday", "tue": "Tuesday", "wed": "Wednesday", "thu": "Thursday", "fri": "Friday",
                           "sat": "Saturday", "sun": "Sunday"}[_run_day(s)]
    if sch == "monthly":
        d = int(_run_day(s))
        return f"every month on the {d}{'st' if d in (1, 21) else 'nd' if d in (2, 22) else 'rd' if d in (3, 23) else 'th'}"
    return "every weekday" if sch == "weekdays" else "every day"


def _s(v) -> str:
    return "" if v is None else str(v).strip()


# -- settings ----------------------------------------------------------------------------------

# Trades and services the owner can pick for the Bid Scout (2026-12-09, David: "add settings real trades and services
# ... allow the user to search more than one"). Each: (name, the words bids use for it, federal NAICS codes for SAM.gov).
# Picked names are saved in the "trades" setting (comma list); a name not in this list is the owner's own and is
# matched as typed.
TRADE_CATALOG = (
    ("Window cleaning", ("window cleaning", "window washing", "glass cleaning", "exterior glass"), ("561720", "561790")),
    ("Pressure washing", ("pressure washing", "power washing", "soft wash", "surface cleaning"), ("561790",)),
    ("Gutter cleaning", ("gutter cleaning", "gutters"), ("561790",)),
    ("Solar panel cleaning", ("solar panel cleaning", "solar cleaning"), ("561790",)),
    ("Janitorial / custodial", ("janitorial", "custodial", "cleaning services"), ("561720",)),
    ("Landscaping & lawn care", ("landscaping", "lawn", "mowing", "grounds maintenance"), ("561730",)),
    ("Tree service", ("tree trimming", "tree removal", "arborist"), ("561730",)),
    ("Irrigation", ("irrigation", "sprinkler"), ("561730",)),
    ("Pest control", ("pest control", "termite", "extermination"), ("561710",)),
    ("Painting", ("painting", "coatings"), ("238320",)),
    ("Roofing", ("roofing", "roof repair", "re-roof"), ("238160",)),
    ("Concrete", ("concrete", "sidewalk", "flatwork"), ("238110",)),
    ("Paving & asphalt", ("asphalt", "paving", "sealcoating"), ("237310",)),
    ("Parking lot sweeping & striping", ("parking lot sweeping", "pavement marking", "striping"), ("561790", "237310")),
    ("Flooring", ("flooring", "carpet", "floor covering", "ceramic tile"), ("238330",)),
    ("Electrical", ("electrical", "electrician", "lighting"), ("238210",)),
    ("Low voltage & data cabling", ("low voltage", "data cabling", "structured cabling", "fiber optic"), ("238210",)),
    ("Plumbing", ("plumbing", "plumber", "backflow"), ("238220",)),
    ("HVAC", ("hvac", "air conditioning", "heating", "mechanical maintenance"), ("238220",)),
    ("Doors, windows & glazing", ("window replacement", "door installation", "glazing", "storefront"), ("238150",)),
    ("Carpentry", ("carpentry", "millwork", "cabinets"), ("238350",)),
    ("Drywall & plaster", ("drywall", "plaster"), ("238310",)),
    ("Fencing", ("fencing", "fence"), ("238990",)),
    ("General contracting & renovation", ("renovation", "remodel", "general contractor", "construction services"),
     ("236220",)),
    ("Junk removal & hauling", ("junk removal", "hauling", "debris removal"), ("562111",)),
    ("Snow removal", ("snow removal", "snow plowing"), ("561790",)),
    ("Security & alarm systems", ("security systems", "alarm", "cctv", "access control"), ("561621",)),
    ("Signage", ("signage",), ("339950",)),
    ("IT support & computer services", ("it support", "computer services", "managed services", "help desk"),
     ("541512", "541519")),
    ("Software", ("software", "saas", "software licenses"), ("541511", "513210")),
)
_CATALOG = {n.lower(): (n, w, c) for n, w, c in TRADE_CATALOG}
MAX_TRADES = 25


def _trade_list(v) -> list:
    """'Window cleaning, pressure washing\\nRoofing' -> ['Window cleaning', 'Pressure washing', 'Roofing'] (catalog
    spelling when it is one, no repeats)."""
    out, seen = [], set()
    for t in re.split(r"[,\n;]+", _s(v)):
        t = re.sub(r"\s+", " ", t).strip()
        if not t or t.lower() in seen:
            continue
        seen.add(t.lower())
        out.append(_CATALOG.get(t.lower(), (t,))[0])
    return out


def chosen_trades(s: dict) -> list:
    """The trades and services picked in the CRM (Settings tab > Trades & services). Only these - the Jobs app's
    service types are never used (2026-12-09, David: "Don't use the job service types just pull from the settings")."""
    return _trade_list(s.get("trades"))


def trade_words(s: dict) -> list:
    """The words a bid is matched on: each picked trade's own words (or the trade as typed) plus the extra keywords."""
    keys = []
    for t in chosen_trades(s):
        keys += list(_CATALOG[t.lower()][1]) if t.lower() in _CATALOG else [t.lower()]
    keys += [k.strip().lower() for k in _s(s.get("keywords")).split(",") if k.strip()]
    return list(dict.fromkeys(k for k in keys if k))


def trade_naics(s: dict) -> tuple:
    """Federal NAICS codes for the picked trades (SAM.gov search); () when none of them is in the catalog."""
    codes = []
    for t in chosen_trades(s):
        codes += list(_CATALOG.get(t.lower(), ("", (), ()))[2])
    return tuple(dict.fromkeys(codes))


def get_settings(db: str) -> dict:
    with reading(db) as conn:
        have = {r["key"][len("bid_scout:"):]: r["value"] for r in
                conn.execute("SELECT key, value FROM crm_meta WHERE key LIKE 'bid_scout:%'")}
    return {k: have.get(k, d) for k, d in SETTINGS.items()}


def save_settings(db: str, **changes) -> dict:
    if "run_day" in changes:                        # "1st", "15th", "Monday" -> "1", "15", "mon"
        rd = re.sub(r"^(\d+)(st|nd|rd|th)$", r"\1", _s(changes["run_day"]).lower())
        changes["run_day"] = rd if rd.isdigit() else rd[:3]
    if "trades" in changes:                         # tidy: catalog spelling, no repeats, at most MAX_TRADES
        tl = _trade_list(changes["trades"])
        if len(tl) > MAX_TRADES:
            raise CRMError(f"Pick at most {MAX_TRADES} trades and services.")
        if any(len(t) > 60 for t in tl):
            raise CRMError("Keep each trade or service under 60 characters.")
        changes["trades"] = ", ".join(tl)
    bad = set(changes) - set(SETTINGS)
    if bad:
        raise CRMError(f"Unknown Bid Scout setting(s): {', '.join(sorted(bad))}. Settings: {', '.join(SETTINGS)}.")
    for k, v in changes.items():
        v = _s(v)
        if k in ("radius_miles", "min_fit", "min_days", "refresh_days", "size_min", "size_max") and v and \
                not re.fullmatch(r"\d+(\.\d+)?", v):
            raise CRMError(f"{k} must be a number.")
        if k == "doc_read_fit" and v.lower() != "off" and not (v.isdigit() and 1 <= int(v) <= 100):
            raise CRMError("doc_read_fit is a fit from 1 to 100, or off.")
        if k == "on" and v not in ("on", "off"):
            raise CRMError("on must be on or off.")
        if k == "multi_site" and v not in ("all", "any"):
            raise CRMError("multi_site must be all or any.")
        if k == "no_site" and v not in ("skip", "show"):
            raise CRMError("no_site must be skip or show.")
        if k == "unknown_location" and v not in ("show", "skip"):
            raise CRMError("unknown_location must be show or skip.")
        if k == "home_zip" and v and not re.fullmatch(r"\d{5}", v):
            raise CRMError("home_zip is a 5-digit ZIP code.")
        if k == "states" and v and not all(re.fullmatch(r"[A-Za-z]{2}", x.strip()) for x in v.split(",")):
            raise CRMError("states is a comma list of 2-letter state codes, for example FL, GA.")
        if k == "schedule" and v.lower() not in SCHEDULES:
            raise CRMError("schedule must be daily, weekdays, weekly or monthly.")
        if k == "run_day" and v:
            sch = _s(changes.get("schedule")).lower() or get_settings(db)["schedule"]
            if sch == "weekly" and v.lower()[:3] not in WEEKDAYS:
                raise CRMError("For a weekly search, run_day is a day of the week, like Monday.")
            if sch == "monthly" and not (v.isdigit() and 1 <= int(v) <= 28):
                raise CRMError("For a monthly search, run_day is a day of the month from 1 to 28.")
            if sch in ("daily", "weekdays"):
                raise CRMError(f"A {sch} search has no run day; pick weekly or monthly first.")
    with transaction(db) as conn:
        for k, v in changes.items():
            v = _s(v).lower() if k == "doc_read_fit" else _s(v).upper() if k == "states" else _s(v).lower()[:3] if k == "run_day" and not _s(v).isdigit() \
                else _s(v).lower() if k == "schedule" else _s(v)
            conn.execute("INSERT INTO crm_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET"
                         " value = excluded.value", (f"bid_scout:{k}", v))
    if {"home_zip", "radius_miles", "states", "extra_areas", "excluded_areas", "multi_site", "no_site",
        "unknown_location", "trades", "keywords"} & set(changes):       # trades change the fit score too
        recheck_area(db)
    return get_settings(db)


# -- location ---------------------------------------------------------------------------------

def _geo():
    import os
    import sys
    app = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if app not in sys.path:
        sys.path.append(app)
    from compliance import geo, schema
    return geo, schema


def _locate(db: str, zip_code: str = "", address: str = "") -> dict:
    """{lat, lon, state_code, county_fips, county_name, zip} for a ZIP or address - cached in crm_meta geo:<key>."""
    key = f"geo:{_s(zip_code) or _s(address).lower()}"
    with reading(db) as conn:
        r = conn.execute("SELECT value FROM crm_meta WHERE key = ?", (key,)).fetchone()
    if r:
        return json.loads(r["value"])
    geo, schema = _geo()
    conn = schema.connect(db)
    try:
        loc = geo.resolve_location(conn, address=address or None, zip_code=zip_code or None)
    finally:
        conn.close()
    out = {k: loc.get(k) for k in ("lat", "lon", "state_code", "county_fips", "county_name", "zip", "place_name")}
    if out.get("lat") is not None:
        with transaction(db) as conn:
            conn.execute("INSERT INTO crm_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET"
                         " value = excluded.value", (key, json.dumps(out)))
    return out


def _miles(a, b) -> float:
    lat1, lon1, lat2, lon2 = map(math.radians, (float(a["lat"]), float(a["lon"]), float(b["lat"]), float(b["lon"])))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return round(3958.8 * 2 * math.asin(math.sqrt(h)), 1)


def home(db: str, settings: dict | None = None) -> dict:
    s = settings or get_settings(db)
    z = s.get("home_zip") or ""
    if not z:
        geo, schema = _geo()
        conn = schema.connect(db)
        try:
            z = geo.parse_zip(schema.get_setting(conn, "business:address")) or ""
        finally:
            conn.close()
    if not z:
        return {}
    loc = _locate(db, zip_code=z)
    loc["zip"] = z
    return loc


def area_check(db: str, bid: dict, settings: dict | None = None) -> dict:
    """{area_status, area_reason, distance_miles, site_lat, site_lon, site_state, site_county}. Order: state, excluded,
    extra, radius (spec 9.11.10)."""
    s = settings or get_settings(db)
    sites = bid.get("sites") or [{k[5:]: bid.get(k) for k in ("site_address", "site_city", "site_county",
                                                                "site_state", "site_zip")}]
    sites = [x for x in sites if any(_s(v) for v in x.values())]
    if not sites:
        st = "no_site"
        return {"area_status": st, "area_reason": "No worksite (supplies or remote work)"
                + (" - skipped by your setting" if s["no_site"] == "skip" else ""), "distance_miles": None}
    h = home(db, s)
    if not h.get("lat"):
        return {"area_status": "unknown", "area_reason": "Set your home ZIP code (crm_bid_settings) to check the area",
                "distance_miles": None}
    states = [x.strip().upper() for x in (s["states"] or h.get("state_code") or "").split(",") if x.strip()]
    extra = {x.strip() for x in s["extra_areas"].split(",") if x.strip()}
    excluded = {x.strip() for x in s["excluded_areas"].split(",") if x.strip()}
    radius = float(s["radius_miles"] or 50)
    results = []
    for site in sites:
        z = _s(site.get("zip"))[:5]
        addr = ", ".join(_s(site.get(k)) for k in ("address", "city", "state") if _s(site.get(k)))
        loc = _locate(db, zip_code=z) if z else (_locate(db, address=addr + (" " + z if z else "")) if addr else {})
        st = (_s(site.get("state")) or _s(loc.get("state_code"))).upper()[:2]
        county = loc.get("county_fips")
        where = ", ".join(x for x in (_s(site.get("city")) or loc.get("place_name"), st) if x) or z
        if not loc.get("lat") and not st:
            results.append(("unknown", "Location not found - check before pursuing", None, loc, st, county))
            continue
        if st and states and st not in states:
            results.append(("outside", f"{where} is in {st}; you bid in {', '.join(states)} only", None, loc, st, county))
            continue
        if (z and z in excluded) or (county and county in excluded):
            results.append(("outside", f"{where} is in an area you excluded", None, loc, st, county))
            continue
        if (z and z in extra) or (county and county in extra):
            results.append(("inside", f"{where} is one of your extra areas", None, loc, st, county))
            continue
        if not loc.get("lat"):
            results.append(("unknown", f"{where}: distance not found - check before pursuing", None, loc, st, county))
            continue
        d = _miles(h, loc)
        if d > radius:
            results.append(("outside", f"{where} is {d:g} miles away; your limit is {radius:g}", d, loc, st, county))
        else:
            results.append(("inside", f"{where} is {d:g} miles from {h.get('zip')}", d, loc, st, county))
    kinds = [r[0] for r in results]
    if "unknown" in kinds and "outside" not in kinds:
        pick = next(r for r in results if r[0] == "unknown")
    elif s["multi_site"] == "any":
        pick = next((r for r in results if r[0] == "inside"), results[0])
    else:
        pick = next((r for r in results if r[0] == "outside"), results[0])
    status, reason, dist, loc, st, county = pick
    return {"area_status": status, "area_reason": reason, "distance_miles": dist, "site_lat": loc.get("lat"),
            "site_lon": loc.get("lon"), "site_state": st or None, "site_county": loc.get("county_name") or None}


# -- the agency's area when a bid lists no worksite (2026-12-14, David: "build that fallback, so bids with no worksite
# use the agency's area") - VendorLink and many listing pages never give a worksite, so those bids were hidden ----------

SITE_KEYS = ("site_address", "site_city", "site_county", "site_state", "site_zip")
AGENCY_WORDS = "Worksite not listed - using the agency's area: "


def _city_zip(db: str, city: str, state: str) -> str:
    """A ZIP code for a city (its first post code on Zippopotam.us), cached in crm_meta; "" when not found."""
    import urllib.parse
    city, state = _s(city), _s(state).upper()[:2]
    if not city or not re.fullmatch(r"[A-Z]{2}", state):
        return ""
    key = f"cityzip:{state}:{city.lower()}"
    with reading(db) as conn:
        r = conn.execute("SELECT value FROM crm_meta WHERE key = ?", (key,)).fetchone()
    if r:
        return r["value"] or ""
    geo, _schema = _geo()
    data = geo.FETCH(geo.ZIPPO + f"{state.lower()}/{urllib.parse.quote(city.lower())}")
    places = ((data or {}).get("places") or []) if isinstance(data, dict) else []
    z = _s((places[0] or {}).get("post code"))[:5] if places else ""
    if not re.fullmatch(r"\d{5}", z):
        return ""
    with transaction(db) as conn:
        conn.execute("INSERT INTO crm_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET"
                     " value = excluded.value", (key, z))
    return z


def agency_site(db: str, area) -> dict:
    """Where the agency is, from its bid site's area - "DeLand, Volusia County, FL 32720", "Cape Canaveral, FL" or
    "Brevard County, FL" -> {site_city, site_county, site_state, site_zip} (only what is known). A city with no ZIP
    gets the city's ZIP looked up; a county alone stays a county (the area check then says "check before pursuing")."""
    text = _s(area)
    if not text:
        return {}
    geo, _schema = _geo()
    z = geo.parse_zip(text) or ""
    parts = [p.strip() for p in re.sub(r"\b\d{5}(?:-\d{4})?\b", "", text).split(",") if p.strip()]
    state = next((p.upper() for p in reversed(parts) if re.fullmatch(r"[A-Za-z]{2}", p)), "")
    county = next((p for p in parts if re.search(r"\b(county|parish)\b", p, re.I)), "")
    city = next((p for p in parts if p != county and p.upper() != state), "")
    if not z and city and state:
        z = _city_zip(db, city, state)
    out = {"site_city": city, "site_county": county, "site_state": state, "site_zip": z}
    return {k: v for k, v in out.items() if v}


# 2026-12-15 (David: "why do we have 2 pressure washing from the same port, they look like copies"): the same
# solicitation from a site's page and from an alert email (or two sites) is one bid. And a bid alert email from a shared
# platform (VendorLink, DemandStar ...) can announce any agency's bid - so a bid takes a site's area only when it is that
# site's own agency; otherwise the agency's own city and state (the AI gives them) say where it is.
_AGENCY_STOP = {"city", "county", "of", "the", "and", "board", "commission", "commissioners", "department", "dept",
                "purchasing", "procurement", "division", "office", "services", "via", "inc", "town", "village", "state",
                "florida", "public", "authority", "district", "school", "schools", "contracts", "vendorlink",
                "demandstar", "opengov", "bidnet", "direct", "bonfire", "active", "bids", "bid", "postings", "portal"}


def _agency_words(name) -> set:
    return {w for w in re.findall(r"[a-z0-9]{3,}", re.sub(r"\([^)]*\)", " ", _s(name)).lower()) if w not in _AGENCY_STOP}


def same_agency(a, b) -> bool:
    """Two agency names for the same buyer ("Canaveral Port Authority" / "Canaveral Port Authority (VendorLink)")."""
    wa, wb = _agency_words(a), _agency_words(b)
    return bool(wa and wb and (wa & wb))


def _norm_ref(ref) -> str:
    """A solicitation number to compare (RFP-27-2 = rfp272); "" for a link or a number too short to trust."""
    r = _s(ref)
    if re.match(r"^https?://", r, re.I):
        return ""
    n = re.sub(r"[^a-z0-9]", "", r.lower())
    return n if len(n) >= 4 and re.search(r"\d", n) else ""


def _has_site(f: dict, sites) -> bool:
    return any(_s(f.get(k)) for k in SITE_KEYS) or any(
        any(_s(v) for v in x.values()) for x in (sites or []) if isinstance(x, dict))


# -- requirements and score -------------------------------------------------------------------------

def _credentials(db: str) -> list:
    geo, schema = _geo()
    from compliance import credentials
    conn = schema.connect(db)
    try:
        return credentials.list_credentials(conn)
    finally:
        conn.close()


def _amount(v) -> Optional[float]:
    m = re.search(r"\$?\s*([\d,]+(?:\.\d+)?)\s*(k|m|million|thousand)?", _s(v), re.I)
    if not m:
        return None
    n = float(m.group(1).replace(",", ""))
    mult = (m.group(2) or "").lower()
    return n * (1_000_000 if mult in ("m", "million") else 1_000 if mult in ("k", "thousand") else 1)


def screen_requirements(db: str, reqs: list) -> list:
    """Each requirement marked met yes / no / unknown against the credentials on file - the shared check
    (compliance.screen), so the Estimator's Bid Package agent says the same thing."""
    _geo()
    from compliance import screen
    return [{k: r[k] for k in ("item", "kind", "amount", "met", "why")} for r in screen.screen(_credentials(db), reqs)]


def _words(text) -> set:
    return set(re.findall(r"[a-z]{3,}", _s(text).lower()))


def score(bid: dict, settings: dict, now: datetime.date | None = None) -> tuple[int, str]:
    """(0-100, reason). Trade match 35, distance 20, time 15, requirements 20, size 10, minus red flags."""
    now = now or datetime.date.today()
    keys = trade_words(settings)          # each picked trade's own words + extra keywords (2026-12-09)
    text = f"{bid.get('title')} {bid.get('scope')}".lower()
    hits = [k for k in keys if k and k in text] or [k for k in keys if k and _words(k) <= _words(text)]
    parts, pts = [], 0
    trade = 35 if hits else 0
    pts += trade
    parts.append(f"trade: {', '.join(hits[:3])}" if hits else "no trade words matched")
    if bid.get("distance_miles") is not None:
        r = float(settings["radius_miles"] or 50) or 50
        d = max(0.0, 1 - float(bid["distance_miles"]) / r)
        pts += round(20 * d)
        parts.append(f"{bid['distance_miles']:g} mi")
    elif bid.get("area_status") == "inside":
        pts += 15
    due = _s(bid.get("due_at"))[:10]
    if due:
        days = (datetime.date.fromisoformat(due) - now).days
        mn = int(float(settings["min_days"] or 5))
        pts += 15 if days >= 14 else (round(15 * (days - mn) / max(14 - mn, 1)) if days >= mn else 0)
        parts.append(f"due in {days} days" + (" - too soon" if days < mn else ""))
    reqs = bid.get("requirements") or []
    if reqs:
        yes = sum(1 for r in reqs if r["met"] == "yes")
        no = [r for r in reqs if r["met"] == "no"]
        pts += round(20 * yes / len(reqs))
        parts.append(f"requirements {yes}/{len(reqs)} met")       # 2026-12-16: against Licenses, insurance & bonds
        if no:
            pts -= 10
            parts.append("missing: " + "; ".join(r["item"][:40] for r in no[:2]))
    else:
        pts += 10
    size = bid.get("size_estimate")
    lo, hi = _amount(settings.get("size_min")), _amount(settings.get("size_max"))
    if size not in (None, ""):
        v = _amount(size)
        if v is not None and (lo is None or v >= lo) and (hi is None or v <= hi):
            pts += 10
        elif v is not None:
            parts.append("size outside your range")
    else:
        pts += 5
    pre = _s(bid.get("prebid_at"))[:10]
    if bid.get("prebid_mandatory") and pre and pre < now.isoformat():
        pts -= 25
        parts.append("mandatory pre-bid meeting already past")
    return max(0, min(100, int(pts))), "; ".join(parts)


# -- sources ----------------------------------------------------------------------------------------

_SECRET_COLS = ("login_secret", "api_key_secret")


def _public_source(r) -> dict:
    """A bid site without its encrypted password / API key - just whether each is saved (2026-12-09)."""
    d = dict(r)
    d["has_password"] = bool(d.pop("login_secret", None))
    d["has_api_key"] = bool(d.pop("api_key_secret", None))
    d.setdefault("login_user", None)
    d.setdefault("login_note", None)
    return d


def list_sources(db: str, status: str = "") -> list:
    sql, args = "SELECT * FROM crm_bid_sources", []
    if status:
        sql += " WHERE status = ?"
        args.append(status)
    with reading(db) as conn:
        return [_public_source(r) for r in conn.execute(sql + " ORDER BY status, level, name", args)]


def set_source_login(db: str, source_id: int, login_user=None, password=None, api_key=None, login_note=None,
                     clear_password: bool = False, clear_api_key: bool = False, actor: str = "owner") -> dict:
    """Save a bid site's account user name, note and / or API key. None or '' leaves a value as it is; clear_* removes
    it. The API key is encrypted (crm_secrets) - the Bid Scout uses it (SAM.gov). 2026-12-12: passwords are no longer
    kept (nothing signs in to a site); a password is refused and clear_password just erases any old one."""
    import crm_secrets
    if password:
        raise CRMError("AI-Prowler doesn't keep site passwords - the Bid Scout never signs in to sites. Keep the password in your password manager; save the user name and any API key here.")
    get_source(db, source_id)
    sets, args = [], []
    if login_user is not None:
        sets.append("login_user = ?")
        args.append(_s(login_user) or None)
    if login_note is not None:
        sets.append("login_note = ?")
        args.append(_s(login_note) or None)
    try:
        if clear_password:
            sets.append("login_secret = NULL")
        if clear_api_key:
            sets.append("api_key_secret = NULL")
        elif api_key:
            sets.append("api_key_secret = ?")
            args.append(crm_secrets.protect(_s(api_key)))
    except crm_secrets.SecretError as e:
        raise CRMError(str(e)) from None
    if not sets:
        raise CRMError("Nothing to change.")
    with transaction(db) as conn:
        conn.execute(f"UPDATE crm_bid_sources SET {', '.join(sets)}, last_edited_by = ?, last_edited_at = ?"
                     " WHERE source_id = ?", (*args, actor, utcnow_iso(), int(source_id)))
    return get_source(db, source_id)


def source_login(db: str, source_id: int) -> dict:
    """The site's account user name, note and API key unlocked - owner / manager only, never logged. (No password:
    none is kept since 2026-12-12.)"""
    import crm_secrets
    with reading(db) as conn:
        r = conn.execute("SELECT * FROM crm_bid_sources WHERE source_id = ?", (int(source_id),)).fetchone()
    if r is None:
        raise CRMError(f"No bid site #{source_id}.")
    r = dict(r)
    out = {"source_id": r["source_id"], "name": r["name"], "url": r["url"], "login_user": r.get("login_user") or "",
           "login_note": r.get("login_note") or "", "api_key": "", "problem": ""}
    try:
        out["api_key"] = crm_secrets.unprotect(r.get("api_key_secret") or "")
    except crm_secrets.SecretError as e:
        out["problem"] = str(e)
    return out


def add_source(db: str, name: str, url: str, level: str = "county", read_method: str = "page", area: str = "",
               why: str = "", status: str = "proposed", actor: str = "owner") -> dict:
    if not _s(name) or not re.match(r"^https?://", _s(url)):
        raise CRMError("A bid site needs a name and its web address (https://...).")
    if level not in LEVELS:
        raise CRMError(f"level must be one of: {', '.join(LEVELS)}.")
    if read_method not in READ_METHODS:
        raise CRMError(f"read_method must be one of: {', '.join(READ_METHODS)}.")
    if status not in SOURCE_STATUSES:
        raise CRMError(f"status must be one of: {', '.join(SOURCE_STATUSES)}.")
    now = utcnow_iso()
    with transaction(db) as conn:
        r = conn.execute("SELECT source_id FROM crm_bid_sources WHERE url = ?", (_s(url),)).fetchone()
        if r:
            return {**get_source(db, r["source_id"], conn), "already": True}
        sid = conn.execute("INSERT INTO crm_bid_sources (name, level, url, read_method, area, why, status, created_by,"
                           " created_at, last_edited_by, last_edited_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                           (_s(name), level, _s(url), read_method, _s(area) or None, _s(why) or None, status, actor,
                            now, actor, now)).lastrowid
    return get_source(db, sid)


def get_source(db: str, source_id: int, conn=None) -> dict:
    if conn is None:
        with reading(db) as c:
            return get_source(db, source_id, c)
    r = conn.execute("SELECT * FROM crm_bid_sources WHERE source_id = ?", (int(source_id),)).fetchone()
    if r is None:
        raise CRMError(f"No bid site #{source_id}.")
    return _public_source(r)


def set_source_area(db: str, source_id: int, area: str, actor: str = "owner") -> dict:
    """Change a bid site's area (where the agency is, e.g. "Cape Canaveral, FL 32920") and move its open bids that list
    no worksite to that area now (a worksite the owner set is kept). Returns the site + bids_updated."""
    get_source(db, source_id)
    area = _s(area)
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bid_sources SET area = ?, last_edited_by = ?, last_edited_at = ? WHERE source_id = ?",
                     (area or None, actor, utcnow_iso(), int(source_id)))
    site = agency_site(db, area)
    s = get_settings(db)
    with reading(db) as conn:
        rows = [_decode(r) for r in conn.execute(
            "SELECT * FROM crm_bids WHERE source_id = ? AND status IN ('found', 'reviewing') AND"
            " COALESCE(location_from, '') <> 'owner' AND (location_from = 'agency' OR area_status = 'no_site')",
            (int(source_id),))]
    for b in rows:
        vals = {k: site.get(k) for k in SITE_KEYS}
        a = area_check(db, {**b, **vals, "sites": None}, s)
        if site and a.get("area_reason"):
            a["area_reason"] = AGENCY_WORDS + a["area_reason"]
        fit, why = (score({**b, **vals, **a}, s) if a["area_status"] in ("inside", "unknown") else (None, None))
        with transaction(db) as conn:
            conn.execute("UPDATE crm_bids SET site_address = ?, site_city = ?, site_county = ?, site_state = ?,"
                         " site_zip = ?, location_from = ?, area_status = ?, area_reason = ?, distance_miles = ?,"
                         " site_lat = ?, site_lon = ?, fit_score = ?, fit_reason = ? WHERE bid_id = ?",
                         (*vals.values(), "agency" if site else "bid", a["area_status"], a["area_reason"],
                          a.get("distance_miles"), a.get("site_lat"), a.get("site_lon"), fit, why, b["bid_id"]))
    return {**get_source(db, source_id), "bids_updated": len(rows)}


def set_source_status(db: str, source_id: int, status: str, actor: str = "owner", read_method: str = "") -> dict:
    if status not in SOURCE_STATUSES:
        raise CRMError(f"status must be one of: {', '.join(SOURCE_STATUSES)}.")
    if read_method and read_method not in READ_METHODS:
        raise CRMError(f"read_method must be one of: {', '.join(READ_METHODS)}.")
    get_source(db, source_id)
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bid_sources SET status = ?, read_method = COALESCE(NULLIF(?, ''), read_method),"
                     " last_edited_by = ?, last_edited_at = ? WHERE source_id = ?",
                     (status, read_method, actor, utcnow_iso(), int(source_id)))
    return get_source(db, source_id)


# -- bids -------------------------------------------------------------------------------------------

BID_FIELDS = ("title", "agency", "url", "posted_at", "due_at", "prebid_at", "prebid_mandatory", "location", "scope",
              "contact", "site_address", "site_city", "site_county", "site_state", "site_zip", "location_from")


def _decode(r) -> dict:
    d = dict(r)
    for k in ("requirements", "contact"):
        try:
            d[k] = json.loads(d[k]) if d.get(k) else ([] if k == "requirements" else {})
        except ValueError:
            pass
    return d


def get_bid(db: str, bid_id: int) -> dict:
    with reading(db) as conn:
        r = conn.execute("SELECT * FROM crm_bids WHERE bid_id = ?", (int(bid_id),)).fetchone()
    if r is None:
        raise CRMError(f"No bid #{bid_id}.")
    return _decode(r)


def save_bid(db: str, source_id: Optional[int], raw: dict, settings: dict | None = None, actor: str = "bid_scout") -> dict:
    """Add or update one bid found by the agent (or typed in). Returns {bid_id, new, changed, area_status, fit_score}.
    A bid already being pursued keeps its status; a changed due date or addendum is flagged."""
    s = settings or get_settings(db)
    title = _s(raw.get("title"))
    ext = _s(raw.get("external_ref") or raw.get("solicitation_no") or raw.get("url"))
    if not title or not ext:
        raise CRMError("A bid needs a title and a solicitation number or link.")
    f = {k: raw.get(k) for k in BID_FIELDS if raw.get(k) not in (None, "")}
    if isinstance(f.get("contact"), (dict, list)):
        f["contact"] = json.dumps(f["contact"])
    f["prebid_mandatory"] = 1 if raw.get("prebid_mandatory") in (True, 1, "1", "yes", "true") else 0
    for k in ("due_at", "posted_at", "prebid_at"):
        if f.get(k):
            f[k] = _s(f[k])[:25]
    reqs = screen_requirements(db, raw.get("requirements") or [])
    if not _has_site(f, raw.get("sites")):                   # no worksite listed: where the agency is
        site = {}
        ac, ast = _s(raw.get("agency_city")), _s(raw.get("agency_state")).upper()[:2]
        if ac or re.fullmatch(r"[A-Z]{2}", ast):
            site = agency_site(db, ", ".join(x for x in (ac, ast) if x))
        elif source_id:                                         # the site's area - only for the site's own agency
            try:
                src = get_source(db, source_id)
            except CRMError:
                src = {}
            if src and (not f.get("agency") or same_agency(f.get("agency"), src.get("name"))):
                site = agency_site(db, src.get("area"))
        if site:
            f.update(site)
            f["location_from"] = "agency"
    area = area_check(db, {**f, "sites": raw.get("sites")}, s)
    if f.get("location_from") == "agency" and area.get("area_reason"):
        area["area_reason"] = AGENCY_WORDS + area["area_reason"]
    now = utcnow_iso()
    with transaction(db) as conn:
        old = conn.execute("SELECT * FROM crm_bids WHERE COALESCE(source_id, -1) = COALESCE(?, -1) AND external_ref = ?",
                           (source_id, ext)).fetchone()
        cross = False
        nref = _norm_ref(ext)
        if old is None and nref:                                  # the same solicitation from another site or an email
            for r in conn.execute("SELECT * FROM crm_bids WHERE COALESCE(source_id, -1) <> COALESCE(?, -1)", (source_id,)):
                if _norm_ref(r["external_ref"]) == nref and same_agency(r["agency"], f.get("agency") or title):
                    old, cross = r, True
                    break
        if old is None:
            bid_id = conn.execute(
                f"INSERT INTO crm_bids (source_id, external_ref, {', '.join(f)}, requirements, found_at, last_edited_by,"
                f" last_edited_at) VALUES (?, ?, {', '.join('?' * len(f))}, ?, ?, ?, ?)",
                (source_id, ext, *f.values(), json.dumps(reqs), now, actor, now)).lastrowid
            new, changed = True, False
        else:
            bid_id, new = old["bid_id"], False
            changed = bool((f.get("due_at") and f["due_at"] != old["due_at"]) or
                           (raw.get("addendum") and _s(raw.get("addendum")) not in _s(old["scope"])))
            if old["location_from"] == "owner":            # the owner fixed the worksite: keep it on every re-read
                for k in (*SITE_KEYS, "location_from"):
                    f.pop(k, None)
                area = {}
            req_json = json.dumps(reqs)
            if cross:                                         # the other copy only fills what this bid doesn't have
                f = {k: val for k, val in f.items() if old[k] in (None, "") and k != "prebid_mandatory"}
                if any(_s(old[k]) for k in SITE_KEYS):
                    for k in (*SITE_KEYS, "location_from"):
                        f.pop(k, None)
                    area = {}
                if old["requirements"] not in (None, "", "[]"):
                    req_json = old["requirements"]
            sets = "".join(f"{k} = ?, " for k in f)
            conn.execute(f"UPDATE crm_bids SET {sets}requirements = ?, changed_at = CASE WHEN ? THEN ? ELSE"
                         f" changed_at END, last_edited_by = ?, last_edited_at = ?, version = version + 1 WHERE bid_id = ?",
                         (*f.values(), req_json, 1 if changed else 0, now, actor, now, bid_id))
        if area:
            conn.execute("UPDATE crm_bids SET area_status = ?, area_reason = ?, distance_miles = ?, site_lat = ?,"
                         " site_lon = ?, site_state = COALESCE(site_state, ?), site_county = COALESCE(site_county, ?)"
                         " WHERE bid_id = ?", (area["area_status"], area["area_reason"], area.get("distance_miles"),
                                               area.get("site_lat"), area.get("site_lon"), area.get("site_state"),
                                               area.get("site_county"), bid_id))
        if source_id and not cross:
            conn.execute("UPDATE crm_bid_sources SET found_count = found_count + ? WHERE source_id = ?",
                         (1 if new else 0, source_id))
    b = get_bid(db, bid_id)
    if b["area_status"] in ("inside", "unknown"):
        fit, why = score({**b, "size_estimate": raw.get("size_estimate")}, s)
    else:
        fit, why = None, None                             # outside the work area: never scored
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bids SET fit_score = ?, fit_reason = ? WHERE bid_id = ?", (fit, why, bid_id))
    return {"bid_id": bid_id, "new": new, "changed": changed, "area_status": b["area_status"], "fit_score": fit}


def _bare(b: dict, docs: dict) -> bool:
    """A bid nobody has done anything with: new, no documents, no lead / deal / estimate."""
    return (b["status"] == "found" and not docs.get(b["bid_id"]) and not b.get("doc_status")
            and not any(b.get(k) for k in ("lead_id", "deal_id", "estimate_id", "estimator_bid_id")))


def merge_duplicates(db: str) -> int:
    """Copies of one solicitation saved before 2026-12-15 (same number, same agency, different site): the copy nobody has
    touched is removed - the one with documents, a status or an estimate stays. Returns how many were removed."""
    try:
        import crm_bid_docs
        docs = crm_bid_docs.doc_counts(db)
    except Exception:  # noqa: BLE001
        docs = {}
    with reading(db) as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM crm_bids ORDER BY bid_id")]
    groups, drop = {}, []
    for b in rows:
        n = _norm_ref(b["external_ref"])
        if not n:
            continue
        twin = next((k for k in groups.setdefault(n, []) if same_agency(k["agency"], b["agency"])), None)
        if twin is None:
            groups[n].append(b)
        elif _bare(b, docs):
            drop.append(b["bid_id"])
        elif _bare(twin, docs):
            drop.append(twin["bid_id"])
            groups[n][groups[n].index(twin)] = b
    if drop:
        with transaction(db) as conn:
            conn.executemany("DELETE FROM crm_bids WHERE bid_id = ?", [(i,) for i in drop])
    return len(drop)


def set_agency_location(db: str, bid_id: int, city: str, state: str, settings: dict | None = None) -> dict:
    """Where a bid with no worksite is: its agency's city and state (the Bid Scout looked them up). Area and fit again."""
    s = settings or get_settings(db)
    b = get_bid(db, bid_id)
    site = agency_site(db, ", ".join(x for x in (_s(city), _s(state).upper()[:2]) if x))
    if not site or b.get("location_from") == "owner":
        return b
    vals = {k: site.get(k) for k in SITE_KEYS}
    a = area_check(db, {**b, **vals, "sites": None}, s)
    if a.get("area_reason"):
        a["area_reason"] = AGENCY_WORDS + a["area_reason"]
    fit, why = (score({**b, **vals, **a}, s) if a["area_status"] in ("inside", "unknown") else (None, None))
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bids SET site_address = ?, site_city = ?, site_county = ?, site_state = ?, site_zip = ?,"
                     " location_from = 'agency', area_status = ?, area_reason = ?, distance_miles = ?, site_lat = ?,"
                     " site_lon = ?, fit_score = ?, fit_reason = ? WHERE bid_id = ?",
                     (*vals.values(), a["area_status"], a["area_reason"], a.get("distance_miles"), a.get("site_lat"),
                      a.get("site_lon"), fit, why, int(bid_id)))
    return get_bid(db, bid_id)


def recheck_area(db: str) -> int:
    """After the work area changes: re-check bids still found / reviewing (pursued bids never change)."""
    s = get_settings(db)
    with reading(db) as conn:
        rows = [_decode(r) for r in conn.execute("SELECT * FROM crm_bids WHERE status IN ('found','reviewing')")]
    n = 0
    for b in rows:
        area = area_check(db, b, s)
        fit, why = (score(b | area, s) if area["area_status"] in ("inside", "unknown") else (None, None))
        with transaction(db) as conn:
            conn.execute("UPDATE crm_bids SET area_status = ?, area_reason = ?, distance_miles = ?, fit_score = ?,"
                         " fit_reason = ? WHERE bid_id = ?", (area["area_status"], area["area_reason"],
                                                               area.get("distance_miles"), fit, why, b["bid_id"]))
        n += 1
    return n


READY_STATUSES = OPEN_STATUSES + WORKED_STATUSES     # bids still worth a decision


def rescreen_bids(db: str) -> int:
    """After the licenses, insurance or bonds change (2026-12-16, David): each open or worked bid's requirements are
    checked again against what's on file; bids still found / reviewing are scored again too (a pursued bid's score
    never changes, like recheck_area). Returns how many bids were re-checked."""
    s = get_settings(db)
    q = ",".join("?" * len(READY_STATUSES))
    with reading(db) as conn:
        rows = [_decode(r) for r in conn.execute(f"SELECT * FROM crm_bids WHERE status IN ({q})", READY_STATUSES)]
    n = 0
    for b in rows:
        reqs = [{k: r.get(k) for k in ("item", "kind", "amount")} for r in (b.get("requirements") or [])
                if isinstance(r, dict)]
        new = screen_requirements(db, reqs) if reqs else []
        fit, why = b.get("fit_score"), b.get("fit_reason")
        if b["status"] in OPEN_STATUSES and b.get("area_status") in ("inside", "unknown"):
            fit, why = score({**b, "requirements": new}, s)
        with transaction(db) as conn:
            conn.execute("UPDATE crm_bids SET requirements = ?, fit_score = ?, fit_reason = ? WHERE bid_id = ?",
                         (json.dumps(new), fit, why, b["bid_id"]))
        n += 1
    return n


def _have_for(creds: list, kind: str) -> Optional[float]:
    """The biggest limit on file for insurance or a bond (None when there's none)."""
    lim = [float(c.get("limit_each") or 0) for c in creds if c.get("kind") == kind]
    return max(lim) if lim else None


def bid_readiness(db: str) -> dict:
    """Can we bid? (2026-12-16, David: "add what's needed so the user can see/assess if he should bid or not").
    Every open or worked bid inside the work area (or of unknown place) with its requirements checklist summed up -
    ready (all met), missing (something not met), check (nothing missing, something to check), none (no requirements
    read yet) - and the gaps across all of them: what is missing most often, the most any bid asks for, and what's
    on file. {"bids": [...], "gaps": [...], "totals": {...}, "credentials": n}."""
    q = ",".join("?" * len(READY_STATUSES))
    with reading(db) as conn:
        rows = [_decode(r) for r in conn.execute(
            f"SELECT * FROM crm_bids WHERE status IN ({q}) AND COALESCE(area_status, 'unknown') != 'outside'"
            " ORDER BY COALESCE(due_at, '9999'), bid_id", READY_STATUSES)]
    return readiness_of(db, rows)


def verdict(b: dict) -> str:
    """ready (every requirement met) / missing (one not met) / check (none missing, one to check) / none (no
    requirements read yet)."""
    reqs = [r for r in (b.get("requirements") or []) if isinstance(r, dict)]
    if not reqs:
        return "none"
    if any(r.get("met") == "no" for r in reqs):
        return "missing"
    return "check" if any(r.get("met") != "yes" for r in reqs) else "ready"


def readiness_of(db: str, rows: list) -> dict:
    """bid_readiness for the bids given - the CRM app passes the ones its Bids list shows (2026-12-17, David: "Can we
    bid" belongs on the CRM app's bids page)."""
    creds = _credentials(db)
    today = datetime.date.today().isoformat()
    live = [c for c in creds if not (c.get("expires_on") and str(c["expires_on"])[:10] < today)]
    bids, gaps = [], {}
    totals = {"ready": 0, "missing": 0, "check": 0, "none": 0}
    for b in rows:
        reqs = [r for r in (b.get("requirements") or []) if isinstance(r, dict)]
        miss = [r for r in reqs if r.get("met") == "no"]
        check = [r for r in reqs if r.get("met") not in ("yes", "no")]
        v = verdict(b)
        totals[v] += 1
        bids.append({"bid_id": b["bid_id"], "title": b.get("title") or "", "agency": b.get("agency") or "",
                     "due_at": _s(b.get("due_at"))[:10], "status": b["status"], "fit_score": b.get("fit_score"),
                     "verdict": v, "met": sum(1 for r in reqs if r.get("met") == "yes"), "missing": miss,
                     "check": check, "requirements": reqs})
        for r in miss:
            kind = r.get("kind") or "other"
            key = (kind, kind if kind in ("insurance", "bond") else _s(r.get("item")).lower()[:80])
            g = gaps.setdefault(key, {"kind": kind, "item": r.get("item") or kind, "bids": 0, "need_max": None,
                                      "have": _have_for(live, kind) if kind in ("insurance", "bond") else None,
                                      "bid_ids": []})
            g["bids"] += 1
            g["bid_ids"].append(b["bid_id"])
            need = r.get("amount")
            if isinstance(need, (int, float)) and (g["need_max"] is None or need > g["need_max"]):
                g["need_max"] = float(need)
            if kind in ("insurance", "bond"):
                g["item"] = {"insurance": "Insurance", "bond": "Bonds"}[kind]
    order = sorted(gaps.values(), key=lambda g: (-g["bids"], g["kind"], g["item"]))
    return {"bids": bids, "gaps": order, "totals": totals, "credentials": len(live)}


def gap_line(g: dict) -> str:
    """One gap in plain words: 'Insurance - 3 bids need more: up to $2,000,000; you have $1,000,000'."""
    n = g["bids"]
    who = f"{n} bid{'s' if n != 1 else ''}"
    if g["kind"] in ("insurance", "bond"):
        line = f"{g['item']} - {who} need{'' if n != 1 else 's'} more than you have on file"
        if g.get("need_max"):
            line += f": up to ${g['need_max']:,.0f}"
        line += f"; you have ${g['have']:,.0f}" if g.get("have") else "; none on file"
        return line
    return f"{g['item']} ({g['kind']}) - {who} ask{'' if n != 1 else 's'} for it; nothing matching on file"


def list_bids(db: str, status: str = "", area: str = "", min_fit: Optional[int] = None, search: str = "",
              limit: int = 100, screen: str = "") -> list:
    """Bids, soonest due first. area: inside / outside / unknown / no_site. screen: all_met (every requirement met),
    no_missing (none known missing)."""
    sql, args = "SELECT * FROM crm_bids WHERE 1 = 1", []
    if status:
        sql += " AND status = ?"
        args.append(status)
    if area:
        sql += " AND area_status = ?"
        args.append(area)
    if min_fit is not None:
        sql += " AND COALESCE(fit_score, 0) >= ?"
        args.append(int(min_fit))
    if search:
        sql += " AND (lower(title) LIKE ? OR lower(agency) LIKE ? OR lower(scope) LIKE ?)"
        args += [f"%{search.lower()}%"] * 3
    with reading(db) as conn:
        rows = [_decode(r) for r in conn.execute(sql + " ORDER BY COALESCE(due_at, '9999'), bid_id LIMIT ?",
                                                 (*args, int(limit)))]
    if screen == "all_met":
        rows = [b for b in rows if all(r.get("met") == "yes" for r in b["requirements"] or [])]
    elif screen == "no_missing":
        rows = [b for b in rows if not any(r.get("met") == "no" for r in b["requirements"] or [])]
    return rows


def set_status(db: str, bid_id: int, status: str, reason: str = "", remind_days: int = 0, actor: str = "owner",
               expected_version: Optional[int] = None) -> dict:
    if status not in STATUSES and status != "remind":
        raise CRMError(f"status must be one of: {', '.join(STATUSES)} (or remind).")
    b = get_bid(db, bid_id)
    if expected_version and int(expected_version) != b["version"]:
        raise CRMError("Someone else changed this bid while you had it open. Open it again.")
    if status == "no_bid" and not _s(reason):
        raise CRMError("Say why it's not for you - it helps the agent score future bids.")
    remind = (datetime.date.today() + datetime.timedelta(days=int(remind_days or 3))).isoformat() \
        if status == "remind" else None
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bids SET status = ?, no_bid_reason = COALESCE(?, no_bid_reason), remind_at = ?,"
                     " last_edited_by = ?, last_edited_at = ?, version = version + 1 WHERE bid_id = ?",
                     ("reviewing" if status == "remind" else status, _s(reason) or None, remind, actor, utcnow_iso(),
                      int(bid_id)))
    return get_bid(db, bid_id)


def remove_bid(db: str, bid_id: int, actor: str = "owner") -> dict:
    """🗑 by hand: off every list, the status before kept for ↩ Put back. Deleted for good once it closes
    (crm_bid_cleanup)."""
    b = get_bid(db, bid_id)
    if b["status"] == "removed":
        return b
    with transaction(db) as conn:
        conn.execute("INSERT INTO crm_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                     (f"bid_removed_from:{int(bid_id)}", b["status"]))
    return set_status(db, bid_id, "removed", actor=actor)


def restore_bid(db: str, bid_id: int, actor: str = "owner") -> dict:
    """↩ Put back: the status it had before it was removed (New when unknown)."""
    b = get_bid(db, bid_id)
    if b["status"] != "removed":
        raise CRMError("Only a removed bid can be put back.")
    key = f"bid_removed_from:{int(bid_id)}"
    with transaction(db) as conn:
        r = conn.execute("SELECT value FROM crm_meta WHERE key = ?", (key,)).fetchone()
        conn.execute("DELETE FROM crm_meta WHERE key = ?", (key,))
    prev = r["value"] if r and r["value"] in STATUSES and r["value"] != "removed" else "found"
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bids SET status = ?, last_edited_by = ?, last_edited_at = ?, version = version + 1"
                     " WHERE bid_id = ?", (prev, actor, utcnow_iso(), int(bid_id)))
    return get_bid(db, bid_id)


def correct_location(db: str, bid_id: int, zip_code: str = "", address: str = "", city: str = "", state: str = "",
                     actor: str = "owner") -> dict:
    get_bid(db, bid_id)
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bids SET site_zip = ?, site_address = ?, site_city = ?, site_state = ?,"
                     " location_from = 'owner', last_edited_by = ?, last_edited_at = ? WHERE bid_id = ?",
                     (_s(zip_code) or None, _s(address) or None, _s(city) or None, _s(state).upper() or None, actor,
                      utcnow_iso(), int(bid_id)))
    s = get_settings(db)
    b = get_bid(db, bid_id)
    area = area_check(db, b, s)
    fit, why = (score(b | area, s) if area["area_status"] in ("inside", "unknown") else (None, None))
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bids SET area_status = ?, area_reason = ?, distance_miles = ?, site_lat = ?,"
                     " site_lon = ?, fit_score = ?, fit_reason = ? WHERE bid_id = ?",
                     (area["area_status"], area["area_reason"], area.get("distance_miles"), area.get("site_lat"),
                      area.get("site_lon"), fit, why, int(bid_id)))
    return get_bid(db, bid_id)


# -- hand-off to the Estimator ("Go after it") ----------------------------------------------------

ESTIMATOR_START = None      # tests: fn(request, address, due_date, customer) -> dict
ESTIMATOR_PACKAGE = None    # tests: fn(**kwargs of bid_package_start) -> dict  (2026-12-09)


ESTIMATOR_OFF = ("The Estimator is turned off on this AI-Prowler - turn it on in Setup AI-Prowler (Change my choices) "
                 "to start estimates and bid packages from the CRM.")


def estimator_on() -> bool:
    """The Estimator's own switch (estimator/ui/model.is_on - Setup AI-Prowler). The CRM and the Estimator are separate
    apps (2026-12-18, David): the CRM only hands a bid over when the Estimator is on, and never starts work inside a
    switched-off Estimator. No switch to read (outside AI-Prowler, tests) counts as on, like the Estimator itself."""
    try:
        import tool_config_store as tcs
        return bool(tcs.feature_on("estimator"))
    except Exception:  # noqa: BLE001
        return True


def _est_tools():
    import os
    import sys
    if not estimator_on():
        raise CRMError(ESTIMATOR_OFF)
    app = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if app not in sys.path:
        sys.path.append(app)
    from estimator.mcp_tools import est_tools
    return est_tools


def _estimator_start(request, address, due_date, customer) -> dict:
    if ESTIMATOR_START is not None:
        return ESTIMATOR_START(request, address, due_date, customer)
    out = json.loads(_est_tools().est_director_start(request, address=address, due_date=due_date,
                                                     customer=customer or None))
    return out


def _site_address(b: dict) -> str:
    return ", ".join(_s(b.get(k)) for k in ("site_address", "site_city", "site_state", "site_zip") if _s(b.get(k)))


def _estimator_package(b: dict, estimate_id) -> dict:
    """The Estimator's bid package for this bid (the Bid Package agent, 2026-12-09): on the Director's estimate when
    there is one, otherwise with an estimate of its own. Returns the package ({id, estimate_id, ...}) or raises."""
    kw = {"title": b["title"], "agency": _s(b.get("agency")), "solicitation_no": _s(b.get("external_ref"))[:80],
          "url": _s(b.get("url")), "due_at": _s(b.get("due_at")), "address": _site_address(b),
          "estimate_id": int(estimate_id or 0), "crm_bid_id": int(b["bid_id"]),
          "prebid_at": _s(b.get("prebid_at")), "prebid_mandatory": bool(b.get("prebid_mandatory"))}
    if ESTIMATOR_PACKAGE is not None:
        return ESTIMATOR_PACKAGE(**kw)
    out = json.loads(_est_tools().bid_package_start(**kw))
    if out.get("ok") is False:
        raise CRMError(out.get("message") or out.get("error") or "the Estimator refused")
    return out


def start_package(db: str, bid_id: int, actor: str = "owner") -> dict:
    """A bid package in the Estimator for a bid already being pursued (one that has none yet). Returns
    {bid_id, package_id, estimate_id, say}."""
    b = get_bid(db, bid_id)
    if b.get("estimator_bid_id"):
        return {"bid_id": int(bid_id), "package_id": b["estimator_bid_id"], "estimate_id": b.get("estimate_id"),
                "say": f"Bid #{bid_id} already has bid package {b['estimator_bid_id']} in the Estimator."}
    if b["status"] not in ("pursuing", "estimating"):
        raise CRMError(f"Go after bid #{bid_id} first (it is {b['status']}).")
    try:
        pkg = _estimator_package(b, b.get("estimate_id"))
    except CRMError:
        raise
    except Exception as e:  # noqa: BLE001 - say it plainly; nothing changed on the CRM side
        raise CRMError(f"The Estimator couldn't start the bid package ({e}).") from None
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bids SET estimator_bid_id = ?, estimate_id = COALESCE(estimate_id, ?), status ="
                     " 'estimating', last_edited_by = ?, last_edited_at = ?, version = version + 1 WHERE bid_id = ?",
                     (pkg["id"], pkg.get("estimate_id"), actor, utcnow_iso(), int(bid_id)))
    return {"bid_id": int(bid_id), "package_id": pkg["id"], "estimate_id": pkg.get("estimate_id"),
            "say": f"Bid package {pkg['id']} started in the Estimator for '{b['title']}'."}


def pursue(db: str, bid_id: int, confirm: bool = False, actor: str = "owner") -> dict:
    """Go after it: a lead (source public_bid) and a deal for the agency, and a Director job in the Estimator.
    Without confirm=True nothing changes - the answer says what would happen."""
    import crm_lead_intake
    import crm_sales
    b = get_bid(db, bid_id)
    if b["status"] not in ("found", "reviewing"):
        raise CRMError(f"Bid #{bid_id} is already {b['status']}.")
    if b["area_status"] == "outside":
        raise CRMError(f"Bid #{bid_id} is outside your work area ({b['area_reason']}). Change the work area or fix the "
                       "worksite first.")
    due = _s(b.get("due_at"))[:10]
    est_due = (datetime.date.fromisoformat(due) - datetime.timedelta(days=2)).isoformat() if due else ""
    addr = ", ".join(_s(b.get(k)) for k in ("site_address", "site_city", "site_state", "site_zip") if _s(b.get(k)))
    request = (f"{b['title']} for {b.get('agency') or 'the agency'}"
               + (f", at {addr}" if addr else "") + f", as described in solicitation {b['external_ref']}."
               + (f" Scope: {_s(b.get('scope'))[:400]}" if b.get("scope") else ""))
    if not confirm:
        return {"confirm_needed": True, "bid_id": int(bid_id),
                "say": (f"Go after '{b['title']}'? This adds a lead and a deal for {b.get('agency') or 'the agency'} and "
                        f"starts an Estimator job and its bid package (estimate due {est_due or 'no date'}). Nothing is "
                        "sent or submitted. "
                        "Say yes with confirm=true."), "request": request}
    contact = b.get("contact") or {}
    res = crm_lead_intake.ingest(db, "public_bid", f"bid:{bid_id}",
                                 {"name": contact.get("name") or b.get("agency") or b["title"],
                                  "company": b.get("agency"), "phone": contact.get("phone"),
                                  "email": contact.get("email"), "service": b["title"],
                                  "message": f"Public bid #{bid_id}: {b.get('url') or b['external_ref']}"},
                                 actor=actor)
    lead_id = res.get("lead_id")
    deal = crm_sales.add_deal(db, f"Bid: {b['title']}"[:120], customer_id=res.get("customer_id") or "",
                              lead_id=lead_id or 0, expected_close=due, next_step="Estimate the bid",
                              next_step_at=est_due, extra={"bid_id": int(bid_id), "solicitation": b["external_ref"]},
                              actor=actor)
    est, note = None, ""
    try:
        est = _estimator_start(request, addr, est_due, {"company": b.get("agency"), "email": contact.get("email"),
                                                        "phone": contact.get("phone")})
    except Exception as e:  # noqa: BLE001 - the CRM side still stands; the owner can start the estimate by hand
        note = f"The Estimator job couldn't be started ({e}); start it with est_director_start."
    estimate_id = (est or {}).get("estimate_id") or ((est or {}).get("job") or {}).get("estimate_id")
    # 2026-12-09: and the Bid Package agent's package for it (documents, requirements, the agency's price lines)
    package_id = None
    try:
        pkg = _estimator_package(b, estimate_id)
        package_id, estimate_id = pkg["id"], estimate_id or pkg.get("estimate_id")
    except Exception as e:  # noqa: BLE001 - start it later with the Start bid package button / start_package()
        note = (note + f" The bid package couldn't be started ({e}); start it from the bid.").strip()
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bids SET status = ?, lead_id = ?, deal_id = ?, estimate_id = ?, estimator_bid_id = ?,"
                     " last_edited_by = ?, last_edited_at = ?, version = version + 1 WHERE bid_id = ?",
                     ("estimating" if estimate_id else "pursuing", lead_id, deal["deal_id"], estimate_id, package_id,
                      actor, utcnow_iso(), int(bid_id)))
    return {"bid_id": int(bid_id), "lead_id": lead_id, "deal_id": deal["deal_id"], "estimate_id": estimate_id,
            "package_id": package_id, "director": est,
            "say": (f"Going after '{b['title']}': lead #{lead_id}, deal #{deal['deal_id']}"
                    + (f", estimate {estimate_id} started in the Estimator" if estimate_id else "")
                    + (f", bid package {package_id} (Estimator > Public bids)" if package_id else "")
                    + ". Download the solicitation documents from the official page and add them to the bid package. "
                    + note).strip()}


# -- Today --------------------------------------------------------------------------------------------

def today_items(db: str) -> list:
    s = get_settings(db)
    min_fit = int(float(s["min_fit"] or 60))
    today = datetime.date.today()
    out = []
    with reading(db) as conn:
        rows = [_decode(r) for r in conn.execute(
            "SELECT * FROM crm_bids WHERE status IN ('found','reviewing','pursuing','estimating') AND"
            " (due_at IS NULL OR substr(due_at, 1, 10) >= ?) ORDER BY COALESCE(due_at, '9999')", (today.isoformat(),))]
        manual = [dict(r) for r in conn.execute(
            "SELECT * FROM crm_bid_sources WHERE status = 'approved' AND read_method = 'manual' AND"
            " (last_checked_at IS NULL OR last_checked_at < ?)",
            ((today - datetime.timedelta(days=30)).isoformat(),))]
        proposed = conn.execute("SELECT COUNT(*) FROM crm_bid_sources WHERE status = 'proposed'").fetchone()[0]
        # 2026-12-12: sites that send bids by email wait until the business has a bid email (crm_bid_mail).
        email_sites = conn.execute("SELECT COUNT(*) FROM crm_bid_sources WHERE status = 'approved'"
                                   " AND read_method = 'email_alert'").fetchone()[0]
        bid_email = conn.execute("SELECT value FROM crm_meta WHERE key = 'bid_scout:mail_user'").fetchone()
    for b in rows:
        due = _s(b.get("due_at"))[:10]
        days = (datetime.date.fromisoformat(due) - today).days if due else None
        if b["status"] in ("found", "reviewing"):
            if b["area_status"] == "outside" or (b["area_status"] == "no_site" and s["no_site"] == "skip"):
                continue
            if b["area_status"] == "unknown" and s["unknown_location"] == "skip":
                continue
            if b.get("remind_at") and b["remind_at"] > today.isoformat():
                continue
            if b["area_status"] == "inside" and (b.get("fit_score") or 0) < min_fit:
                continue
            title = (f"{'Changed' if b.get('changed_at') else 'New'} bid: {b['title']} - {b.get('agency') or ''}"
                     + (f" - due {due}" if due else "") + (f" - fit {b['fit_score']}" if b.get("fit_score") is not None
                                                           else ""))
            note = "Location not found - check before pursuing" if b["area_status"] == "unknown" else \
                (b.get("fit_reason") or "")
            out.append({"type": "bid", "id": b["bid_id"], "label": "Public bid", "title": title, "due": due,
                        "overdue": False, "note": note})
        elif days is not None and days in (7, 2, 1, 0):
            out.append({"type": "bid_due", "id": b["bid_id"], "label": "Bid due soon",
                        "title": f"{b['title']} is due in {days} day{'s' if days != 1 else ''}", "due": due,
                        "overdue": days <= 1, "note": f"status: {b['status']}"})
    for m in manual:
        out.append({"type": "bid_manual", "id": m["source_id"], "label": "Check bid site",
                    "title": f"Check {m['name']} for new bids", "due": today.isoformat(), "overdue": False,
                    "note": m["url"]})
    if email_sites and bid_email and bid_email["value"]:
        # 2026-12-12: sign-ups to renew, and email sites not signed up for yet (crm_bid_mail.signup_info)
        import crm_bid_mail
        todo = 0
        for src in list_sources(db, status="approved"):
            if src["read_method"] != "email_alert":
                continue
            si = crm_bid_mail.signup_info(db, src)
            if si["status"] in ("renew_soon", "ended"):
                out.append({"type": "bid_signup", "id": src["source_id"], "label": "Bid alerts",
                            "title": (f"Renew your bid alert sign-up on {src['name']} - "
                                      + ("it ended " if si["status"] == "ended" else "ends ") + si["renew_by"]),
                            "due": si["renew_by"], "overdue": si["status"] == "ended", "note": src["url"]})
            elif si["status"] == "not_signed":
                todo += 1
        if todo:
            out.append({"type": "bid_signup", "id": 0, "label": "Bid alerts",
                        "title": f"Sign up for bid alerts on {todo} bid site{'s' if todo != 1 else ''}",
                        "due": today.isoformat(), "overdue": False,
                        "note": "Public bids > Bid sites - each email site shows the address to sign up with"})
    if email_sites and not (bid_email and bid_email["value"]):
        out.append({"type": "bid_mailbox", "id": 0, "label": "Bid Scout",
                    "title": f"Set up your bid email - {email_sites} bid site{'s' if email_sites != 1 else ''} "
                             f"send{'' if email_sites != 1 else 's'} bids by email",
                    "due": today.isoformat(), "overdue": False,
                    "note": "Use an address just for bid alerts and sign up on each site with it - set it up in "
                            "AI-Prowler on the PC (Small Business tab > CRM settings > Scout bid email setup)"})
    if proposed:
        out.append({"type": "bid_sources", "id": 0, "label": "Bid Scout",
                    "title": f"Bid Scout found {proposed} bid site{'s' if proposed != 1 else ''} - review",
                    "due": today.isoformat(), "overdue": False, "note": "crm_bid_sources action=list"})
    return out
