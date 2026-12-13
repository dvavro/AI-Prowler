"""compliance/geo.py - an address or ZIP code -> the state, county and city it is in (2026-12-09).

CRM spec 9.11.13 A. Works for all 50 states and DC.

- Address: the free Census Geocoder "geographies" lookup gives the state,
  county, incorporated place (city/town) and county subdivision with FIPS codes.
  An address with a city's mailing name but outside its limits comes back with
  no place = unincorporated county.
- ZIP only: Zippopotam.us gives the ZIP's centre point and state (free, no key,
  the same service the Estimator's zip_lookup uses); the Census Geocoder then
  names the county and place at that point. With a HUD User API key
  (HUD_API_KEY or ~/.ai-prowler/hud_api_key.txt) the HUD-USPS crosswalk lists
  every county the ZIP touches with its share of addresses; when no county has
  at least the single-county share (default 90%), needs_choice is True and the
  caller asks which county.

Results are cached in compliance_locations, so each address or ZIP is looked
up once. Network failures never raise: the location comes back with
verified False and what is known, and the caller shows "unknown".
"""

from __future__ import annotations

import json
import os
import re
import urllib.parse
import urllib.request

from compliance import schema

_TIMEOUT = 10
CENSUS_ADDRESS = "https://geocoding.geo.census.gov/geocoder/geographies/onelineaddress"
CENSUS_COORDS = "https://geocoding.geo.census.gov/geocoder/geographies/coordinates"
ZIPPO = "https://api.zippopotam.us/us/"
HUD_USPS = "https://www.huduser.gov/hudapi/public/usps"

ZIP_RE = re.compile(r"\b(\d{5})(?:-\d{4})?\b")


def _http_json(url: str, headers: dict | None = None):
    """GET JSON, or None on any failure (tests replace FETCH)."""
    if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("COMPLIANCE_OFFLINE"):
        return None             # a test that didn't replace FETCH never reaches the network
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AI-Prowler/compliance", **(headers or {})})
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:  # noqa: BLE001 - any failure means "not known"
        return None


FETCH = _http_json   # tests monkeypatch this


def hud_key() -> str:
    key = os.environ.get("HUD_API_KEY", "").strip()
    if key:
        return key
    path = os.path.join(os.path.expanduser("~"), ".ai-prowler", "hud_api_key.txt")
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def parse_zip(text) -> str | None:
    found = ZIP_RE.findall(str(text or ""))
    return found[-1] if found else None


def _norm_address(address: str) -> str:
    return re.sub(r"\s+", " ", str(address or "").strip().lower())


def _first(geos: dict, *names):
    for n in names:
        items = geos.get(n) or []
        if items:
            return items[0]
    return None


def _from_geographies(geos: dict) -> dict:
    """Pull state, county, place and subdivision out of a Census 'geographies' block."""
    out = {"state_code": None, "state_fips": None, "state_name": None, "county_fips": None, "county_name": None,
           "place_fips": None, "place_name": None, "subdivision_fips": None, "subdivision_name": None}
    st = _first(geos, "States")
    if st:
        out.update(state_code=st.get("STUSAB"), state_fips=str(st.get("STATE") or st.get("GEOID") or "") or None,
                   state_name=st.get("NAME"))
    co = _first(geos, "Counties")
    if co:
        out.update(county_fips=str(co.get("GEOID") or "") or None, county_name=co.get("NAME"))
    pl = _first(geos, "Incorporated Places", "Consolidated Cities")
    if pl:
        out.update(place_fips=str(pl.get("GEOID") or "") or None, place_name=pl.get("NAME"))
    sub = _first(geos, "County Subdivisions")
    if sub:
        out.update(subdivision_fips=str(sub.get("GEOID") or "") or None, subdivision_name=sub.get("NAME"))
    return out


def _census_address(address: str):
    q = urllib.parse.urlencode({"address": address, "benchmark": "Public_AR_Current",
                                "vintage": "Current_Current", "format": "json"})
    data = FETCH(f"{CENSUS_ADDRESS}?{q}")
    matches = (((data or {}).get("result") or {}).get("addressMatches")) or []
    if not matches:
        return None
    m = matches[0]
    out = _from_geographies(m.get("geographies") or {})
    coords = m.get("coordinates") or {}
    out.update(lat=coords.get("y"), lon=coords.get("x"), matched_address=m.get("matchedAddress"))
    out["zip"] = parse_zip(m.get("matchedAddress")) or parse_zip(address)
    return out


def _census_point(lat, lon):
    q = urllib.parse.urlencode({"x": lon, "y": lat, "benchmark": "Public_AR_Current",
                                "vintage": "Current_Current", "format": "json"})
    data = FETCH(f"{CENSUS_COORDS}?{q}")
    geos = ((data or {}).get("result") or {}).get("geographies")
    return _from_geographies(geos) if geos else None


def _hud_counties(zip_code: str):
    key = hud_key()
    if not key:
        return None
    data = FETCH(f"{HUD_USPS}?type=2&query={zip_code}", {"Authorization": f"Bearer {key}"})
    results = (((data or {}).get("data") or {}).get("results")) if isinstance(data, dict) else None
    if not results:
        return None
    out = []
    for r in results:
        fips = str(r.get("geoid") or r.get("county") or "").strip()
        if not fips:
            continue
        share = r.get("tot_ratio", r.get("res_ratio", 0)) or 0
        out.append({"fips": fips, "name": None, "share": round(float(share), 4)})
    out.sort(key=lambda c: -c["share"])
    return out or None


def _remember_jurisdictions(conn, loc: dict) -> None:
    now = schema.utcnow_iso()
    rows = []
    if loc.get("state_fips"):
        rows.append((loc["state_fips"], "state", loc.get("state_name") or loc.get("state_code") or "",
                     loc.get("state_code"), None))
    if loc.get("county_fips"):
        rows.append((loc["county_fips"], "county", loc.get("county_name") or "", loc.get("state_code"),
                     loc.get("state_fips")))
    if loc.get("place_fips"):
        rows.append((loc["place_fips"], "place", loc.get("place_name") or "", loc.get("state_code"),
                     loc.get("county_fips")))
    for fips, level, name, st, parent in rows:
        conn.execute("INSERT INTO compliance_jurisdictions (fips, level, name, state_code, parent_fips, created_at) "
                     "VALUES (?,?,?,?,?,?) ON CONFLICT(fips) DO UPDATE SET name = COALESCE(NULLIF(excluded.name,''),"
                     " compliance_jurisdictions.name)", (fips, level, name, st, parent, now))


def _cache_get(conn, key):
    row = conn.execute("SELECT payload FROM compliance_locations WHERE location_key = ?", (key,)).fetchone()
    return json.loads(row[0]) if row else None


def _cache_put(conn, key, loc):
    conn.execute("INSERT INTO compliance_locations (location_key, payload, looked_up_at) VALUES (?,?,?) "
                 "ON CONFLICT(location_key) DO UPDATE SET payload = excluded.payload, looked_up_at = excluded.looked_up_at",
                 (key, json.dumps(loc), schema.utcnow_iso()))


def chain(loc: dict) -> list[str]:
    """The jurisdiction FIPS codes a location is in, state first: [state, county, place]."""
    return [f for f in (loc.get("state_fips"), loc.get("county_fips"), loc.get("place_fips")) if f]


def resolve_location(conn, address: str | None = None, zip_code: str | None = None, *, refresh: bool = False) -> dict:
    """{verified, method, zip, state_code, state_fips, county_fips, county_name, place_fips, place_name,
    lat, lon, counties, needs_choice, notes}. Never raises on network trouble."""
    notes: list[str] = []
    if address and str(address).strip():
        key = "addr:" + _norm_address(address)
        if not refresh:
            hit = _cache_get(conn, key)
            if hit and hit.get("verified"):
                return hit
        found = _census_address(address)
        if found:
            loc = {**found, "method": "address", "verified": bool(found.get("state_fips")),
                   "counties": [{"fips": found["county_fips"], "name": found.get("county_name"), "share": 1.0}]
                   if found.get("county_fips") else [],
                   "needs_choice": False, "notes": notes}
            if not found.get("place_fips"):
                notes.append("Outside any city or town limits (unincorporated county).")
            if loc["verified"]:
                _remember_jurisdictions(conn, loc)
                _cache_put(conn, key, loc)
            return loc
        notes.append("The address could not be matched; using its ZIP code instead.")
        zip_code = zip_code or parse_zip(address)
    z = parse_zip(zip_code)
    if not z:
        return {"verified": False, "method": "none", "zip": None, "state_code": None, "state_fips": None,
                "county_fips": None, "county_name": None, "place_fips": None, "place_name": None,
                "lat": None, "lon": None, "counties": [], "needs_choice": False,
                "notes": notes + ["No address or 5-digit ZIP code to look up."]}
    key = "zip:" + z
    if not refresh:
        hit = _cache_get(conn, key)
        if hit and hit.get("verified"):
            hit["notes"] = notes + hit.get("notes", [])
            return hit
    loc = {"verified": False, "method": "zip", "zip": z, "state_code": None, "state_fips": None, "state_name": None,
           "county_fips": None, "county_name": None, "place_fips": None, "place_name": None,
           "subdivision_fips": None, "lat": None, "lon": None, "counties": [], "needs_choice": False,
           "notes": notes}
    zp = FETCH(ZIPPO + z)
    places = (zp or {}).get("places") or []
    if places:
        p = places[0]
        loc.update(lat=p.get("latitude"), lon=p.get("longitude"), state_code=p.get("state abbreviation"),
                   state_name=p.get("state"))
    if loc["lat"] is not None:
        pt = _census_point(loc["lat"], loc["lon"])
        if pt:
            loc.update({k: v for k, v in pt.items() if v})
    if loc.get("state_fips"):
        loc["verified"] = True
        loc["notes"].append("From the ZIP code's centre point: check the city or town with the full address.")
    hud = _hud_counties(z)
    if hud:
        threshold = float(schema.get_setting(conn, "zip:single_county_share") or 0.9)
        for c in hud:
            if c["fips"] == loc.get("county_fips"):
                c["name"] = loc.get("county_name")
        loc["counties"] = hud
        if hud[0]["share"] < threshold and len(hud) > 1:
            loc["needs_choice"] = True
            loc["notes"].append("This ZIP code covers more than one county - choose the county (or give the address).")
        elif hud[0]["fips"] != loc.get("county_fips"):
            loc["county_fips"], loc["county_name"] = hud[0]["fips"], None
    elif loc.get("county_fips"):
        loc["counties"] = [{"fips": loc["county_fips"], "name": loc.get("county_name"), "share": None}]
        loc["notes"].append("ZIP codes can cross county lines; give the address to be sure.")
    if loc["verified"]:
        _remember_jurisdictions(conn, loc)
        _cache_put(conn, key, loc)
    else:
        loc["notes"].append("The location services could not be reached or don't know this ZIP code.")
    return loc


def choose_county(loc: dict, county_fips: str) -> dict:
    """The owner picked one county of a multi-county ZIP: a copy of loc using it (place cleared unless inside)."""
    out = dict(loc)
    out["county_fips"] = county_fips
    match = next((c for c in loc.get("counties") or [] if c["fips"] == county_fips), None)
    out["county_name"] = (match or {}).get("name")
    out["needs_choice"] = False
    if loc.get("county_fips") != county_fips:
        out["place_fips"], out["place_name"] = None, None
    return out
