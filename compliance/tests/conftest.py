import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))          # AI-Prowler
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from compliance import geo, schema  # noqa: E402

# Saved-shape answers from the location services (no network in tests).
NSB = {"States": [{"STUSAB": "FL", "STATE": "12", "NAME": "Florida"}],
       "Counties": [{"GEOID": "12127", "NAME": "Volusia County"}],
       "Incorporated Places": [{"GEOID": "1248625", "NAME": "New Smyrna Beach city"}]}
VOLUSIA_UNINC = {"States": [{"STUSAB": "FL", "STATE": "12", "NAME": "Florida"}],
                 "Counties": [{"GEOID": "12127", "NAME": "Volusia County"}]}
FLAGLER = {"States": [{"STUSAB": "FL", "STATE": "12", "NAME": "Florida"}],
           "Counties": [{"GEOID": "12035", "NAME": "Flagler County"}],
           "Incorporated Places": [{"GEOID": "1255925", "NAME": "Palm Coast city"}]}
HOUSTON = {"States": [{"STUSAB": "TX", "STATE": "48", "NAME": "Texas"}],
           "Counties": [{"GEOID": "48201", "NAME": "Harris County"}],
           "Incorporated Places": [{"GEOID": "4835000", "NAME": "Houston city"}]}
ATLANTA = {"States": [{"STUSAB": "GA", "STATE": "13", "NAME": "Georgia"}],
           "Counties": [{"GEOID": "13121", "NAME": "Fulton County"}],
           "Incorporated Places": [{"GEOID": "1304000", "NAME": "Atlanta city"}]}

ADDRESSES = {"nsb": NSB, "rural": VOLUSIA_UNINC, "palm coast": FLAGLER, "houston": HOUSTON, "atlanta": ATLANTA}


class FakeNet:
    def __init__(self):
        self.calls = []
        self.down = False
        self.hud = None          # list of HUD results, or None

    def __call__(self, url, headers=None):
        self.calls.append(url)
        if self.down:
            return None
        if "onelineaddress" in url:
            low = url.lower()
            for word, geos in ADDRESSES.items():
                if word.replace(" ", "+") in low or word.replace(" ", "%20") in low:
                    return {"result": {"addressMatches": [{"matchedAddress": "X, 32168", "coordinates":
                            {"x": -80.9, "y": 29.0}, "geographies": geos}]}}
            return {"result": {"addressMatches": []}}
        if "zippopotam" in url:
            z = url.rsplit("/", 1)[-1]
            if z == "32168":
                return {"places": [{"latitude": "29.02", "longitude": "-80.93", "state abbreviation": "FL",
                                    "state": "Florida", "place name": "New Smyrna Beach"}]}
            if z == "77002":
                return {"places": [{"latitude": "29.75", "longitude": "-95.36", "state abbreviation": "TX",
                                    "state": "Texas", "place name": "Houston"}]}
            return {}
        if "coordinates" in url:
            if "-95.36" in url:
                return {"result": {"geographies": HOUSTON}}
            return {"result": {"geographies": NSB}}
        if "huduser" in url:
            return {"data": {"results": self.hud}} if self.hud else None
        return None


@pytest.fixture
def net(monkeypatch):
    fake = FakeNet()
    monkeypatch.setattr(geo, "FETCH", fake)
    monkeypatch.delenv("HUD_API_KEY", raising=False)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    return fake


@pytest.fixture
def conn(tmp_path, monkeypatch):
    path = str(tmp_path / "ai_prowler_jobs.db")
    monkeypatch.setenv("COMPLIANCE_DB_PATH", path)
    c = schema.connect(path)
    yield c
    c.close()


@pytest.fixture
def fl_conn(conn):
    from compliance import seed_florida
    seed_florida.seed(conn)
    return conn


def loc(conn, address):
    return geo.resolve_location(conn, address=address)
