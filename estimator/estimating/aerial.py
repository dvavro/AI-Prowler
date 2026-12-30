"""The satellite map for service jobs (2026-12-28, the owner: "a one button to call up google maps and type in the address and take a satellite
view where I can highlight the sidewalks and area for the pressure washing").

The picture is the US government's (public domain, no key, no cost), read from the photo files themselves (naip.py: a second or two), or from USGS
The National Map when that doesn't work or the other photo is asked for (its server takes 8 to 28 seconds a picture), because Google's terms for apps don't allow
drawing over its satellite map or keeping its pictures. The page has a link that opens the same place in Google Maps to look at.

A picture is asked for by its corners in Web Mercator metres (EPSG:3857), so every pixel's size on the ground is known and what a person
highlights is measured, not guessed. Only the address goes out (OpenStreetMap, then the US Census if it doesn't know it), and the area shown.
"""
from __future__ import annotations

import io
import json
import logging
import math
import urllib.error
import urllib.parse
import urllib.request

from estimator.errors import InvalidInput, NotAvailable, NotFound
from estimator.estimating import naip

log = logging.getLogger("estimator.aerial")
AGENT = {"User-Agent": "AI-Prowler/5.0 (field-service-tool)"}
SOURCES = ("https://imagery.nationalmap.gov/arcgis/rest/services/USGSNAIPPlus/ImageServer/exportImage",
           "https://basemap.nationalmap.gov/arcgis/rest/services/USGSImageryOnly/MapServer/export")
# The first is sharp (cars and sidewalks can be seen) and takes 2 to 20 seconds, the second is there in 1 to 2 and blurry.
CREDIT = "Aerial picture: USDA / USGS"
R = 6378137.0
MAX_PX, MIN_M, MAX_M = 1600, 10.0, 6000.0
MAX_BYTES = 12 * 1024 * 1024


def fetch(url: str, timeout: float = 20) -> tuple[str, bytes]:
    """(content type, bytes). The tests put a stand-in here: nothing goes out from a test."""
    with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=timeout) as r:   # noqa: S310 - the fixed addresses above
        return r.headers.get("Content-Type", ""), r.read(MAX_BYTES + 1)


def mercator(lat: float, lon: float) -> tuple[float, float]:
    return R * math.radians(lon), R * math.log(math.tan(math.pi / 4 + math.radians(lat) / 2))


def _osm(q: str):
    got = json.loads(fetch("https://nominatim.openstreetmap.org/search?" + urllib.parse.urlencode(
        {"q": q, "format": "json", "limit": 1, "countrycodes": "us"}), 12)[1])
    return (float(got[0]["lat"]), float(got[0]["lon"]), str(got[0].get("display_name") or q)) if got else None


def _census(q: str):
    got = json.loads(fetch("https://geocoding.geo.census.gov/geocoder/locations/onelineaddress?" + urllib.parse.urlencode(
        {"address": q, "benchmark": "Public_AR_Current", "format": "json"}), 15)[1])
    m = ((got.get("result") or {}).get("addressMatches") or [None])[0]
    return (float(m["coordinates"]["y"]), float(m["coordinates"]["x"]), str(m.get("matchedAddress") or q)) if m else None


def find(address: str) -> dict:
    """Where an address is: {lat, lon, x, y, name}."""
    q = " ".join(str(address or "").split())[:300]
    if len(q) < 4:
        raise InvalidInput("type the job's address, with the city and state", field="address")
    down = 0
    for look in (_osm, _census):
        try:
            got = look(q)
        except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
            log.info("address look-up %s failed: %s", look.__name__, exc)
            down += 1
            continue
        if got:
            x, y = mercator(got[0], got[1])
            naip.warm(x, y)                          # the page asks for the picture next
            return {"lat": got[0], "lon": got[1], "x": round(x, 2), "y": round(y, 2), "name": got[2]}
    if down == 2:
        raise NotAvailable("the map can't be reached just now. Check this PC's internet connection and try again")
    raise NotFound("that address wasn't found on the map. Check the spelling and add the city and state", address=q)


def picture(x0, y0, x1, y1, width, height, rough: bool = False, other: bool = False, info: dict | None = None) -> bytes:
    """The aerial picture between two corners (metres, x0 < x1, y0 < y1), as a JPEG of width x height pixels.
    rough: the quick, blurry one, to have something on the page while the sharp one is on its way. other: USGS's photo in place of the newest
    one (another season, sometimes sharper, slow). info: gets the "date" the photo was taken, when it's known."""
    try:
        x0, y0, x1, y1 = (float(v) for v in (x0, y0, x1, y1))
        width, height = int(float(width)), int(float(height))
    except (TypeError, ValueError, OverflowError):
        raise InvalidInput("the map's corners aren't numbers") from None
    w, h = x1 - x0, y1 - y0
    if not all(map(math.isfinite, (x0, y0, x1, y1))) or not (MIN_M <= w <= MAX_M and MIN_M <= h <= MAX_M) \
            or max(abs(x0), abs(x1), abs(y0), abs(y1)) > 20037508.5:
        raise InvalidInput("that's too large or too small an area for one picture: zoom in or out")
    if not (64 <= width <= MAX_PX and 64 <= height <= MAX_PX):
        raise InvalidInput(f"the picture can be 64 to {MAX_PX} pixels")
    if not rough and not other:
        try:
            pic, date = naip.picture(x0, y0, x1, y1, width, height)
            if info is not None:
                info["date"] = date
            return pic
        except Exception as exc:  # noqa: BLE001 - whatever is wrong with the quick way, there's the other one
            log.info("the photo files didn't do: %s", exc)
    from PIL import Image
    q = urllib.parse.urlencode({"bbox": f"{x0:.2f},{y0:.2f},{x1:.2f},{y1:.2f}", "bboxSR": 3857, "imageSR": 3857, "size": f"{width},{height}",
                                "format": "jpg", "f": "image", "adjustAspectRatio": "false"})
    down = 0
    for base in SOURCES[1:] if rough else (SOURCES[0], SOURCES[0]):            # the sharp one drops the line now and then: asked again
        try:
            kind, data = fetch(base + "?" + q, 45)
            if not kind.lower().startswith("image/") or len(data) > MAX_BYTES:       # it answers an error as text, with status 200
                raise ValueError(f"not a picture ({kind})")
            with Image.open(io.BytesIO(data)) as im:
                im = im.convert("RGB")
            if im.size != (width, height):
                im = im.resize((width, height))
            if all(hi - lo < 6 for lo, hi in im.getextrema()):                       # one flat colour: nothing flown here
                continue
            out = io.BytesIO()
            im.save(out, "JPEG", quality=88)
            return out.getvalue()
        except (OSError, ValueError) as exc:
            log.info("aerial picture from %s failed: %s", base.split("/")[2], exc)
            down += 1
    if down:
        raise NotAvailable("the aerial picture didn't come through. Try again in a moment, or paste a screenshot instead")
    raise NotFound("there's no aerial picture of this place. Paste a screenshot instead")
