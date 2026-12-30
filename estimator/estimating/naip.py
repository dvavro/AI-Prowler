"""The newest US aerial photos, straight from their files (2026-12-28, the owner: "the download of the picture from the gov is very slow").

The government's own map server takes 8 to 28 seconds to put one picture together. The same photos (NAIP: US Department of Agriculture, public
domain) are also kept by Microsoft's Planetary Computer as one big file for every few miles, made so that a program can read just the pieces it
needs. A house or an apartment site is 2 to 12 pieces, so it's there in a second or two, and what was read once is kept: moving and zooming
around it needs nothing more. The 48 states, 1 to 2 ft detail, a new photo every 2 to 3 years. No key and no cost.

picture() answers like aerial.picture: corners in Web Mercator metres, exact scale. The files are in UTM metres; the photo is turned to fit.
"""
from __future__ import annotations

import http.client
import io
import json
import logging
import math
import struct
import threading
import time
import urllib.parse
import zlib
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

log = logging.getLogger("estimator.naip")
API = "https://planetarycomputer.microsoft.com/api/"
FILES = "https://naipeuwest.blob.core.windows.net/"       # the only place a photo is read from
AGENT = {"User-Agent": "AI-Prowler/5.0 (field-service-tool)"}
R = 6378137.0
MAX_PIECES = 60                    # for one picture
AHEAD = True                       # read the pieces around a picture too (off in the tests)
KEEP = 90                          # pieces kept in memory (0.8 MB each)
HEAD = 65536                       # the start of a file: where its pieces are


_idle: dict[str, list] = {}
_idle_lock = threading.Lock()


class Missing(Exception):
    """No photo here, or it can't be read: the caller uses its other source."""


def fetch(url: str, *, body: bytes | None = None, span: tuple[int, int] | None = None, timeout: float = 12) -> bytes:
    """The tests put a stand-in here: nothing goes out from a test."""
    head = dict(AGENT)
    if body is not None:
        head["Content-Type"] = "application/json"
    if span:
        head["Range"] = f"bytes={span[0]}-{span[1]}"
    u = urllib.parse.urlsplit(url)
    for again in (True, False):
        with _idle_lock:                                                 # a line that's open already: half the wait is opening one
            c = _idle.get(u.netloc, []).pop() if again and _idle.get(u.netloc) else None
        old, c = c is not None, c or http.client.HTTPSConnection(u.netloc, timeout=timeout)
        try:
            c.request("POST" if body is not None else "GET", u.path + ("?" + u.query if u.query else ""), body=body, headers=head)
            r = c.getresponse()
            data = r.read()
        except (OSError, http.client.HTTPException):
            c.close()
            if old:                                                      # the other side had closed it: a new one
                continue
            raise
        with _idle_lock:
            if not r.will_close and len(_idle.setdefault(u.netloc, [])) < 16:
                _idle[u.netloc].append(c)
            else:
                c.close()
        if r.status not in (200, 206) or (span and r.status != 206):
            raise Missing(f"{u.netloc} answered {r.status}")
        return data
    raise Missing("no answer")


class _Kept:
    """The last things read, thread-safe; two asking for the same thing at once read it once."""

    def __init__(self, most: int, seconds: float = 3600):
        self.most, self.seconds, self.d, self.lock, self.busy = most, seconds, OrderedDict(), threading.Lock(), {}

    def get(self, key, make):
        while True:
            with self.lock:
                hit = self.d.get(key)
                if hit and time.time() - hit[0] < self.seconds:
                    self.d.move_to_end(key)
                    return hit[1]
                wait = self.busy.get(key)
                if wait is None:
                    self.busy[key] = threading.Event()
                    break
            wait.wait(30)
        try:
            v = make()
            with self.lock:
                self.d[key] = (time.time(), v)
                while len(self.d) > self.most:
                    self.d.popitem(last=False)
            return v
        finally:
            with self.lock:
                self.busy.pop(key).set()

    def clear(self):
        with self.lock:
            self.d.clear()


_photos, _heads, _pieces, _token = _Kept(50, 86400), _Kept(24, 86400), _Kept(KEEP, 86400), _Kept(1, 1200)


def clear():
    for k in (_photos, _heads, _pieces, _token):
        k.clear()


# ---- places
def lonlat(x: float, y: float) -> tuple[float, float]:
    return math.degrees(x / R), math.degrees(2 * math.atan(math.exp(y / R)) - math.pi / 2)


def utm(lon, lat, zone: int):
    """Longitude and latitude (numpy arrays or numbers, degrees) to UTM north, metres (Krueger's series, good to a millimetre)."""
    import numpy as np
    n = 1 / 298.257222101
    n = n / (2 - n)
    A = R / (1 + n) * (1 + n * n / 4 + n ** 4 / 64)
    a = (n / 2 - 2 * n * n / 3 + 5 * n ** 3 / 16, 13 * n * n / 48 - 3 * n ** 3 / 5, 61 * n ** 3 / 240)
    e = 2 * math.sqrt(n) / (1 + n)
    phi, lam = np.radians(lat), np.radians(np.asarray(lon) - (zone * 6 - 183))
    t = np.sinh(np.arctanh(np.sin(phi)) - e * np.arctanh(e * np.sin(phi)))
    xi, eta = np.arctan2(t, np.cos(lam)), np.arctanh(np.sin(lam) / np.sqrt(1 + t * t))
    E = eta + sum(a[j - 1] * np.cos(2 * j * xi) * np.sinh(2 * j * eta) for j in (1, 2, 3))
    N = xi + sum(a[j - 1] * np.sin(2 * j * xi) * np.cosh(2 * j * eta) for j in (1, 2, 3))
    return 500000 + 0.9996 * A * E, 0.9996 * A * N


# ---- which photos
def _find(x: float, y: float) -> list[dict]:
    """The photos around a place, newest first: [{id, href, zone, at (E, N of the top left), px, size, date}]."""
    (w, s), (e, n) = lonlat(x - 1500, y - 1500), lonlat(x + 1500, y + 1500)
    ask = {"collections": ["naip"], "bbox": [w, s, e, n], "limit": 60, "sortby": [{"field": "datetime", "direction": "desc"}]}
    got = json.loads(fetch(API + "stac/v1/search", body=json.dumps(ask).encode()))
    out = []
    for f in got.get("features") or []:
        p, href = f.get("properties") or {}, ((f.get("assets") or {}).get("image") or {}).get("href") or ""
        code = str(p.get("proj:code") or p.get("proj:epsg") or "").split(":")[-1]
        tr, shape = p.get("proj:transform"), p.get("proj:shape")
        if not href.startswith(FILES) or not code.isdigit() or not tr or not shape or int(code) // 100 not in (269, 326) or tr[1] or tr[3]:
            continue
        out.append({"id": f["id"], "href": href, "zone": int(code) % 100, "at": (float(tr[2]), float(tr[5])), "px": float(tr[0]),
                    "size": (int(shape[1]), int(shape[0])), "date": str(p.get("datetime") or "")[:10]})
    out.sort(key=lambda p: p["date"], reverse=True)
    return out


def _signed(href: str) -> str:
    return href + "?" + _token.get("t", lambda: json.loads(fetch(API + "sas/v1/token/naip"))["token"])


# ---- the file: a "cloud optimized" TIFF, cut in square pieces, with smaller copies of itself for zooming out
_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 12: 8, 16: 8, 18: 8}
_KIND = {1: "B", 3: "H", 4: "I", 7: "B", 12: "d", 16: "Q", 18: "Q"}


def _open(photo: dict) -> list[dict]:
    """Its levels, sharpest first: [{w, h, tw, th, comp, pred, bands, planar, photo, offs, counts, tables}]."""
    url = _signed(photo["href"])
    head = fetch(url, span=(0, HEAD - 1))
    if head[:2] not in (b"II", b"MM"):
        raise Missing("not a TIFF")
    en = "<" if head[:2] == b"II" else ">"
    big = struct.unpack(en + "H", head[2:4])[0] == 43
    step, num, ptr = (20, "Q", 8) if big else (12, "H", 4)
    off = struct.unpack(en + ("Q" if big else "I"), head[8:16] if big else head[4:8])[0]

    def piece(a, n):
        return head[a:a + n] if a + n <= len(head) else fetch(url, span=(a, a + n - 1))
    levels = []
    while off and len(levels) < 12:
        c = struct.calcsize(num)
        count = struct.unpack(en + num, piece(off, c))[0]
        if count > 200:
            raise Missing("not a readable TIFF")
        rows, tags = piece(off + c, count * step + ptr), {}
        for i in range(count):
            r = rows[i * step:(i + 1) * step]
            tag, kind, n = struct.unpack(en + ("HHQ" if big else "HHI"), r[:step - ptr])
            if tag not in (254, 256, 257, 258, 259, 262, 277, 284, 317, 322, 323, 324, 325, 347) or kind not in _KIND or n > 200000:
                continue
            size = _SIZE[kind] * n
            raw = r[step - ptr:][:size] if size <= ptr else piece(struct.unpack(en + ("Q" if big else "I"), r[step - ptr:])[0], size)
            tags[tag] = raw if kind == 7 else struct.unpack(f"{en}{n}{_KIND[kind]}", raw)
        off = struct.unpack(en + ("Q" if big else "I"), rows[count * step:])[0]

        def one(t, d=0):
            return tags[t][0] if t in tags else d
        if 324 not in tags or one(254) & 4 or any(b != 8 for b in tags.get(258, (8,))):                # 4: a mask, not a picture
            continue
        levels.append({"w": one(256), "h": one(257), "tw": one(322), "th": one(323), "comp": one(259, 1), "pred": one(317, 1), "bands": one(277, 1),
                       "planar": one(284, 1), "photo": one(262), "offs": tags[324], "counts": tags[325], "tables": tags.get(347)})
    if not levels or levels[0]["bands"] < 3:
        raise Missing("no picture in the file")
    return levels


def _decode(lv: dict, raw: bytes, bands: int):
    """One piece as an array (th, tw, bands)."""
    import numpy as np
    if lv["comp"] in (8, 32946):
        raw = zlib.decompress(raw)
    elif lv["comp"] == 7:
        from PIL import Image
        if lv["tables"]:                                                 # the tables all pieces share, put back in front
            raw = bytes(lv["tables"])[:-2] + raw[2:]
        im = Image.open(io.BytesIO(raw))
        if lv["photo"] == 2 and im.mode == "RGB":
            im.draft(None, None)
        return np.asarray(im).reshape(lv["th"], lv["tw"], -1)
    elif lv["comp"] != 1:
        raise Missing(f"a packing that isn't known ({lv['comp']})")
    a = np.frombuffer(raw, np.uint8, lv["th"] * lv["tw"] * bands).reshape(lv["th"], lv["tw"], bands)
    return np.cumsum(a, axis=1, dtype=np.uint8) if lv["pred"] == 2 else a


def _piece(photo: dict, k: int, col: int, row: int):
    """One square of a level, red green blue."""
    import numpy as np

    def read():
        lv = _heads.get(photo["id"], lambda: _open(photo))[k]
        across, down = -(-lv["w"] // lv["tw"]), -(-lv["h"] // lv["th"])
        i = row * across + col

        def raw(j):
            if not lv["counts"][j]:
                return None
            return fetch(_signed(photo["href"]), span=(lv["offs"][j], lv["offs"][j] + lv["counts"][j] - 1))
        if lv["planar"] == 2:                                            # each colour on its own
            parts = [raw(i + b * across * down) for b in range(3)]
            if any(p is None for p in parts):
                return np.zeros((lv["th"], lv["tw"], 3), np.uint8)
            return np.concatenate([_decode(lv, p, 1) for p in parts], axis=2)
        d = raw(i)
        return np.zeros((lv["th"], lv["tw"], 3), np.uint8) if d is None else _decode(lv, d, lv["bands"])[:, :, :3].copy()
    return _pieces.get((photo["id"], k, col, row), read)


# ---- the picture
def _grid(x0, y0, x1, y1, w, h, zone):
    """Where every pixel is in UTM: worked out at 17 x 17 places and stretched between (straight to a few millimetres there)."""
    import numpy as np
    m = 17
    gx, gy = np.meshgrid(np.linspace(x0, x1, m), np.linspace(y1, y0, m))
    lon, lat = np.degrees(gx / R), np.degrees(2 * np.arctan(np.exp(gy / R)) - np.pi / 2)
    out = []
    u, v = (np.arange(w) + 0.5) / w * (m - 1), (np.arange(h) + 0.5) / h * (m - 1)
    iu, iv = np.minimum(u.astype(int), m - 2), np.minimum(v.astype(int), m - 2)
    fu, fv = (u - iu)[None, :], (v - iv)[:, None]
    for g in utm(lon, lat, zone):
        a = g[:, iu] * (1 - fu) + g[:, iu + 1] * fu
        out.append(a[iv] * (1 - fv) + a[iv + 1] * fv)
    return out


def picture(x0: float, y0: float, x1: float, y1: float, width: int, height: int) -> tuple[bytes, str]:
    """(the newest photo between two corners, as a JPEG; the day it was taken). Missing when there's none for the whole of it."""
    import numpy as np
    from PIL import Image
    cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
    photos = _photos.get((round(cx / 1000), round(cy / 1000)), lambda: _find(round(cx / 1000) * 1000, round(cy / 1000) * 1000))
    ground = (x1 - x0) / width / math.cosh(cy / R)                        # metres on the ground in one pixel
    out, empty = np.zeros((height, width, 3), np.uint8), np.ones((height, width), bool)
    grids, used, ring, date = {}, 0, [], ""
    for p in photos[:24]:
        if p["zone"] not in grids:
            grids[p["zone"]] = _grid(x0, y0, x1, y1, width, height, p["zone"])
        E, N = grids[p["zone"]]
        c, r = (E - p["at"][0]) / p["px"], (p["at"][1] - N) / p["px"]     # in its sharpest pixels
        want = empty & (c >= 0) & (r >= 0) & (c < p["size"][0]) & (r < p["size"][1])
        if want.sum() < 50:
            continue
        levels = _heads.get(p["id"], lambda p=p: _open(p))
        k = max([i for i, lv in enumerate(levels) if p["px"] * levels[0]["w"] / lv["w"] <= max(ground * 1.35, p["px"])], default=0)
        lv = levels[k]
        c, r = c * lv["w"] / levels[0]["w"] - 0.5, r * lv["h"] / levels[0]["h"] - 0.5
        c0, c1, r0, r1 = (max(0, int(f(a[want]))) for a, f in ((c, np.min), (c, np.max), (r, np.min), (r, np.max)))
        cols, rows = range(c0 // lv["tw"], min(c1 + 1, lv["w"] - 1) // lv["tw"] + 1), range(r0 // lv["th"], min(r1 + 1, lv["h"] - 1) // lv["th"] + 1)
        used += len(cols) * len(rows)
        if used > MAX_PIECES:
            raise Missing("too large an area")
        spots = [(a, b) for b in rows for a in cols]
        with ThreadPoolExecutor(min(12, len(spots))) as pool:
            got = list(pool.map(lambda s: _piece(p, k, *s), spots))
        ring += [(p, k, a, b) for b in range(rows[0] - 1, rows[-1] + 2) for a in range(cols[0] - 1, cols[-1] + 2)
                 if (a, b) not in spots and 0 <= a * lv["tw"] < lv["w"] and 0 <= b * lv["th"] < lv["h"]]
        sheet = np.zeros((len(rows) * lv["th"], len(cols) * lv["tw"], 3), np.uint8)
        for (a, b), part in zip(spots, got):
            sheet[(b - rows[0]) * lv["th"]:(b - rows[0] + 1) * lv["th"], (a - cols[0]) * lv["tw"]:(a - cols[0] + 1) * lv["tw"]] = part
        cc, rr = (c[want] - cols[0] * lv["tw"]).clip(0, sheet.shape[1] - 1.001), (r[want] - rows[0] * lv["th"]).clip(0, sheet.shape[0] - 1.001)
        ci, ri = cc.astype(int), rr.astype(int)
        fc, fr = (cc - ci)[:, None].astype(np.float32), (rr - ri)[:, None].astype(np.float32)
        px = (sheet[ri, ci] * (1 - fc) + sheet[ri, ci + 1] * fc) * (1 - fr) + (sheet[ri + 1, ci] * (1 - fc) + sheet[ri + 1, ci + 1] * fc) * fr
        real = sheet[ri, ci].any(axis=1)                                  # black: outside what was flown
        iy, ix = np.nonzero(want)
        out[iy[real], ix[real]] = px[real].round().astype(np.uint8)
        empty[iy[real], ix[real]] = False
        date = date or p["date"]
        if empty.mean() < 0.002:
            break
    if empty.mean() > 0.02:
        raise Missing("no photo of the whole of it")
    _ahead(ring)
    buf = io.BytesIO()
    Image.fromarray(out).save(buf, "JPEG", quality=88)
    return buf.getvalue(), date


def _quiet(what):
    try:
        what()
    except Exception as exc:  # noqa: BLE001 - only a head start
        log.info("reading ahead failed: %s", exc)


_next: list = []
_next_lock = threading.Lock()


def _ahead(ring: list) -> None:
    """Read the pieces next to a picture that was asked for, so that moving the map finds them here. The latest picture's come first."""
    if not AHEAD or not ring or len(ring) > 24:
        return

    def run():
        while True:
            with _next_lock:
                if not _next:
                    _ahead.busy = False
                    return
                p, k, a, b = _next.pop(0)
            try:
                _piece(p, k, a, b)
            except Exception as exc:  # noqa: BLE001 - only a head start
                log.info("reading ahead failed: %s", exc)
    with _next_lock:
        _next[:] = ring
        if _ahead.busy:
            return
        _ahead.busy = True
    threading.Thread(target=run, daemon=True, name="aerial-next").start()


_ahead.busy = False


def warm(x: float, y: float) -> None:
    """Read what's around an address already, while the page gets ready to ask for it. Never waits, never fails."""
    if not AHEAD:
        return
    threading.Thread(target=lambda: _quiet(lambda: _signed("")), daemon=True).start()          # the pass for the files, beside the search

    def run():
        try:
            picture(x - 130, y - 90, x + 130, y + 90, 867, 600)
        except Exception as exc:  # noqa: BLE001 - only a head start
            log.info("reading ahead failed: %s", exc)
    threading.Thread(target=run, daemon=True, name="aerial-ahead").start()
