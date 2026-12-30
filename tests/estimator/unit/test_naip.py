"""The newest aerial photo, read from its file in pieces (estimator/estimating/naip.py, 2026-12-28). A small made-up photo file stands in for the
real ones: nothing goes out. What matters most is that a place on the picture is where it is on the ground, since square feet come from it."""
import io
import json
import struct
import threading
import zlib

import numpy as np
import pytest
from PIL import Image

from estimator.estimating import aerial, naip

LAT, LON, ZONE, PX = 29.1231584, -81.0067604, 17, 0.5
X, Y = aerial.mercator(LAT, LON)


def tiff(levels, big, planar=1, bands=4, comp=8, pred=2):
    """A cloud optimized TIFF of these arrays, sharpest first, in pieces of 64 x 64."""
    T = 64
    head, body, n_ifd = bytearray(), bytearray(), []
    for a in levels:
        h, w = a.shape[:2]
        across, down = -(-w // T), -(-h // T)
        full = np.zeros((down * T, across * T, bands), np.uint8)
        full[:h, :w, :3] = a
        parts = []
        for b in ([None] if planar == 1 else range(bands)):
            for r in range(down):
                for c in range(across):
                    p = full[r * T:(r + 1) * T, c * T:(c + 1) * T]
                    p = p if b is None else p[:, :, b:b + 1]
                    if comp == 7:
                        out = io.BytesIO()
                        Image.fromarray(p[:, :, :3]).save(out, "JPEG", quality=95)
                        parts.append(out.getvalue())
                        continue
                    if pred == 2:
                        p = np.diff(p, axis=1, prepend=np.zeros((T, 1, p.shape[2]), np.uint8)).astype(np.uint8)
                    parts.append(zlib.compress(p.tobytes()) if comp == 8 else p.tobytes())
        n_ifd.append((w, h, parts))
    num, ptr, code = ("Q", 8, 16) if big else ("I", 4, 4)
    start = 16 if big else 8
    size = 60000                                                          # the pieces come after all the lists
    at = size
    pos = start
    blobs = []
    for i, (w, h, parts) in enumerate(n_ifd):
        offs = []
        for p in parts:
            offs.append(at)
            body += p
            at += len(p)
        rows = [(254, 4, [1 if i else 0]), (256, 4, [w]), (257, 4, [h]), (258, 3, [8] * bands), (259, 3, [comp]), (262, 3, [6 if comp == 7 else 2]), (277, 3, [bands]),
                (284, 3, [planar]), (317, 3, [pred]), (322, 3, [T]), (323, 3, [T]), (324, code, offs), (325, 4, [len(p) for p in parts])]
        step = 20 if big else 12
        table = pos + (8 if big else 2) + len(rows) * step + ptr
        ifd, extra = bytearray(struct.pack("<Q" if big else "<H", len(rows))), bytearray()
        for tag, kind, vals in rows:
            raw = struct.pack(f"<{len(vals)}" + {3: "H", 4: "I", 16: "Q"}[kind], *vals)
            ifd += struct.pack("<HHQ" if big else "<HHI", tag, kind, len(vals))
            if len(raw) <= ptr:
                ifd += raw.ljust(ptr, b"\0")
            else:
                ifd += struct.pack("<" + num, table + len(extra))
                extra += raw
        pos = table + len(extra)
        ifd += struct.pack("<" + num, pos if i < len(n_ifd) - 1 else 0)
        blobs.append(bytes(ifd + extra))
    head = (struct.pack("<2sHHHQ", b"II", 43, 8, 0, 16) if big else struct.pack("<2sHI", b"II", 42, 8)) + b"".join(blobs)
    assert len(head) < size
    return head.ljust(size, b"\0") + bytes(body)


class World:
    """One photo file, 512 x 512 half-metre pixels around the place, and what was asked for."""

    def __init__(self, **kw):
        E, N = (float(v) for v in naip.utm(LON, LAT, ZONE))
        self.e0, self.n0 = round(E) - 128, round(N) + 128
        c, r = np.meshgrid(np.arange(512), np.arange(512))
        e, n = self.e0 + (c + 0.5) * PX, self.n0 - (r + 0.5) * PX
        a = np.stack([60 + (np.floor(e / 20) % 2) * 100, 60 + (np.floor(n / 20) % 2) * 100, np.full(e.shape, 90)], axis=2).astype(np.uint8)      # 20 m squares, on the metre grid
        self.data = tiff([a, a[::2, ::2], a[::4, ::4]], **{"big": True, **kw})
        self.asked, self.items = [], [self.item("new", "2025-10-31")]
        self.lock = threading.Lock()

    def item(self, name, date, de=0):
        return {"id": name, "assets": {"image": {"href": f"{naip.FILES}naip/{name}.tif"}}, "properties": {
            "datetime": date + "T16:00:00Z", "proj:code": "EPSG:26917", "proj:transform": [PX, 0, self.e0 + de, 0, -PX, self.n0, 0, 0, 1], "proj:shape": [512, 512]}}

    def fetch(self, url, *, body=None, span=None, timeout=12):
        with self.lock:
            self.asked.append((url.split("?")[0], span))
        if "stac" in url:
            return json.dumps({"features": self.items}).encode()
        if "token" in url:
            return b'{"token": "sig=x"}'
        assert "?sig=x" in url
        return self.data[span[0]:span[1] + 1]


@pytest.fixture
def world(monkeypatch):
    def make(**kw):
        w = World(**kw)
        monkeypatch.setattr(naip, "fetch", w.fetch)
        monkeypatch.setattr(naip, "AHEAD", False)
        naip.clear()
        return w
    yield make
    naip.clear()


def shot(half=60, w=600, h=600, dx=0.0):
    d, date = naip.picture(X - half + dx, Y - half, X + half + dx, Y + half, w, h)
    return np.asarray(Image.open(io.BytesIO(d))).astype(int), date


def test_utm_is_right():
    """Against the national survey's own numbers (NOAA NGS, GRS80), and the middle of a zone."""
    e, n = naip.utm(-81.0, 29.0, 17)
    assert float(e) == pytest.approx(500000, abs=0.001) and float(n) == pytest.approx(3207985.6, abs=0.2)
    e2, n2 = naip.utm(-80.0, 40.0, 17)
    assert float(e2) == pytest.approx(585360.46, abs=0.05) and float(n2) == pytest.approx(4428236.06, abs=0.05)


@pytest.mark.parametrize("kw", [{}, {"big": False}, {"planar": 2}, {"pred": 1}, {"comp": 1}, {"comp": 7, "bands": 3, "pred": 1}])
def test_every_place_is_where_it_is_on_the_ground(world, kw):
    w = world(**kw)
    im, date = shot()
    assert date == "2025-10-31"
    # every pixel's own place on the ground, worked out on its own, says which square it's in
    c, r = np.meshgrid(np.arange(600), np.arange(600))
    lon, lat = np.degrees((X - 60 + (c + 0.5) / 5) / naip.R), np.degrees(2 * np.arctan(np.exp((Y + 60 - (r + 0.5) / 5) / naip.R)) - np.pi / 2)
    e, n = naip.utm(lon, lat, ZONE)
    far = (np.abs((e / 20) % 1 - 0.5) < 0.45) & (np.abs((n / 20) % 1 - 0.5) < 0.45)          # a metre from an edge at least
    assert far.mean() > 0.7
    assert (abs(im[..., 0] - (60 + (np.floor(e / 20) % 2) * 100))[far] < 14).all() and (abs(im[..., 1] - (60 + (np.floor(n / 20) % 2) * 100))[far] < 14).all()
    assert sum(1 for u, s in w.asked if s and s[0] == 0) == 1                                 # the head once
    assert sum(1 for u, s in w.asked if s and s[0]) <= 48                                     # and only pieces, never the file


def test_what_is_here_is_not_asked_for_again_and_zooming_out_uses_the_small_copy(world):
    w = world()
    shot()
    n = len(w.asked)
    shot(half=30)
    shot(half=55, dx=1)
    assert len(w.asked) == n
    small, _ = shot(half=70, w=80, h=80)                                                      # 1.75 m a pixel: from the smallest copy
    assert len(w.asked) - n <= 9 and small.std() > 20


def test_an_older_photo_fills_in_and_none_says_so(world):
    w = world()
    w.items = [w.item("new", "2025-10-31", de=128), w.item("old", "2022-01-05")]             # the new one covers the east half
    im, date = shot()
    assert date == "2025-10-31" and (im.sum(axis=2) > 60).all()
    assert {u.rsplit("/", 1)[1] for u, s in w.asked if s} == {"new.tif", "old.tif"}
    naip.clear()
    w.items = [w.item("new", "2025-10-31", de=128)]
    with pytest.raises(naip.Missing, match="whole"):
        shot()
    naip.clear()
    w.items = [{**w.item("x", "2025-01-01"), "assets": {"image": {"href": "https://elsewhere.example/x.tif"}}}]      # never read from anywhere else
    with pytest.raises(naip.Missing):
        shot()
    assert not any("elsewhere" in u for u, _ in w.asked)


def test_the_map_uses_it_and_has_the_other_one_when_it_does_not_work(world, monkeypatch):
    w = world()
    usgs = []

    def slow(url, timeout=20):
        usgs.append(url)
        out = io.BytesIO()
        Image.fromarray(np.random.default_rng(1).integers(0, 255, (300, 300, 3), np.uint8)).save(out, "JPEG")
        return "image/jpeg", out.getvalue()
    monkeypatch.setattr(aerial, "fetch", slow)
    box, info = (X - 50, Y - 50, X + 50, Y + 50, 300, 300), {}
    assert aerial.picture(*box, info=info) and info == {"date": "2025-10-31"} and not usgs
    assert aerial.picture(*box, other=True, info={}) and len(usgs) == 1
    naip.clear()
    w.items = []
    info = {}
    assert aerial.picture(*box, info=info) and len(usgs) == 2 and not info
    naip.clear()
    w.items, w.data = [w.item("new", "2025-10-31")], b"broken" * 9000
    assert aerial.picture(*box) and len(usgs) == 3


def test_two_at_once_read_it_once(world):
    w = world()
    got = []
    ts = [threading.Thread(target=lambda: got.append(shot()[0].sum())) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    asked = [a for a in w.asked if a[1]]
    assert len(set(got)) == 1 and len(asked) == len(set(asked))


def test_reading_ahead_has_the_neighbours_here(world, monkeypatch):
    w = world()
    monkeypatch.setattr(naip, "AHEAD", True)
    shot(half=20)
    for _ in range(200):
        if not naip._ahead.busy:
            break
        threading.Event().wait(0.02)
    n = len(w.asked)
    monkeypatch.setattr(naip, "AHEAD", False)
    shot(half=20, dx=25)
    assert len(w.asked) == n
