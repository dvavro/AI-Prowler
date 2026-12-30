"""Lexi lip-sync v3 stabilized Tier-1 builder (2026-12-19).

David deployed photographic keyshapes v2: mouth better, but lower
chin and nose wiggle/twitch while talking. Measured cause: each
keyshape tile is a full 360x338 lower-face crop whose nose/chin/jaw
landmarks are displaced vs the canonical home pose by up to ~29px
(nose dy), and the v2 runtime mask (ellipse cx282 cy640 rx178
ry168) covers nose, chin and jaw at alpha=1, so blending tiles
moves the whole lower face.

V3 (zero AI credits, no downloads, phone+desktop):
1. Thin-plate-spline warp of every tile anchoring nose (full),
   jaw dx (full) / jaw dy (0.4) and chin dy (0.35) toward home
   geometry. Chin/jaw vertical is only partial in the ATLAS so
   real jaw-drop mouth openness is not squeezed out; the runtime
   mask (below) is what fixes chin/jaw in the composite.
2. Ring colour re-match to the home pose in the feather ring.
3. Runtime (stage.js): mouth-only superellipse mask excluding
   nose/chin/jaw, temporal low-pass on blend weights (tau 35ms),
   amplitude caps. This script mirrors that mask/smoothing for
   the proof render and metrics.

Outputs: lexi/web/media/lexi-keyshapes-v3.jpg, proof MP4 +
contact sheet + metrics JSON in the work root, manifest entry.
Run on the build PC: python lexi/build_keyshapes_v3.py
"""
import hashlib
import json
import math
import os
import tempfile
import struct

import numpy as np
from PIL import Image, ImageDraw
from scipy.ndimage import map_coordinates
from scipy.signal import fftconvolve

# AI-Prowler's own folder is where this file is; the proof pictures go to the temp folder, never next to the program (2026-12-30).
A = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
W = os.path.join(tempfile.gettempdir(), "lexi_keyshapes")
os.makedirs(W, exist_ok=True)
MEDIA = os.path.join(A, "lexi", "web", "media")
VIS = ["sil", "PP", "FF", "TH", "DD", "kk", "CH", "SS",
       "nn", "RR", "aa", "E", "I", "O", "U"]
# Canonical home-pose landmarks (stage px, measured on the grid
# overlay of lexi-home-pose.jpg: eyes y~490, nose tip y~552,
# lips y~598 corners x207/357, chin y~672).
HOME_PTS = {"nose_tip": (282, 552), "nose_base": (282, 562),
            "chin": (282, 672), "jawL": (212, 642),
            "jawR": (352, 642), "lipL": (207, 596),
            "lipR": (357, 596), "lipC": (282, 598)}
SIZES = {"nose_tip": (34, 26), "nose_base": (34, 20),
         "chin": (44, 30), "jawL": (30, 34), "jawR": (30, 34),
         "lipL": (26, 20), "lipR": (26, 20), "lipC": (36, 22)}
ANCHOR_SCALE = {"nose_tip": (1.0, 1.0), "nose_base": (1.0, 1.0),
                "chin": (1.0, 0.35), "jawL": (1.0, 0.4),
                "jawR": (1.0, 0.4)}
FIXED = [(102, 470), (282, 470), (462, 470), (102, 640),
         (462, 640), (102, 808), (282, 808), (462, 808)]

home = np.asarray(Image.open(
    os.path.join(MEDIA, "lexi-home-pose.jpg")).convert("RGB")
    ).astype(float)
atlas = np.asarray(Image.open(
    os.path.join(MEDIA, "lexi-keyshapes.jpg")).convert("RGB")
    ).astype(float)
H = home.mean(2)
homecrop = home[470:808, 102:462]


def match(tile_gray, cx, cy, hw, hh, search=45):
    """NCC template match of the home patch in a tile."""
    t = H[cy - hh:cy + hh + 1, cx - hw:cx + hw + 1]
    t = t - t.mean()
    tcx, tcy = cx - 102, cy - 470
    x0, x1 = max(0, tcx - search), min(360, tcx + search + 1)
    y0, y1 = max(0, tcy - search), min(338, tcy + search + 1)
    reg = tile_gray[y0:y1, x0:x1]
    num = fftconvolve(reg, t[::-1, ::-1], mode="valid")
    th, tw = t.shape

    def integ(a):
        return np.pad(a, ((1, 0), (1, 0))).cumsum(0).cumsum(1)
    I, I2 = integ(reg), integ(reg * reg)
    s = I[th:, tw:] - I[:-th, tw:] - I[th:, :-tw] + I[:-th, :-tw]
    s2 = (I2[th:, tw:] - I2[:-th, tw:] - I2[th:, :-tw]
          + I2[:-th, :-tw])
    var = np.maximum(s2 - s * s / (th * tw), 1e-6)
    ncc = num / np.sqrt(var * (t * t).sum())
    iy, ix = np.unravel_index(np.argmax(ncc), ncc.shape)
    return (float(x0 + ix + hw + 102), float(y0 + iy + hh + 470),
            float(ncc[iy, ix]))


def measure(tiles):
    out = {}
    for i, v in enumerate(VIS):
        g = tiles[i].mean(2)
        out[v] = {k: match(g, cx, cy, *SIZES[k])
                  for k, (cx, cy) in HOME_PTS.items()}
    return out


def variance_table(meas):
    tab = {}
    for k, (hx, hy) in HOME_PTS.items():
        dx = [meas[v][k][0] - hx for v in VIS]
        dy = [meas[v][k][1] - hy for v in VIS]
        tab[k] = {"home": [hx, hy],
                  "dx_range": [min(dx), max(dx)],
                  "dx_sd": round(float(np.std(dx)), 2),
                  "dy_range": [min(dy), max(dy)],
                  "dy_sd": round(float(np.std(dy)), 2),
                  "per_viseme": {v: [meas[v][k][0] - hx,
                                     meas[v][k][1] - hy,
                                     round(meas[v][k][2], 2)]
                                 for v in VIS}}
    return tab


ys, xs = np.mgrid[0:338, 0:360].astype(float)
SX, SY = xs + 102, ys + 470


def ss_arr(a, b, v):
    x = np.clip((v - a) / (b - a), 0, 1)
    return x * x * (3 - 2 * x)


def mask_alpha_v3(sx, sy):
    """Mirror of stage.js maskAlphaAt (mouth-only)."""
    nx, ny = (sx - 282) / 112.0, (sy - 614) / 52.0
    r = (np.abs(nx) ** 3 + np.abs(ny) ** 3) ** (1 / 3)
    a = (1 - ss_arr(0.62, 1.0, r)) * ss_arr(556, 576, sy) \
        * (1 - ss_arr(648, 670, sy))
    for jx, jy in [(212, 642), (352, 642)]:
        d = np.sqrt((sx - jx) ** 2 + (sy - jy) ** 2)
        a = a * (1 - 0.92 * np.exp(-(d / 30.0) ** 2))
    return a


ALPHA_NEW = mask_alpha_v3(SX, SY)
r_old = np.sqrt(((SX - 282) / 178) ** 2 + ((SY - 640) / 168) ** 2)
ALPHA_OLD = 1 - ss_arr(0.52, 1.0, r_old)


def tps_field(pts, deltas):
    P = np.array(pts, float)
    D = np.array(deltas, float)
    n = len(P)

    def U(r2):
        return np.where(r2 > 0,
                        r2 * np.log(np.maximum(r2, 1e-9)) / 2, 0.0)
    K = U(((P[:, None, :] - P[None, :, :]) ** 2).sum(2))
    A_ = np.zeros((n + 3, n + 3))
    A_[:n, :n] = K + np.eye(n) * 8.0
    A_[:n, n] = 1
    A_[:n, n + 1] = P[:, 0] / 100
    A_[:n, n + 2] = P[:, 1] / 100
    A_[n:, :n] = A_[:n, n:].T
    rhs = np.zeros((n + 3, 2))
    rhs[:n] = D
    sol = np.linalg.solve(A_, rhs)
    gx, gy = SX.ravel(), SY.ravel()
    r2 = (gx[:, None] - P[None, :, 0]) ** 2 \
        + (gy[:, None] - P[None, :, 1]) ** 2
    F = U(r2) @ sol[:n] + sol[n] \
        + np.outer(gx / 100, sol[n + 1]) \
        + np.outer(gy / 100, sol[n + 2])
    return F[:, 0].reshape(xs.shape), F[:, 1].reshape(xs.shape)


def warp_tile(tile, v, meas):
    if v == "sil":
        return tile.copy()
    pts, deltas = [], []
    for k, (fx, fy) in ANCHOR_SCALE.items():
        mx, my, _ = meas[v][k]
        hx, hy = HOME_PTS[k]
        pts.append((hx, hy))
        deltas.append(((hx - mx) * fx, (hy - my) * fy))
    for fx, fy in FIXED:
        pts.append((fx, fy))
        deltas.append((0, 0))
    dx, dy = tps_field(pts, deltas)
    out = np.empty_like(tile)
    for c in range(3):
        out[..., c] = map_coordinates(tile[..., c],
                                      [ys - dy, xs - dx],
                                      order=1, mode="nearest")
    return out


tiles_v2 = [atlas[(i // 5) * 338:(i // 5 + 1) * 338,
                  (i % 5) * 360:(i % 5 + 1) * 360]
            for i in range(15)]
meas_v2 = measure(tiles_v2)
tiles_v3 = [warp_tile(tiles_v2[i], VIS[i], meas_v2)
            for i in range(15)]
# Ring colour re-match to home in the v3 feather ring.
ring = (ALPHA_NEW > 0.03) & (ALPHA_NEW < 0.55)
for i, v in enumerate(VIS):
    if v == "sil":
        continue
    t = tiles_v3[i]
    for c in range(3):
        a, b = t[..., c][ring], homecrop[..., c][ring]
        ga = np.percentile(a, [25, 75])
        gb = np.percentile(b, [25, 75])
        gain = float(np.clip((gb[1] - gb[0])
                             / max(ga[1] - ga[0], 1), 0.92, 1.08))
        off = float(np.clip(np.median(b) - gain * np.median(a),
                            -12, 12))
        t[..., c] = np.clip(t[..., c] * gain + off, 0, 255)
    tiles_v3[i] = t
meas_v3 = measure(tiles_v3)

out_atlas = np.zeros((1014, 1800, 3))
for i in range(15):
    out_atlas[(i // 5) * 338:(i // 5 + 1) * 338,
              (i % 5) * 360:(i % 5 + 1) * 360] = tiles_v3[i]
v3_path = os.path.join(MEDIA, "lexi-keyshapes-v3.jpg")
Image.fromarray(out_atlas.astype(np.uint8)).save(
    v3_path, quality=88)
print("wrote", v3_path, os.path.getsize(v3_path))

# ---- speech simulation (mirrors stage.js) ----
SHAPES = {
    "sil": (0, 0.15, 0, 0.1, 0, 0, 0.1),
    "PP": (0, 0, 0.1, 1, 0, 0, 0),
    "FF": (0.12, 0.25, 0, 0.3, 0.9, 0.08, 0.1),
    "TH": (0.22, 0.3, 0, 0, 0.7, 0.15, 0.1),
    "DD": (0.28, 0.35, 0, 0, 0.55, 0.22, 0.15),
    "kk": (0.38, 0.2, 0, 0, 0.25, 0.35, 0.1),
    "CH": (0.3, -0.1, 0.45, 0, 0.35, 0.25, 0.15),
    "SS": (0.14, 0.55, 0, 0, 0.95, 0.08, 0.25),
    "nn": (0.08, 0.3, 0, 0.1, 0.4, 0.05, 0.1),
    "RR": (0.32, 0, 0.4, 0, 0.3, 0.28, 0.1),
    "aa": (1, 0.25, 0, 0, 0.35, 1, 0.15),
    "E": (0.42, 0.75, 0, 0, 0.8, 0.38, 0.45),
    "I": (0.3, 0.9, 0, 0, 0.85, 0.25, 0.6),
    "O": (0.78, -0.35, 0.9, 0, 0.2, 0.72, 0.05),
    "U": (0.48, -0.55, 1, 0, 0.15, 0.4, 0)}
NEUTRAL = np.array([0.16, 0.3, 0, 0, 0.3, 0.12, 0.15])
TAU = np.array([0.045, 0.055, 0.055, 0.028, 0.05, 0.07, 0.08])
KEYW = np.array([1.7, 0.8, 1.0, 1.3, 0.7, 1.0, 0.4])
SEQ = [("sil", .25), ("aa", .14), ("I", .12), ("aa", .1),
       ("PP", .09), ("sil", .08), ("DD", .07), ("E", .12),
       ("kk", .08), ("SS", .11), ("I", .1), ("sil", .12),
       ("aa", .13), ("I", .1), ("DD", .07), ("I", .09),
       ("SS", .1), ("PP", .09), ("aa", .13), ("CH", .1),
       ("RR", .1), ("sil", .2), ("U", .12), ("aa", .12),
       ("SS", .1), ("sil", .07), ("aa", .12), ("nn", .09),
       ("sil", .07), ("DD", .07), ("O", .14), ("DD", .07),
       ("aa", .12), ("I", .1), ("sil", .25), ("O", .15),
       ("PP", .09), ("E", .11), ("nn", .09), ("sil", .07),
       ("DD", .07), ("E", .11), ("sil", .07), ("CH", .1),
       ("aa", .13), ("PP", .09), ("SS", .11), ("sil", .07),
       ("PP", .09), ("I", .1), ("I", .08), ("SS", .11),
       ("sil", .3)]
TRACK, _t = [], 0.0
for _v, _d in SEQ:
    TRACK.append((_v, _t, _t + _d))
    _t += _d
DUR = _t


def ss1(a, b, v):
    x = min(1, max(0, (v - a) / (b - a)))
    return x * x * (3 - 2 * x)


def shape_at(t):
    for i, (v, s, e) in enumerate(TRACK):
        if s <= t < e:
            target = np.array(SHAPES[v], float)
            if v == "sil":
                target = NEUTRAL + (target - NEUTRAL) \
                    * ss1(0.06, 0.18, e - s)
            if i + 1 < len(TRACK) and e - t < 0.045:
                nv, ns, ne = TRACK[i + 1]
                nt = np.array(SHAPES[nv], float)
                if nv == "sil" and ne - ns < 0.18:
                    nt = NEUTRAL
                target = target + (nt - target) \
                    * (1 - (e - t) / 0.045) * 0.35
            stress = 0.85 + 0.3 * min(1, (e - s) / 0.14) \
                if v in ("aa", "O") else 1
            target[0] *= stress
            target[5] *= stress
            return target
    return np.array(SHAPES["sil"], float)


def key_weights(s):
    d = np.array([(((s - np.array(SHAPES[v])) * KEYW) ** 2).sum()
                  for v in VIS])
    w = np.exp(-d / 0.07)
    idx = np.argsort(-w)[:3]
    out = np.zeros(15)
    out[idx] = w[idx] / w[idx].sum()
    return out


def cap_shape(s):
    s = s.copy()
    s[0] = min(s[0], 0.98)
    s[5] = min(s[5], 0.9)
    s[1] = max(-0.5, min(0.85, s[1]))
    s[2] = min(s[2], 0.92)
    return s


def cap_weights(w, cap=0.92):
    w = w.copy()
    excess = max(0.0, w.max() - cap)
    if excess > 0:
        w[np.argmax(w)] = cap
        w[0] += excess
    return w / w.sum()


FPS, N = 30, int(DUR * 30)


def render(version):
    shape = np.array(SHAPES["sil"], float)
    wprev = np.zeros(15)
    wprev[0] = 1
    frames = []
    tiles = tiles_v3 if version == 3 else tiles_v2
    alpha = ALPHA_NEW if version == 3 else ALPHA_OLD
    tarr = np.array(tiles)
    for f in range(N):
        t, dt = f / FPS, 1 / FPS
        target = shape_at(t)
        if version == 3:
            target = cap_shape(target)
        shape = shape + (target - shape) * (1 - np.exp(-dt / TAU))
        w = key_weights(shape)
        if version == 3:
            w = cap_weights(w)
            aw = 1 - math.exp(-dt / 0.035)
            wprev = wprev + (w - wprev) * aw
            w = wprev / wprev.sum()
        comp = np.tensordot(w, tarr, axes=1)
        frame = home.copy()
        frame[470:808, 102:462] = homecrop * (1 - alpha[..., None]) \
            + comp * alpha[..., None]
        frames.append(frame)
    return frames


BOXES = {"nose": (240, 520, 330, 575),
         "chin": (235, 655, 335, 705),
         "jawL": (180, 615, 245, 675),
         "jawR": (325, 615, 390, 675),
         "mouth": (200, 575, 370, 655)}
metrics = {"duration_sec": round(DUR, 2), "fps": FPS,
           "landmarks_v2": variance_table(meas_v2),
           "landmarks_v3_atlas": variance_table(meas_v3),
           "mask_alpha": {
               "v2": {k: round(float(ALPHA_OLD[y - 470, x - 102]), 3)
                      for k, (x, y) in HOME_PTS.items()},
               "v3": {k: round(float(ALPHA_NEW[y - 470, x - 102]), 3)
                      for k, (x, y) in HOME_PTS.items()}}}
frames = {}
for ver in (2, 3):
    fr = render(ver)
    frames[ver] = fr
    m = {}
    for name, (x0, y0, x1, y1) in BOXES.items():
        diffs = [np.abs(fr[i][y0:y1, x0:x1]
                        - fr[i - 1][y0:y1, x0:x1]).mean()
                 for i in range(1, len(fr))]
        m[name] = {"framediff_mean": round(float(np.mean(diffs)), 3),
                   "framediff_p95": round(float(
                       np.percentile(diffs, 95)), 3),
                   "framediff_max": round(float(np.max(diffs)), 3)}
    dark, heights = [], []
    for f in fr:
        dark.append(float((f[585:645, 240:330].mean(2) < 85).mean()))
        box = f[580:655, 245:330]
        lum, sat = box.mean(2), box.max(2) - box.min(2)
        interior = (lum < 90) | ((lum > 150) & (sat < 55))
        yy, xx = np.where(interior)
        sel = yy[(xx > 15) & (xx < 70)]
        heights.append(float(np.percentile(sel, 98)
                             - np.percentile(sel, 2))
                       if len(sel) > 20 else 0.0)
    m["openness_darkfrac"] = {
        "min": round(min(dark), 4), "max": round(max(dark), 4),
        "range": round(max(dark) - min(dark), 4)}
    m["openness_interior_height_px"] = {
        "min": round(min(heights), 1),
        "max": round(max(heights), 1),
        "range": round(max(heights) - min(heights), 1)}
    alpha = ALPHA_OLD if ver == 2 else ALPHA_NEW
    ringm = (alpha > 0.03) & (alpha < 0.55)
    rm = [np.abs(f[470:808, 102:462][ringm] - homecrop[ringm]).mean()
          for f in fr]
    m["ring_mad_vs_home"] = {"mean": round(float(np.mean(rm)), 3),
                             "max": round(float(np.max(rm)), 3)}
    metrics["v%d" % ver] = m
    print("v%d" % ver, json.dumps(m))

# ---- proof MP4 (PyAV, no ffmpeg on this PC) + contact sheet ----
def proof_frame(i):
    canvas = Image.new("RGB", (1080, 1080), (18, 18, 18))
    d = ImageDraw.Draw(canvas)
    for col, ver in enumerate((2, 3)):
        im = Image.fromarray(
            frames[ver][i].astype(np.uint8))
        panel = im.resize((360, 640))
        canvas.paste(panel, (col * 540 + 90, 30))
        zoom = im.crop((150, 520, 420, 710)).resize((540, 380))
        canvas.paste(zoom, (col * 540, 690))
        d.text((col * 540 + 96, 8),
               "v%d panel" % ver, fill=(255, 255, 0))
        d.text((col * 540 + 6, 672),
               "v%d mouth zoom" % ver, fill=(255, 255, 0))
    return canvas


proof_path = os.path.join(W, "lexi_lipsync_v3_proof.mp4")
try:
    import av
    container = av.open(proof_path, "w")
    stream = container.add_stream("libx264", rate=FPS)
    stream.width, stream.height = 1080, 1080
    stream.pix_fmt = "yuv420p"
    stream.options = {"crf": "20", "preset": "medium"}
    for i in range(N):
        fr = av.VideoFrame.from_image(proof_frame(i))
        for pkt in stream.encode(fr):
            container.mux(pkt)
    for pkt in stream.encode():
        container.mux(pkt)
    container.close()
    print("proof", proof_path, os.path.getsize(proof_path))
except Exception as e:
    print("PROOF MP4 FAILED", repr(e))

sheet_idx = [int(t * FPS) for t in (0.2, 0.8, 1.5, 2.5, 3.5, 4.5)]
sheet = Image.new("RGB", (270 * len(sheet_idx), 640), (18, 18, 18))
d = ImageDraw.Draw(sheet)
for j, i in enumerate(sheet_idx):
    for row, ver in enumerate((2, 3)):
        im = Image.fromarray(frames[ver][i].astype(np.uint8)) \
            .crop((90, 400, 470, 820)).resize((270, 298))
        sheet.paste(im, (j * 270, row * 320))
        d.text((j * 270 + 6, row * 320 + 4),
               "t=%.1f v%d" % (i / FPS, ver), fill=(255, 255, 0))
sheet_path = os.path.join(W, "lexi_lipsync_v3_contact_sheet.jpg")
sheet.save(sheet_path, quality=90)
print("sheet", sheet_path, os.path.getsize(sheet_path))

# ---- footage inventory (masters + shipped, speech-active est.) ----
def mp4_dur(path):
    data = open(path, "rb").read()
    i = data.find(b"mvhd")
    if i < 0:
        return None
    if data[i + 4] == 1:
        ts, du = struct.unpack(">IQ", data[i + 24:i + 36])
    else:
        ts, du = struct.unpack(">II", data[i + 16:i + 24])
    return du / ts if ts else None


def speech_active_sec(path):
    """Seconds with audio RMS above -38 dBFS (100ms windows)."""
    try:
        import av
        c = av.open(path)
        if not c.streams.audio:
            return None
        samples = []
        for frame in c.decode(audio=0):
            arr = frame.to_ndarray()
            if arr.dtype.kind == "f":
                samples.append(arr.mean(axis=0)
                               if arr.ndim > 1 else arr)
            else:
                samples.append((arr.mean(axis=0)
                                if arr.ndim > 1 else arr)
                               / 32768.0)
        sr = c.streams.audio[0].codec_context.sample_rate
        c.close()
        if not samples or not sr:
            return None
        x = np.concatenate(samples)
        win = max(1, sr // 10)
        n = len(x) // win
        rms = np.sqrt((x[:n * win].reshape(n, win) ** 2).mean(1))
        return round(float((rms > 0.012).sum()) / 10.0, 1)
    except Exception as e:
        return "err:%s" % e


footage = {"masters": {}, "shipped": {}}
import glob as _glob
for p in sorted(_glob.glob(os.path.join(
        A, "Lexi avatar", "clips", "*.mp4"))):
    footage["masters"][os.path.basename(p)] = {
        "duration_sec": round(mp4_dur(p), 2),
        "speech_active_sec": speech_active_sec(p)}
for p in sorted(_glob.glob(os.path.join(MEDIA, "*.mp4"))):
    footage["shipped"][os.path.basename(p)] = {
        "duration_sec": round(mp4_dur(p), 2),
        "speech_active_sec": speech_active_sec(p)}
footage["masters_total_sec"] = round(sum(
    v["duration_sec"] for v in footage["masters"].values()), 2)
footage["shipped_total_sec"] = round(sum(
    v["duration_sec"] for v in footage["shipped"].values()), 2)
metrics["footage"] = footage
print("footage", json.dumps(footage))

metrics_path = os.path.join(W, "lexi_lipsync_v3_metrics.json")
with open(metrics_path, "w", encoding="utf-8") as fh:
    json.dump(metrics, fh, indent=1)
print("metrics", metrics_path)

# ---- media manifest entry ----
man_path = os.path.join(A, "lexi", "media_manifest.json")
man = json.load(open(man_path, encoding="utf-8"))
sha = hashlib.sha256(open(v3_path, "rb").read()).hexdigest()
man.setdefault("rig_assets", {})["keyshapes_v3"] = {
    "file": "media/lexi-keyshapes-v3.jpg",
    "dimensions": "1800x1014",
    "tile": "360x338 rig region x102 y470",
    "order": VIS,
    "bytes": os.path.getsize(v3_path),
    "sha256": sha,
    "method": ("v3 stabilized Tier-1 2026-12-19: TPS warp of the "
               "v2 atlas anchoring nose (full), jaw dx (full)/dy "
               "(0.4), chin dy (0.35) to canonical home geometry; "
               "ring colour re-matched; runtime mouth-only "
               "superellipse mask excluding nose/chin/jaw + "
               "35ms weight low-pass + amplitude caps "
               "(stage.js ?v=key3). Builder: "
               "lexi/build_keyshapes_v3.py; proof/metrics in the temp folder "
               "work root lexi_lipsync_v3_*"),
    "landmarks_v2": metrics["landmarks_v2"],
    "landmarks_v3_atlas": metrics["landmarks_v3_atlas"],
    "proof_metrics": {"v2": metrics["v2"], "v3": metrics["v3"]},
}
# Keep manifest hashes/totals current (coverage tests assert
# every rig asset byte count + shipped library total).
stage_path = os.path.join(A, "lexi", "web", "stage.js")
man["rig_assets"]["stage_js"] = {
    "file": "web/stage.js",
    "bytes": os.path.getsize(stage_path),
    "sha256": hashlib.sha256(
        open(stage_path, "rb").read()).hexdigest(),
}
man["shipped_library_total_bytes"] = sum(
    os.path.getsize(os.path.join(MEDIA, f))
    for f in os.listdir(MEDIA)
    if os.path.isfile(os.path.join(MEDIA, f)))
with open(man_path, "w", encoding="utf-8") as fh:
    json.dump(man, fh, indent=1)
print("manifest updated", sha[:16])
