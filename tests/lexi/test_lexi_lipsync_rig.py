"""Lexi warp lip-sync rig (2026-12-19): David rejected the square
sprite patch as fake/unnatural. Measured root cause: even the sil
sprite tile differed from the home pose by MAD 28.0 (feather-ring
MAD 33.8, ring colour offset up to +15/+13/+17 RGB), so the patch
edge showed and speaking started with a jump. The rig now warps
the home pose itself under a wide elliptical feather.

Automated: blendshape targets, coarticulation (inter-word sil does
not slam shut), amplitude scaling, displacement -> 0 at the mask
boundary (edge-box regression), no sprite compositing, mouth only
while speaking. Manual (David): visual naturalness on real lines.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
STAGE_JS = REPO / "lexi" / "web" / "stage.js"
MEDIA = REPO / "lexi" / "web" / "media"


def _node(script):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available for stage.js logic tests")
    r = subprocess.run([node, "-e", script], capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_no_sprite_patch_compositing():
    stage = STAGE_JS.read_text(encoding="utf-8")
    assert "drawMouth" not in stage          # square patch gone
    assert "drawWarpedFace" in stage
    assert "displacementAt" in stage
    assert "no words, no lip-sync" in stage  # mouth only speaking


def test_shape_targets_and_coarticulation():
    out = _node(f"""
const L = require({json.dumps(str(STAGE_JS))});
const b = L.visemesForText("Good morning, your invoice is ready.", {{rate: 1}});
const sil = b.track.find(e => e.viseme === 'sil' && e.end - e.start < 0.1);
const pause = L.shapeAt([{{viseme:'sil',start:0,end:0.4}}], 0.2, 1);
console.log(JSON.stringify({{
  interWordOpen: L.shapeAt(b.track, (sil.start + sil.end) / 2, 1).open,
  pauseOpen: pause.open,
  aaOpen: L.SHAPES.aa.open, ssTeeth: L.SHAPES.SS.teeth,
  ppPress: L.SHAPES.PP.press, uRound: L.SHAPES.U.round,
  fastAmp: L.shapeAt([{{viseme:'aa',start:0,end:0.12}}], 0.05, 0.7).open,
  slowAmp: L.shapeAt([{{viseme:'aa',start:0,end:0.12}}], 0.05, 1.1).open,
  blinkPeak: L.blinkAt(0.09, 0), blinkRest: L.blinkAt(1.5, 0),
}}));""")
    # Inter-word sil stays near speaking-neutral, real pause closes.
    assert 0.05 < out["interWordOpen"] < 0.25
    assert out["pauseOpen"] < 0.02
    assert out["aaOpen"] > 0.9 and out["ssTeeth"] > 0.9
    assert out["ppPress"] == 1 and out["uRound"] == 1
    assert out["fastAmp"] < out["slowAmp"]  # amplitude by rate
    assert out["blinkPeak"] > 0.95 and out["blinkRest"] == 0


def test_displacement_zero_at_mask_boundary_edge_box():
    """Edge-box regression: warped layer must meet the untouched
    home pose with no discontinuity, while chin/corners move."""
    out = _node(f"""
const L = require({json.dumps(str(STAGE_JS))});
const s = L.SHAPES.aa, R = L.RIG;
const edge = [[R.cx - R.rx, R.cy], [R.cx + R.rx, R.cy],
              [R.cx, R.cy - R.ry], [R.cx, R.cy + R.ry],
              [R.x, R.y], [R.x + R.w, R.y + R.h]]
  .map(p => L.displacementAt(p[0], p[1], s));
console.log(JSON.stringify({{
  edgeMax: Math.max(...edge.map(d => Math.hypot(d.dx, d.dy))),
  chinDy: L.displacementAt(R.cx, 706, s).dy,
  cornerI: L.displacementAt(360, R.lipY, L.SHAPES.I).dx,
  cornerU: L.displacementAt(360, R.lipY, L.SHAPES.U).dx,
  cheekDy: L.displacementAt(R.cx + 96, 558, L.SHAPES.I).dy,
  featherInner: R.featherInner,
}}));""")
    assert out["edgeMax"] < 0.01          # no edge, no box
    assert out["chinDy"] > 8              # jaw/chin really drop
    assert out["cornerI"] > 4             # smile corners stretch
    assert out["cornerU"] < -8            # pucker corners pull in
    assert out["cheekDy"] < -1            # cheeks rise
    assert out["featherInner"] <= 0.55    # wide feather, no plateau


def test_old_sprite_edge_mismatch_documented():
    """Quantify why the sprite patch looked fake: its feather ring
    never matched the home pose, even for sil (closed mouth)."""
    np = pytest.importorskip("numpy")
    Image = pytest.importorskip("PIL.Image")
    home = np.asarray(Image.open(
        MEDIA / "lexi-home-pose.jpg").convert("RGB")).astype(float)
    sprite = np.asarray(Image.open(
        MEDIA / "lexi-viseme-sprite.jpg").convert("RGB")).astype(float)
    base = home[548:688, 172:392]
    yy, xx = np.mgrid[0:140, 0:220]
    r = np.sqrt(((xx - 110) / 110) ** 2 + ((yy - 70) / 70) ** 2)
    ring = (r >= 0.72) & (r <= 1.0)
    sil = sprite[0:140, 0:220]
    ring_mad = np.abs(sil - base).mean(axis=2)[ring].mean()
    assert ring_mad > 15  # measured 33.8: the visible box edge


def test_v3_mask_excludes_nose_chin_jaw():
    """V3 (David: chin/nose wiggle on v2): the composite mask must
    be alpha=0 at nose/chin and ~0 at the jaw, ~1 at the lips.
    The v2 ellipse gave alpha=1 at all of them."""
    out = _node(f"""
const L = require({json.dumps(str(STAGE_JS))});
console.log(JSON.stringify({{
  noseTip: L.maskAlphaAt(282, 552),
  noseBase: L.maskAlphaAt(282, 562),
  chin: L.maskAlphaAt(282, 672),
  jawL: L.maskAlphaAt(212, 642), jawR: L.maskAlphaAt(352, 642),
  lipC: L.maskAlphaAt(282, 598),
  lipL: L.maskAlphaAt(207, 596), lipR: L.maskAlphaAt(357, 596),
  lowerLip: L.maskAlphaAt(282, 645),
  keyshapes: L.KEYSHAPES,
}}));""")
    assert out["noseTip"] == 0 and out["noseBase"] == 0
    assert out["chin"] == 0
    assert out["jawL"] < 0.1 and out["jawR"] < 0.1
    assert out["lipC"] > 0.95 and out["lowerLip"] > 0.95
    assert out["lipL"] > 0.7 and out["lipR"] > 0.7
    assert out["keyshapes"].endswith("lexi-keyshapes-v3.jpg")
    assert (MEDIA / "lexi-keyshapes-v3.jpg").exists()


def test_v3_weight_lowpass_and_amplitude_caps():
    """Blend weights are low-passed (no frame-to-frame share
    snap), single-tile weight is capped with excess to sil, and
    shape excursions are capped without touching press/teeth."""
    out = _node(f"""
const L = require({json.dumps(str(STAGE_JS))});
let prev = L.smoothWeights(null, [{{viseme: 'sil', weight: 1}}], 0.016);
const step1 = L.smoothWeights(prev, [{{viseme: 'aa', weight: 1}}], 1 / 30);
let cur = step1;
for (let i = 0; i < 30; i++)
  cur = L.smoothWeights(cur, [{{viseme: 'aa', weight: 1}}], 1 / 30);
const capped = L.capWeights(
  [{{viseme: 'aa', weight: 0.99}}, {{viseme: 'O', weight: 0.01}}]);
console.log(JSON.stringify({{
  aaAfter1: step1[L.VISEMES.indexOf('aa')],
  aaAfter31: cur[L.VISEMES.indexOf('aa')],
  sumAfter1: step1.reduce((a, b) => a + b, 0),
  cappedAa: capped.find(e => e.viseme === 'aa').weight,
  cappedSil: capped.find(e => e.viseme === 'sil').weight,
  cap: L.capShape({{open: 1.3, wide: 1.2, round: 1.1, press: 1,
                    teeth: 1, jaw: 1.2, cheek: 1}}),
}}));""")
    # One 30fps frame moves share part-way, not all the way.
    assert 0.3 < out["aaAfter1"] < 0.85
    assert out["aaAfter31"] > 0.99  # converges, coarticulation kept
    assert abs(out["sumAfter1"] - 1) < 1e-9
    assert out["cappedAa"] <= 0.92 + 1e-9
    assert out["cappedSil"] > 0.05  # excess goes to home pose
    assert out["cap"]["open"] <= 0.98 and out["cap"]["jaw"] <= 0.9
    assert out["cap"]["press"] == 1 and out["cap"]["teeth"] == 1


def test_v3_atlas_manifest_and_version():
    man = json.loads((REPO / "lexi" / "media_manifest.json")
                     .read_text(encoding="utf-8"))
    v3 = man["rig_assets"]["keyshapes_v3"]
    assert v3["file"] == "media/lexi-keyshapes-v3.jpg"
    assert v3["bytes"] == (MEDIA / "lexi-keyshapes-v3.jpg").stat().st_size
    # Measured v2 landmark variance that caused the wiggle.
    assert v3["landmarks_v2"]["nose_tip"]["dy_range"][0] <= -19
    assert v3["landmarks_v2"]["chin"]["dy_range"][1] >= 15
    # Proof: nose/chin frame-diff near zero vs v2.
    assert v3["proof_metrics"]["v3"]["nose"]["framediff_mean"] < 0.5
    assert v3["proof_metrics"]["v3"]["chin"]["framediff_mean"] < 0.5
    assert v3["proof_metrics"]["v2"]["nose"]["framediff_mean"] > 4
    for rel in ("lexi/web/index.html", "lexi/web/widget.js"):
        assert "stage.js?v=grow1" in (REPO / rel).read_text(
            encoding="utf-8"), rel
    panel = (REPO / "lexi" / "panel.py").read_text(encoding="utf-8")
    assert "media/lexi-keyshapes-v3.jpg" in panel
