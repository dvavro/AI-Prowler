"""Lexi Sprint 1.6: one continuous view + true dynamic lip-sync
(LEX-044/045, spec 10.5-10.6, Sprint 1.6, 18.6).

Automated: stage framing metadata within +/-3% for every state asset,
alive idle loop (never static-portrait Idle in voice mode), viseme
track generation/timing/re-anchor/external-track logic (stage.js run
under node), mouth-shape assets present with source metadata,
crossfade/state mapping shared by panel + widget, deploy/installer/
release/guide coverage, confirmation clip still held.

Manual (David, after deploy): visual continuity (no view switch after
"Hi"), idle blink/breathing, listening/thinking expressions, dynamic
lip-sync accuracy on real lines (bilabial closures, rounding, sync
offset vs spoken words), mouth-shape quality, phone + desktop widths.
"""
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import panel as web  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
MEDIA = REPO / "lexi" / "web" / "media"
STAGE_JS = REPO / "lexi" / "web" / "stage.js"
TARGET_LIP = (0.522, 0.644)


def _manifest():
    return json.loads((REPO / "lexi/media_manifest.json").read_text(
        encoding="utf-8"))


def _node(script):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available for stage.js logic tests")
    r = subprocess.run([node, "-e", script], capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


# ---- common stage: framing metadata (LEX-045 / 18.6) ----
def test_stage_framing_within_3pct_all_state_media():
    man = _manifest()
    assert man["stage"]["width"] == 540 and man["stage"]["height"] == 960
    assert man["stage"]["lip_center"] == list(TARGET_LIP)
    checked = []
    for clip in man["clips"]:
        if not clip.get("shippable"):
            continue
        after = clip["framing_after"]
        assert after["dimensions"] == "540x960", clip["id"]
        lx, ly = after["lip_center"]
        assert abs(lx - TARGET_LIP[0]) <= 0.03, (clip["id"], lx)
        assert abs(ly - TARGET_LIP[1]) <= 0.03, (clip["id"], ly)
        checked.append(clip["id"])
    # every state has stage media: idle/listening/thinking/speaking/offline
    for state_id in ("idle_loop", "listening_loop", "thinking_loop",
                     "greeting", "morning_briefing", "onboarding_opener",
                     "done", "held", "offline"):
        assert state_id in checked, state_id


def test_reframed_media_files_match_manifest():
    man = _manifest()
    for clip in man["clips"]:
        if not clip.get("shippable"):
            continue
        path = MEDIA / clip["shipped_file"].replace("media/", "")
        assert path.is_file(), clip["id"]
        data = path.read_bytes()
        assert len(data) == clip["shipped_bytes"], clip["id"]
        assert hashlib.sha256(data).hexdigest() == clip["shipped_sha256"]
    assert man["shipped_library_total_bytes"] == sum(
        p.stat().st_size for p in MEDIA.iterdir() if p.is_file())
    assert man["shipped_library_total_bytes"] < 11_000_000


def test_confirmation_still_held():
    man = _manifest()
    by_id = {c["id"]: c for c in man["clips"]}
    assert by_id["confirmation"]["shippable"] is False
    assert not (MEDIA / "lexi-confirmation-prompt.mp4").exists()
    assert "lexi-confirmation" not in STAGE_JS.read_text(encoding="utf-8")
    status, *_ = web.static_response("media/lexi-confirmation-prompt.mp4")
    assert status == 404


# ---- alive idle, no portrait switch (LEX-045) ----
def test_idle_is_animated_loop_not_portrait():
    stage = STAGE_JS.read_text(encoding="utf-8")
    assert "lexi-idle-loop.mp4" in stage
    assert (MEDIA / "lexi-idle-loop.mp4").stat().st_size > 100_000
    man = _manifest()
    idle = {c["id"]: c for c in man["clips"]}["idle_loop"]
    assert "canonical home pose" in idle["source"]
    # state mapping: Idle/Needs-you/Offline -> idle loop; Text only ->
    # same-stage still (printed never speaks); reduced motion -> still.
    out = _node(
        f"const S=require({json.dumps(str(STAGE_JS))});"
        "console.log(JSON.stringify(['Idle','Listening','Thinking',"
        "'Speaking','Needs you','Offline','Text only']"
        ".map(s=>[s,S.stateMedia(s).kind,S.stateMedia(s).src])))")
    mapping = {row[0]: (row[1], row[2]) for row in out}
    assert mapping["Idle"] == ("loop", "/lexi/media/lexi-idle-loop.mp4?v=idle2")
    assert mapping["Listening"][1].endswith("lexi-listening-loop.mp4")
    assert mapping["Thinking"][1].endswith("lexi-thinking-loop.mp4")
    assert mapping["Speaking"][0] == "rig"
    assert mapping["Needs you"][0] == "loop"
    assert mapping["Text only"] == ("still",
                                     "/lexi/media/lexi-home-pose.jpg")
    for src in (row[2] for row in out):
        assert "portrait" not in src
    # crossfade, not hard switch; canned end returns to idle
    assert "TRANSITION_MS" in stage and "morphTo" in stage
    assert 'setState("Idle")' in stage


def test_panel_and_widget_share_stage():
    html = (REPO / "lexi/web/index.html").read_text(encoding="utf-8")
    widget = (REPO / "lexi/web/widget.js").read_text(encoding="utf-8")
    assert '/lexi/stage.js' in html
    assert "/lexi/stage.js" in widget
    for text in (html, widget):
        assert "LexiStage" in text
        assert "SPEAKING_LOOP" not in text       # generic loop retired
        assert "speaking loop" not in text
        assert "onboundary" in text              # word-boundary re-anchor
        assert "wordBoundary" in text
        assert "endVisemes" in text
        assert "playClip" in text
    # printed mode still never speaks (guards unchanged)
    assert 'settings.mode === "printed"' in html
    assert "voiceMode()" in widget
    assert html.count("<div") == html.count("</div>")


# ---- viseme rig: assets + track logic (LEX-044) ----
def test_mouth_shape_assets_present():
    man = _manifest()
    rig = man["rig_assets"]
    sprite = MEDIA / "lexi-viseme-sprite.jpg"
    base = MEDIA / "lexi-stage-base.jpg"
    assert sprite.is_file() and base.is_file()
    assert hashlib.sha256(sprite.read_bytes()).hexdigest() == \
        rig["viseme_sprite"]["sha256"]
    assert rig["viseme_sprite"]["order"] == [
        "sil", "PP", "FF", "TH", "DD", "kk", "CH", "SS",
        "nn", "RR", "aa", "E", "I", "O", "U"]          # 15 shapes
    for name, meta in rig["viseme_sprite"]["shapes"].items():
        assert meta["clip"] in ("lexi-greeting.mp4",
                                "lexi-onboarding-opener.mp4"), name
        assert "dark" in meta["metrics"] and "width" in meta["metrics"]
    # closures are closed, aa/O are open (measured, not asserted blind)
    shapes = rig["viseme_sprite"]["shapes"]
    assert shapes["sil"]["metrics"]["dark"] < 0.01
    assert shapes["PP"]["metrics"]["dark"] < shapes["aa"]["metrics"]["dark"]
    assert shapes["aa"]["metrics"]["dark"] > 0.08
    assert shapes["O"]["metrics"]["width"] < shapes["aa"]["metrics"]["width"]
    for rel in ("stage.js", "media/lexi-idle-loop.mp4",
                "media/lexi-stage-base.jpg", "media/lexi-viseme-sprite.jpg"):
        status, body, _, _ = web.static_response(rel)
        assert status == 200 and len(body) > 1000, rel


def test_viseme_track_generation_and_timing():
    out = _node(
        f"const S=require({json.dumps(str(STAGE_JS))});"
        "const cases=['Hi David, I found three jobs for tomorrow morning.',"
        "'Mom bought five pies.','She sells shoes by the shore.',"
        "'Please send the invoice to the customer.'];"
        "console.log(JSON.stringify(cases.map(t=>{"
        "const b=S.visemesForText(t);"
        "return {t:t,dur:b.duration,words:b.words,"
        "vis:b.track.map(e=>e.viseme),"
        "mono:b.track.every((e,i)=>i===0||e.start>=b.track[i-1].end-1e-9),"
        "cover:Math.abs(b.track[b.track.length-1].end-b.duration)<1e-9};})))")
    for case in out:
        assert case["mono"] and case["cover"] and case["dur"] > 0.5
        assert set(case["vis"]) <= set(
            ["sil", "PP", "FF", "TH", "DD", "kk", "CH", "SS",
             "nn", "RR", "aa", "E", "I", "O", "U"])
    hi, mom, she, please = out
    assert hi["vis"][:2] == ["aa", "I"]              # Hi
    assert "TH" in hi["vis"]                          # three
    assert "PP" in mom["vis"]                         # Mom/pies bilabials
    assert mom["vis"][0] == "PP"                      # closes at start
    assert "CH" in she["vis"] and "SS" in she["vis"]  # she/shoes, sells/shore
    assert "FF" in please["vis"]                      # invoice f/v
    # rate scales duration inversely
    out2 = _node(
        f"const S=require({json.dumps(str(STAGE_JS))});"
        "console.log(JSON.stringify(["
        "S.visemesForText('hello there friend').duration,"
        "S.visemesForText('hello there friend',{rate:2}).duration]))")
    assert abs(out2[0] / out2[1] - 2.0) < 0.01


def test_viseme_reanchor_and_external_track():
    out = _node(
        f"const S=require({json.dumps(str(STAGE_JS))});"
        "const b=S.visemesForText('Hi David, I found three jobs');"
        "const r=S.reanchorTrack(b.track,3,2.0);"
        "const w3=r.find(e=>e.wordIndex===3);"
        "const before=r.filter(e=>e.wordIndex<3);"
        "const scaled=S.scaleTrackToDuration(b.track,10);"
        "const ext=S.normalizeExternalTrack(["
        "{viseme:'PP',start:0,end:0.1},{viseme:'bogus',start:0.1,end:0.2},"
        "{viseme:'aa',start:0.2,end:0.45},{viseme:'O',start:1,end:0.5}]);"
        "console.log(JSON.stringify({w3start:w3.start,"
        "beforeEnd:before[before.length-1].end,"
        "scaledEnd:scaled[scaled.length-1].end,"
        "ext:ext.map(e=>e.viseme),"
        "at:S.visemeAt(b.track,0.01)}))")
    assert out["w3start"] == 2.0                  # re-anchored exactly
    assert out["beforeEnd"] <= 2.0
    assert abs(out["scaledEnd"] - 10.0) < 1e-6    # end-of-utterance scale
    assert out["ext"] == ["PP", "sil", "aa"]      # invalid dropped/coerced
    assert out["at"] == "aa"


def test_stage_js_syntax_and_no_credit_spend():
    node = shutil.which("node")
    if node:
        for rel in ("lexi/web/stage.js", "lexi/web/widget.js",
                    "lexi/web/sw.js"):
            r = subprocess.run([node, "--check", str(REPO / rel)],
                               capture_output=True, text=True, timeout=60)
            assert r.returncode == 0, (rel, r.stderr)
    stage = STAGE_JS.read_text(encoding="utf-8")
    assert "zero AI credits" in stage
    assert "prefers-reduced-motion" in (REPO / "lexi/web/widget.js").read_text(
        encoding="utf-8")
    assert "reducedMotion" in stage               # reduced-motion honored


# ---- deploy / installer / release / guide coverage ----
def test_deploy_installer_release_guide_cover_stage_assets():
    for rel in ("update_install.bat", "update_install_server.bat",
                "update_install_shared_dir.bat"):
        text = (REPO / rel).read_text(encoding="utf-8", errors="replace")
        assert re.search(r"robocopy.*lexi|lexi.*robocopy", text,
                         re.I | re.S), rel   # whole lexi\ folder copy
    release = (REPO / "scripts/release.py").read_text(errors="replace")
    iss = (REPO / "AI-Prowler-Setup.iss").read_text(errors="replace")
    shipped = [str(p.relative_to(REPO)).replace("\\", "/")
               for p in sorted((REPO / "lexi").rglob("*"))
               if p.is_file() and "__pycache__" not in str(p)]
    assert [s for s in shipped if s not in release] == []
    assert [s for s in shipped if s.replace("/", "\\") not in iss] == []
    for asset in ("lexi/web/stage.js", "lexi/web/media/lexi-idle-loop.mp4",
                  "lexi/web/media/lexi-stage-base.jpg",
                  "lexi/web/media/lexi-viseme-sprite.jpg"):
        assert asset in release and asset.replace("/", "\\") in iss
    guide = (REPO / "COMPLETE_USER_GUIDE.md").read_text(errors="replace")
    assert "one\n  continuous animated view" in guide or \
        "continuous animated view" in guide
    assert "speaking loop" not in guide.split("## Lexi")[1]


# ---- idle/listening/thinking: no silent lip-sync (2026-12-19 fix) ----
def test_alive_loops_mouth_closed_no_silent_lipsync():
    """David 2026-12-19: after "Hi" Lexi kept lip-syncing silently.
    Root cause: idle loop derived from speaking footage (mouth motion
    5.27, same as greeting speech 5.70). Fix: closed-mouth patch
    frozen over the mouth box in idle/listening/thinking loops;
    alive = blink/head/eye motion only. Manifest carries measured
    before/after mouth-motion; after must be near compression noise
    while eye motion stays alive."""
    man = _manifest()
    by_id = {c["id"]: c for c in man["clips"]}
    for lid in ("idle_loop", "listening_loop", "thinking_loop"):
        mm = by_id[lid]["mouth_motion"]
        if lid == "idle_loop":
            # 2026-12-22 (David: more head movement and blinks): her head turns, so pixels in
            # the mouth box change with it. What must stay is a closed mouth: how far her lips
            # open, next to the distance between her eyes (speech opens to 0.2-0.3).
            assert mm["after"]["mouth_open_max"] < 0.12, lid
            assert mm["after"]["blinks_per_loop"] >= 6, lid
            assert by_id[lid]["head_motion"]["after"]["nose_travel_px"][0] > 15, lid
        else:
            assert mm["after"]["mouth_motion_mean"] < \
                mm["threshold_mouth_motion_mean"], lid
            assert mm["after"]["mouth_motion_mean"] < 0.2, lid
        assert mm["after"]["dark_frac_std"] < 0.01, lid
        # alive preserved: eyes/head still move
        assert mm["after"]["eye_motion_mean"] > 0.03, lid  # blink alive, slow
        if lid != "idle_loop":
            assert mm["before"]["mouth_motion_mean"] > \
                mm["after"]["mouth_motion_mean"] * 10, lid
        # slow-alive: no fast head shake; mouth patch connected to face
        hm = by_id[lid]["head_motion"]
        assert hm["after"]["head_speed_mean_px_s"] < \
            hm["threshold_head_speed_mean_px_s"], lid
        assert hm["after"]["head_speed_p95_px_s"] < \
            hm["threshold_head_speed_p95_px_s"], lid
        assert hm["after"]["head_speed_mean_px_s"] < \
            hm["before"]["head_speed_mean_px_s"] / 3, lid
    # rig guard: no words, no lip-sync; end/stop reset to sil
    stage = STAGE_JS.read_text(encoding="utf-8")
    assert "no words, no lip-sync" in stage
    assert stage.count('curViseme = prevViseme = "sil"') >= 3
    out = _node(
        f"const S=require({json.dumps(str(STAGE_JS))});"
        "console.log(JSON.stringify([S.visemeAt(null,0),"
        "S.visemeAt([],5),S.visemeAt(S.visemesForText('hi').track,99)]))")
    assert out == ["sil", "sil", "sil"]


# ---- canonical home-pose hub (LEX-046, David 2026-12-19) ----
def test_canonical_home_pose_hub():
    """David rejected slow near-still weird pose + flicker after Hi.
    Every scene change morphs through ONE standard home pose."""
    man = _manifest()
    home = man["stage"]["canonical_home_pose"]
    path = MEDIA / "lexi-home-pose.jpg"
    assert path.is_file()
    data = path.read_bytes()
    assert len(data) == home["bytes"]
    assert hashlib.sha256(data).hexdigest() == home["sha256"]
    # stage base is the identical home pose (one pose everywhere)
    assert (MEDIA / "lexi-stage-base.jpg").read_bytes() == data
    assert home["source_clip"] == "lexi-greeting.mp4"
    assert home["transition"]["morph_max_step_mad"] < \
        home["transition"]["hard_switch_mad"] / 3
    stage = STAGE_JS.read_text(encoding="utf-8")
    for token in ("HOME_POSE", "lexi-home-pose.jpg", "morphTo",
                  "morphFromHome", "transitionPlan", "homeIn", "homeOut"):
        assert token in stage, token
    # no blank/portrait flash: home layer always present, preloaded
    assert 'home.style.opacity = "1"' in stage
    assert "portrait" not in stage.split("HOME_POSE")[1].split("VISEMES")[0]
    out = _node(
        f"const S=require({json.dumps(str(STAGE_JS))});"
        "console.log(JSON.stringify({plan:S.transitionPlan('Speaking','Idle'),"
        "same:S.transitionPlan('Idle','Idle'),ms:S.TRANSITION_MS,"
        "home:S.HOME_POSE}))")
    assert out["plan"] == ["Speaking", "home", "Idle"]
    assert out["same"] == ["Idle"]
    assert 500 <= out["ms"] <= 800
    assert out["home"].endswith("lexi-home-pose.jpg")
    # panel serves it; installer/release/sw cover it
    status, *_ = web.static_response("media/lexi-home-pose.jpg")
    assert status == 200
    assert "lexi-home-pose.jpg" in (REPO / "lexi/web/sw.js").read_text()
    assert "lexi-home-pose.jpg" in (REPO / "scripts/release.py").read_text(
        errors="replace")
    assert "lexi-home-pose.jpg" in (REPO / "AI-Prowler-Setup.iss").read_text(
        errors="replace")
    guide = (REPO / "COMPLETE_USER_GUIDE.md").read_text(errors="replace")
    assert "home pose" in guide.split("## Lexi")[1]


def test_no_screen_switch_blank_picture_minimize():
    """David 2026-12-19 after home-pose deploy: still saw screen
    switches, CRM widget picture blank, no easy minimize."""
    stage = STAGE_JS.read_text(encoding="utf-8")
    widget = (REPO / "lexi/web/widget.js").read_text(encoding="utf-8")
    html = (REPO / "lexi/web/index.html").read_text(encoding="utf-8")
    # 1. No hard switches: clip morphs home-in first, longer reveal,
    #    reveal waits for a paintable frame, no transition:none snap.
    assert "CLIP_TRANSITION_MS" in stage
    out = _node(
        f"const S=require({json.dumps(str(STAGE_JS))});"
        "console.log(JSON.stringify({clip:S.CLIP_TRANSITION_MS,"
        "ms:S.TRANSITION_MS}))")
    assert out["clip"] > out["ms"] >= 500
    assert "whenReady" in stage and "loadeddata" in stage
    assert 'home.style.transition = "none"' not in stage
    assert "drawRigFrame" in stage          # rig frame 1 = home pose
    # 2. Picture never blank: home pose rendered first/under layers,
    #    widget bubble picture never hidden, stage container keeps
    #    host absolute positioning (zero-height span was CRM blank).
    assert 'loadHome(img)' in stage
    assert "getComputedStyle(container).position" in stage
    assert 'container.style.position = container.style.position' not in stage
    assert "lx-hidden" not in widget.split("ensureStage")[1].split("}")[0] \
        or "img.classList.add" not in widget
    assert "img.classList.add" not in widget
    assert "/lexi/media/lexi-home-pose.jpg" in widget
    assert "/lexi/media/lexi-home-pose.jpg" in html
    assert "lx-dot" in widget               # bubble status dot
    # every app include + every Lexi asset serves 200
    for rel in ("widget.js", "stage.js", "media/lexi-home-pose.jpg",
                "media/lexi-idle-loop.mp4", "media/lexi-greeting.mp4"):
        status, body, _, _ = web.static_response(rel)
        assert status == 200 and len(body) > 1000, rel
    # 3. Obvious minimize: 48px button, Esc, persisted, aria.
    for token in ("lx-minimize", "Minimize Lexi", "Escape",
                  "lexi_widget_expanded_", "aria-expanded", "minimize"):
        assert token in widget, token
    assert "min-width:48px" in widget and "min-height:48px" in widget
    for token in ("minimizeBtn", "Minimize Lexi", "Escape",
                  "lexi_panel_minimized"):
        assert token in html, token
