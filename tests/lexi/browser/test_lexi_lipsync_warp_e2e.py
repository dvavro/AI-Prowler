"""Browser E2E: warp rig mouth moves only while speaking and the
old mouth-box boundary shows no patch edge (ring MAD vs home pose
well under the sprite rig's measured ~15-22)."""
import time

import pytest

import helpers as H


@pytest.mark.lexi_lipsync
def test_warp_rig_speaking_only_and_no_box_edge(page):
    H.open_panel(page)
    page.wait_for_function("() => !!window.LexiStage", timeout=15000)
    page.evaluate("""() => {
      const d = document.createElement('div');
      d.id = 'rigProbe';
      d.style.cssText = 'position:fixed;left:0;top:0;width:270px;' +
        'height:480px;z-index:99999';
      document.body.appendChild(d);
      window._rig = LexiStage.createStage(d, {});
      window._rig.speakText(
        'Good morning, your invoice is ready for the customer.', 1);
    }""")
    time.sleep(0.9)
    metrics = page.evaluate("""async () => {
      const c = document.querySelector('#rigProbe canvas');
      const ctx = c.getContext('2d');
      const home = new Image();
      home.src = LexiStage.HOME_POSE;
      await home.decode();
      const hc = document.createElement('canvas');
      hc.width = 540; hc.height = 960;
      hc.getContext('2d').drawImage(home, 0, 0);
      const ringMad = () => {
        // Feather-boundary annulus of the rig ellipse (alpha -> 0):
        // discontinuity there = visible box edge. The old mouth-box
        // ring sits inside the moving jaw, so photographic keyshapes
        // legitimately differ there (measured 30.0, not an edge).
        const a = ctx.getImageData(102, 470, 360, 338).data;
        const b = hc.getContext('2d')
          .getImageData(102, 470, 360, 338).data;
        let sum = 0, n = 0;
        for (let y = 0; y < 338; y++) for (let x = 0; x < 360; x++) {
          const r = Math.hypot((102 + x - 282) / 178,
                               (470 + y - 640) / 168);
          if (r < 0.9 || r > 1.0) continue;
          const o = (y * 360 + x) * 4;
          sum += (Math.abs(a[o] - b[o]) + Math.abs(a[o+1] - b[o+1]) +
                  Math.abs(a[o+2] - b[o+2])) / 3;
          n++;
        }
        return sum / n;
      };
      const mouth = () => {
        const a = ctx.getImageData(210, 590, 150, 60).data;
        let s = 0; for (let i = 0; i < a.length; i += 4) s += a[i];
        return s / (a.length / 4);
      };
      const darkFrac = () => {
          const a = ctx.getImageData(220, 590, 124, 62).data;
          let dark = 0, n = 0;
          for (let i = 0; i < a.length; i += 4) {
            if ((a[i] + a[i+1] + a[i+2]) / 3 < 70) dark++;
            n++;
          }
          return dark / n;
        };
        // V3: nose/chin must not twitch frame to frame while the
        // mouth moves (David's v2 complaint). Mean abs diff of
        // the nose and chin boxes between consecutive samples.
        const boxDiff = (prev, x, y, w, h) => {
          const a = ctx.getImageData(x, y, w, h).data;
          if (!prev) return {diff: 0, data: a};
          let sum = 0;
          for (let i = 0; i < a.length; i += 4)
            sum += (Math.abs(a[i] - prev[i]) +
                    Math.abs(a[i+1] - prev[i+1]) +
                    Math.abs(a[i+2] - prev[i+2])) / 3;
          return {diff: sum / (a.length / 4), data: a};
        };
        const samples = [], mouths = [], darks = [];
        const noseDiffs = [], chinDiffs = [];
        let prevNose = null, prevChin = null;
        for (let i = 0; i < 14; i++) {
          samples.push(ringMad()); mouths.push(mouth());
          darks.push(darkFrac());
          const nd = boxDiff(prevNose, 240, 520, 90, 55);
          prevNose = nd.data; noseDiffs.push(nd.diff);
          const cd = boxDiff(prevChin, 235, 655, 100, 50);
          prevChin = cd.data; chinDiffs.push(cd.diff);
          await new Promise(r => setTimeout(r, 110));
        }
        return { ringMad: samples.reduce((x, y) => x + y, 0) / samples.length,
                 mouthRange: Math.max(...mouths) - Math.min(...mouths),
                 darkRange: Math.max(...darks) - Math.min(...darks),
                 darkMax: Math.max(...darks),
                 noseDiffMax: Math.max(...noseDiffs.slice(1)),
                 chinDiffMax: Math.max(...chinDiffs.slice(1)),
                 noseDiffMean: noseDiffs.slice(1).reduce(
                   (x, y) => x + y, 0) / (noseDiffs.length - 1),
                 chinDiffMean: chinDiffs.slice(1).reduce(
                   (x, y) => x + y, 0) / (chinDiffs.length - 1),
               canvasOpacity: c.style.opacity,
               state: window._rig.getState() };
    }""")
    assert metrics["state"] == "Speaking"
    assert metrics["canvasOpacity"] == "1"
    assert metrics["mouthRange"] > 0.5     # mouth actually moves
    assert metrics["darkRange"] > 0.02, metrics
    assert metrics["darkMax"] > 0.04, metrics
    assert metrics["ringMad"] < 8, metrics  # no sprite box edge
    # V3 stabilized: nose/chin stay put while speaking (v2 proof
    # sim nose/chin frame-diff mean 4.7/5.2 at 30fps; v3 0.11/0.07.
    # Browser samples are 110ms apart and include head sway, so
    # the bound is looser but still catches tile-driven twitch).
    assert metrics["noseDiffMean"] < 2.0, metrics
    assert metrics["chinDiffMean"] < 2.0, metrics
    assert metrics["noseDiffMax"] < 5.0, metrics
    assert metrics["chinDiffMax"] < 5.0, metrics
    page.evaluate("() => window._rig.endVisemes()")
    time.sleep(1.4)  # home-pose morph (600ms) then idle crossfade
    after = page.evaluate("""() => ({
      state: window._rig.getState(),
      canvasOpacity: document.querySelector('#rigProbe canvas')
        .style.opacity })""")
    assert after["state"] == "Idle"        # mouth only while speaking
    assert after["canvasOpacity"] == "0"
