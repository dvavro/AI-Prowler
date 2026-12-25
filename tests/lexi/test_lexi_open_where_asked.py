"""An app opens on the device where it was asked, nowhere else (David, 2026-12-23): "make sure when the user asks lexi to open an
app like the jobs app that it only opens the app on the PC if working on the PC, on the phone if asking from the phone".
And every home-screen app says which pages are its own (the iPhone's play button opened the Estimator instead of Lexi).
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lexi import gui_bridge  # noqa: E402
from test_lexi_sprint2 import _partial, _session  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


def _cards(events):
    return [e["card"] for e in events if e["type"] == "card"]


def _surface(sess, device, kind="panel", cid="x"):
    return sess.register_surface(kind=kind, app="lexi_panel", device_class=device, client_surface_id=cid)["surface_id"]


def test_the_card_names_the_window_that_asked(tmp_path):
    sess = _session(tmp_path, _partial(tmp_path)[1])
    pc, phone = _surface(sess, "browser"), _surface(sess, "phone", "phone_pwa", "p")
    for who in (pc, phone):
        for ask in ("open jobs", "open estimate 18"):
            card = _cards(sess.message(ask, surface_id=who))[-1]
            assert card["type"] == "navigation" and card["intent"]["surface_id"] == who


def test_siri_never_opens_an_app_on_the_pc(tmp_path):
    sess = _session(tmp_path, _partial(tmp_path)[1])
    events = sess.message("open jobs", surface_id=_surface(sess, "phone", "phone_pwa", "assistant-k1"))
    assert not _cards(events)
    assert "can't open an app from here" in " ".join(e.get("text") or "" for e in events)


@pytest.mark.parametrize("device,moves", [("phone", False), ("browser", True)])
def test_take_me_there_moves_the_pc_window_only_from_the_pc(tmp_path, monkeypatch, device, moves):
    queue = tmp_path / "queue.json"
    monkeypatch.setenv("LEXI_GUI_QUEUE_PATH", str(queue))
    sess = _session(tmp_path, _partial(tmp_path)[1])
    sid = _surface(sess, device, "phone_pwa" if device == "phone" else "panel")
    sess.message("help me set up", surface_id=sid)
    card = _cards(sess.setup_action("take_me_there", surface_id=sid))[0]
    assert card["intent"]["gui_queued"] is moves and card["intent"]["fallback"]
    assert bool(gui_bridge.claim(path=queue)) is moves


@pytest.mark.parametrize("path,app", [
    ("lexi/web/manifest.json", "lexi"), ("estimator/ui/web/manifest.json", "estimator"), ("jobs/manifest.json", "jobs"),
    ("crm/manifest.json", "crm"), ("desk/manifest.json", "desk"), ("hr_admin/manifest.json", "hr_admin"),
    ("hr_portal/employee_manifest.json", "hr_portal"), ("remote/manifest.json", "remote")])
def test_every_home_screen_app_covers_only_its_own_pages(path, app):
    m = json.loads((REPO / path).read_text(encoding="utf-8"))
    assert m["start_url"] == m["scope"] == f"/{app}/"


def test_the_estimator_page_has_its_manifest_and_it_is_served_and_shipped():
    from estimator.api import router
    assert 'rel="manifest" href="/estimator/manifest.json"' in router.static("/estimator/").body.decode("utf-8")
    r = router.static("/estimator/manifest.json")
    assert r.status == 200 and json.loads(r.body)["short_name"] == "Estimator"
    assert "estimator\\ui\\web\\manifest.json" in (REPO / "AI-Prowler-Setup.iss").read_text(encoding="utf-8", errors="replace")
    assert '"estimator/ui/web/manifest.json"' in (REPO / "scripts" / "release.py").read_text(encoding="utf-8", errors="replace")
