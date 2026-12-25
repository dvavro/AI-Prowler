"""Set up AI-Prowler + Add a service on an AI-Prowler Server, and the "an AI has used AI-Prowler" check (David, 2026-12-23).
No window: lists, steps, words, the check. The Server tab itself is in tests/gui/test_server_setup_tab.py.
"""
import json

import pytest

import setup_wizard as sw
import tool_config_store as tcs


@pytest.fixture
def home(tmp_path, monkeypatch):
    """This install's files in a folder of its own; call it with the mode."""
    monkeypatch.setattr(sw, "CONFIG_PATH", tmp_path / "config.json")
    monkeypatch.setattr(sw, "AI_SEEN_PATH", tmp_path / "ai_connected.json")
    monkeypatch.setattr(tcs, "_state_dir", lambda: tmp_path)
    monkeypatch.setattr(sw, "EMAIL_CONFIG_PATH", tmp_path / "email_config.json")
    monkeypatch.setattr(sw, "JOBS_SKIPS_PATH", tmp_path / "skips.json")
    monkeypatch.setattr(sw, "JOBS_SEEN_PATH", tmp_path / "seen.json")
    monkeypatch.setattr(sw, "detect_links", lambda: False)
    monkeypatch.setattr(sw, "detect_estimator", lambda: False)
    monkeypatch.setattr(sw, "customer_count", lambda: 0)

    def make(mode="server", edition="business", **cfg):
        (tmp_path / "config.json").write_text(json.dumps({"mode": mode, "edition": edition, **cfg}), encoding="utf-8")
        return tmp_path
    return make


def users(home_dir, *people):
    (home_dir / "users.json").write_text(json.dumps({"users": {f"tok{i}": p for i, p in enumerate(people)}}), encoding="utf-8")


# ── the lists ─────────────────────────────────────────────────────────────────
def test_a_server_is_only_a_business_server(home):
    for edition, mode, want in (("business", "server", "server"), ("home", "server", "personal"),
                                ("business", "personal", "personal")):
        home(mode, edition)
        assert sw.install_mode() == want
    (sw.CONFIG_PATH).unlink()
    assert sw.install_mode() == "personal"


def test_the_server_list_has_only_what_a_server_has(home):
    home()
    steps, picks = {m.id for m in sw.modules()}, {s[0] for s in sw.services()}
    assert not steps & {"remote", "remote_pwa", "server_info"} and not picks & {"phone", "team"}
    assert {"server_link", "users", "hr"} <= steps and "hr" in picks
    words = " ".join(m.title + m.why for m in sw.modules()) + " ".join(s[1] for s in sw.services())
    for personal_only in ("$10", "subscription)", "Remote app", "Claude Desktop", "your PC"):
        assert personal_only not in words, personal_only


def test_the_server_steps_hang_together(home):
    home()
    pos = {m.id: i for i, m in enumerate(sw.SERVER_MODULES)}
    assert len(pos) == len(sw.SERVER_MODULES)
    for m in sw.SERVER_MODULES:
        assert all(pos[r] < pos[m.id] for r in m.requires), m.id
        assert m.tab and (m.detect or m.id == "connect_ai") and m.minutes, m.id
        assert m.id == "links" or sw.SECTIONS.get(m.id), f"{m.id}: no place on its tab"
        assert sw.guided(m.id), f"{m.id}: no step window"
    offered = {mid for _s, _l, mods in sw.SERVER_SERVICES for mid in mods}
    assert offered | {"server_link", "users"} == set(pos)
    assert [m.id for m in sw.modules_for(["business"])] == ["server_link", "users", "email", "jobs", "payments", "routes"]


def test_a_personal_install_is_unchanged(home):
    home("personal", "home")
    assert sw.modules() is sw.MODULES and sw.services() is sw.SERVICES
    assert sw.module_by_id("index") is sw.BY_ID["index"] and sw.guided("connect_ai") is sw.GUIDED["connect_ai"]
    assert "hr" not in sw.normalize_choices(["files", "hr"])
    assert sw.sign_in_words() == "your Bearer Token" and sw.connector_name() == "AI-Prowler Local"


def test_choices_saved_by_a_personal_install_are_cut_down_on_a_server(home):
    d = home()
    p = d / "progress.json"
    p.write_text(json.dumps({"services": ["files", "phone", "desk", "team"], "picked": True,
                             "states": {"remote": "done", "users": "skipped"}}))
    prog = sw.Progress.load(p)
    assert prog.services == ["files", "desk"] and prog.states["users"] == "skipped"
    assert not {"remote", "remote_pwa"} & {m.id for m in prog.plan()}


def test_the_hr_choice_follows_its_switch(home):
    d = home()
    prog = sw.Progress(path=d / "p.json", picked=True, services=["files"])
    assert sw.set_hr_switch(True)[0]
    prog.sync_switches()
    assert "hr" in prog.services and prog.state(sw.SERVER_BY_ID["hr"]) == sw.DONE
    sw.set_hr_switch(False)
    prog.sync_switches()
    assert "hr" not in prog.services


# ── the server's own checks ───────────────────────────────────────────────────
def test_link_and_team_are_read_from_the_real_settings(home):
    d = home()
    assert not sw.detect_server_link() and not sw.detect_users()
    home(tunnel_domain="https://ap-test.ai-prowler.com/")
    users(d, {"name": "Olive Owner", "role": "owner"}, {"name": "Gone", "role": "staff", "status": "suspended"})
    assert sw.detect_server_link() and [u["name"] for u in sw.server_users()] == ["Olive Owner"]
    assert "tok0" not in json.dumps(sw.server_users()), "a token left users.json"


def test_crew_routes_use_each_persons_home(home, monkeypatch):
    d = home()
    monkeypatch.setattr(sw, "read_settings", lambda keys: {k: "" for k in keys})
    users(d, {"name": "Ana", "role": "field_crew"})
    ok, why = sw.route_origin_ok()
    assert not ok and "Admin tab" in why
    users(d, {"name": "Ana", "role": "field_crew", "home_address": "1 Beach Rd"})
    assert sw.route_origin_ok()[0]


def test_connector_words_on_a_server(home):
    home(tunnel_domain="ap-test.ai-prowler.com")
    for a in sw.AI_APPS:
        text = " ".join(sw.ai_steps(a))
        assert "AI-Prowler Local" not in text and "your Bearer Token" not in text
    from urllib.parse import unquote
    mail = unquote(sw.email_link(sw.mcp_url()))
    assert "https://ap-test.ai-prowler.com/mcp" in mail and "AI-Prowler Server" in mail and "own AI-Prowler token" in mail


# ── "Connect your AI" turns green by itself ───────────────────────────────────
def test_connect_ai_is_done_once_an_ai_used_it(home, tmp_path):
    for mode, edition, step in (("personal", "home", sw.BY_ID),):
        home(mode, edition)
        prog, m = sw.Progress(path=tmp_path / "p.json"), step["connect_ai"]
        sw.AI_SEEN_PATH.unlink(missing_ok=True)
        assert sw.detect_connect_ai() is None and prog.state(m) == sw.NOT_STARTED
        prog.states["connect_ai"] = sw.DONE                    # they said so themselves: kept
        assert prog.state(m) == sw.DONE
        prog.states.clear()
        sw.AI_SEEN_PATH.write_text('{"first_at": 1, "last_at": 2, "via": "connector"}')
        assert prog.state(m) == sw.DONE
        sw.AI_SEEN_PATH.write_text("not json")
        assert sw.detect_connect_ai() is None


def test_what_counts_as_an_ai():
    import ai_prowler_mcp as apm

    def call(path="/mcp", method="POST", host="ap-test.ai-prowler.com", oauth=False):
        return apm._is_outside_ai(path, method, {"headers": [(b"host", host.encode())]}, oauth)
    assert call() and call(oauth=True, host="127.0.0.1:8000")
    for host in ("127.0.0.1:8000", "localhost:8000", "[::1]:8000", ""):
        assert not call(host=host), f"{host}: AI-Prowler calling itself counted as an AI"
    assert not call(method="GET") and not call(path="/pwa-api") and not call(path="/lexi-api/message")


def test_the_note_holds_no_names_and_is_written_once(monkeypatch, tmp_path):
    import ai_prowler_mcp as apm
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(apm, "_AI_NOTED_AT", 0.0)
    apm._note_ai_connected("connector")
    f = tmp_path / "ai_connected.json"
    first = json.loads(f.read_text())
    assert set(first) == {"first_at", "last_at", "via"}
    f.unlink()
    apm._note_ai_connected("connector")
    assert not f.exists(), "it should wait before writing again"
    monkeypatch.setattr(apm, "_AI_NOTED_AT", 0.0)
    (tmp_path / "a_file").write_text("x")
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(tmp_path / "a_file" / "sub"))
    apm._note_ai_connected("connector")                         # never raises


# ── Lexi's walk-through in the server's words ─────────────────────────────────
def test_lexi_walks_the_owner_through_the_servers_steps(home, tmp_path):
    from lexi.setup_engine import SetupEngine
    from lexi.targets import SETUP_TARGETS
    d = home(tunnel_domain="ap-test.ai-prowler.com")
    users(d, {"name": "Olive Owner", "role": "owner"})
    prog = sw.Progress(path=tmp_path / "p.json", picked=True, services=["files", "hr"])
    eng = SetupEngine(progress_loader=lambda: prog, flow_path=tmp_path / "f.json")
    st = eng.status("olive")
    assert {m["id"] for m in st["modules"]} >= {"server_link", "users", "hr"}
    assert {m.id for m in sw.SERVER_MODULES} <= set(SETUP_TARGETS)
    assert "connect_ai" not in {m["id"] for m in st["modules"]}, "Lexi still grades the AI connection on a server"
    assert "server PC" in eng.action("olive", "repeat", "users")["text"]


# ── what the server already does (David 2026-12-23: "why does it have email setup, it's already set up?") ───────────
def test_connecting_an_ai_is_help_not_a_graded_step(home):
    home()
    m = sw.SERVER_BY_ID["connect_ai"]
    assert m.info_only and m.detect is None and sw.guided("connect_ai") is sw.ServerConnectFlow
    assert not sw.BY_ID["connect_ai"].info_only, "a personal install keeps it as a step"


def in_use(d, monkeypatch):
    monkeypatch.setattr(sw, "jobs_switched_on", lambda: True)
    (d / "email_config.json").write_text('{"smtp_host": "smtp.example.com"}')
    monkeypatch.setattr(sw, "customer_count", lambda: 12)
    monkeypatch.setattr(sw, "read_settings", lambda keys: {k: "Acme" for k in keys})


def test_what_a_server_already_does_is_in_its_list_before_anyone_chose(home, monkeypatch):
    d = home()
    prog = sw.Progress.load(d / "p.json")
    prog.sync_switches()
    assert "email" not in prog.services and "business" not in prog.services
    in_use(d, monkeypatch)
    prog.sync_switches()
    assert {"files", "email", "business"} <= set(prog.services) and not prog.picked
    assert not (d / "p.json").exists(), "looking at the page saved a choice nobody made"
    for mid in ("email", "jobs"):
        assert prog.state(sw.SERVER_BY_ID[mid]) == sw.DONE, mid


def test_also_after_someone_chose_and_off_stays_off(home, monkeypatch):
    d = home()
    in_use(d, monkeypatch)
    prog = sw.Progress(path=d / "p.json", picked=True, services=["files"])
    prog.sync_switches()
    assert "email" in prog.services
    sw.set_feature_switch("email", False)
    prog.sync_switches()
    assert "email" not in prog.services


def test_a_check_that_fails_hides_nothing_else(home, monkeypatch):
    d = home()
    in_use(d, monkeypatch)
    monkeypatch.setattr(sw, "detect_estimator", lambda: 1 / 0)
    assert "email" in sw.services_in_use() and "estimator" not in sw.services_in_use()


def test_a_personal_list_is_not_filled_in(home, monkeypatch):
    d = home("personal", "home")
    in_use(d, monkeypatch)
    prog = sw.Progress.load(d / "p.json")
    prog.sync_switches()
    assert prog.services == []


def test_lexi_counts_the_same_steps_as_the_server_tab(home, monkeypatch):
    from lexi import setup_engine
    d = home()
    in_use(d, monkeypatch)
    monkeypatch.delenv("LEXI_SETUP_PROGRESS_PATH", raising=False)
    monkeypatch.setattr(sw.Progress.load.__func__, "__defaults__", (d / "p.json",))
    prog = setup_engine._load_progress()
    assert {"email", "jobs"} <= {m.id for m in prog.plan()} and not (d / "p.json").exists()


def test_the_server_files_ship():
    from pathlib import Path
    root = Path(sw.__file__).parent
    assert '"lexi/server_limits.py"' in (root / "scripts" / "release.py").read_text(encoding="utf-8")
    assert "lexi\\server_limits.py" in (root / "AI-Prowler-Setup.iss").read_text(encoding="utf-8", errors="replace")
