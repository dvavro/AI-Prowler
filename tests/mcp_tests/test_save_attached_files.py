"""ai_prowler_mcp.save_attached_files: where Lexi may put a person's photo or file (David, 2026-12-25). Throwaway database and folders only."""
import sqlite3
import sys
import types
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from db_access import init_db  # noqa: E402

SAM = {"id": "u-sam", "name": "Sam Crew", "role": "field_crew"}
FILE = [("valve.jpg", b"picture")]


@pytest.fixture(scope="module")
def mcp():
    import ai_prowler_mcp as ap
    ap._prewarm_event.set()
    return ap


@pytest.fixture
def world(tmp_path, monkeypatch, mcp):
    db, home = str(tmp_path / "jobs.db"), tmp_path / "home"
    init_db(db)
    c = sqlite3.connect(db)
    for jid, cust, crew in (("JOB-0101", "Alvarez", "Sam Crew"), ("JOB-0202", "Baker", "Val Other")):
        c.execute("INSERT INTO jobs (job_id, customer_name, crew) VALUES (?,?,?)", (jid, cust, crew))
    c.commit()
    c.close()
    docs, other = tmp_path / "Docs", tmp_path / "Other"
    for d in (docs / "Kitchen", docs / "Deep" / "Er" / "Receipts", other / "Same", docs / "Same", tmp_path / "Private", home):
        d.mkdir(parents=True)
    state = {"user": None, "write": [str(docs), str(other)], "mine": ("personal", None)}
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(mcp, "_current_user", lambda ctx: state["user"])
    monkeypatch.setattr(mcp, "_resolve_job_db_path", lambda ctx, filepath="": db)
    monkeypatch.setattr(mcp, "_writable_allowlist_load", lambda: list(state["write"]))
    monkeypatch.setattr(mcp, "_user_private_write_dir", lambda ctx: state["mine"])
    monkeypatch.setattr(mcp, "_resolve_allowlisted_path", lambda p: (str(Path(p).resolve()), None))    # reading allowed; the write lock is real
    monkeypatch.setattr(mcp, "_is_blocked_path", lambda p: (False, ""))                                 # a temp folder is under AppData
    monkeypatch.setattr(mcp, "_queue_write_approval", lambda p: pytest.fail("asked for approval behind the person's back"))
    monkeypatch.setattr(mcp, "_reindex_file_after_write", lambda *a, **k: "")
    return types.SimpleNamespace(tmp=tmp_path, home=home, docs=docs, state=state, save=lambda **k: mcp.save_attached_files(
        None, k.pop("files", FILE), **k))


def files_in(folder):
    return [p for p in Path(folder).rglob("*") if p.is_file()]


def test_to_a_job_beside_the_jobs_apps_own_photos(world):
    look = world.save(job_id="job-0101", check=True)
    assert look["ok"] and look["where"] == "job JOB-0101 (Alvarez)" and look["job_id"] == "JOB-0101" and not files_in(world.home)
    r = world.save(job_id=look["job_id"])
    (fp,) = files_in(world.home)
    assert fp.parent == world.home / "Documents" / "AI-Prowler" / "JobPhotos" / "JOB-0101"
    assert fp.name == r["saved"][0] and fp.name.endswith("_1_valve.jpg") and fp.read_bytes() == b"picture"


@pytest.mark.parametrize("jid", ["JOB-9999", "..\\..\\Desktop", "JOB-0101/../../x"])
def test_no_such_job(world, jid):
    assert "no job" in world.save(job_id=jid)["error"] and not files_in(world.home)


def test_field_crew_only_their_own_jobs(world):
    world.state["user"] = SAM
    assert world.save(job_id="JOB-0101")["ok"]
    r = world.save(job_id="JOB-0202")
    assert not r["ok"] and "isn't one of your jobs" in r["error"] and "Baker" not in r["error"]
    assert world.save(job_id="JOB-9999")["error"].endswith("isn't one of your jobs, so a photo can't be saved there.")
    assert len(files_in(world.home)) == 1


@pytest.mark.parametrize("said,at", [("kitchen", "Docs/Kitchen"), ("Docs", "Docs"), ("receipts", "Docs/Deep/Er/Receipts"), ("Deep/Er", "Docs/Deep/Er")])
def test_a_folder_by_its_name(world, said, at):
    r = world.save(folder=said)
    assert r["ok"] and (world.tmp / at / "valve.jpg").read_bytes() == b"picture"


def test_nothing_is_ever_replaced(world):
    for want in ("valve.jpg", "valve 2.jpg", "valve 3.jpg"):
        assert world.save(folder="Kitchen")["saved"] == [want]
    assert len(world.save(folder="Kitchen", files=[("a.jpg", b"1"), ("a.jpg", b"2")])["saved"]) == 2


def test_unknown_or_doubtful_folders_are_asked_about(world):
    r = world.save(folder="Garage")
    assert "no folder called Garage" in r["error"] and "Docs" in r["error"]
    assert "more than one folder" in world.save(folder="Same")["error"]
    assert "Say in which folder" in world.save(folder="Garage", new_folder=True)["error"]
    assert "Say which job" in world.save()["error"] and "Say which job" in world.save(job_id="JOB-0101", folder="Docs")["error"]


def test_a_new_folder_only_when_asked(world):
    world.state["write"] = [str(world.docs)]
    look = world.save(folder="Garage", new_folder=True, check=True)
    assert "the new folder" in look["where"] and not (world.docs / "Garage").exists()
    assert world.save(folder=look["folder"], new_folder=True)["ok"] and (world.docs / "Garage" / "valve.jpg").exists()


@pytest.mark.parametrize("bad", ["../Private", "Kitchen/../../Private"])
def test_never_outside_what_may_be_written(world, bad):
    for folder in (bad, str(world.tmp / "Private")):
        for new in (False, True):
            r = world.save(folder=folder, new_folder=new)
            assert not r["ok"], r
    assert not files_in(world.tmp / "Private")


def test_on_a_server_only_the_persons_own_folder(world):
    world.state.update(user=dict(SAM, role="owner"), mine=("scoped", world.docs / "Kitchen"))
    assert world.save(folder="Kitchen")["ok"]
    assert not world.save(folder="Receipts")["ok"] and not world.save(folder=str(world.docs))["ok"]
    world.state["mine"] = ("blocked", None)
    assert "folder of your own" in world.save(folder="Kitchen")["error"]


def test_no_folder_allowed_yet(world):
    world.state["write"] = []
    assert "may not write to any folder yet" in world.save(folder="Kitchen")["error"]
