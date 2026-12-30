"""Saving an attached photo or file to a job or a folder, after a card (David, 2026-12-25). Made-up files; nothing real is written."""
import base64
import io
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lexi import actions, files  # noqa: E402
from test_lexi_files import DEE, docx_file, pdf, photo, xlsx_file  # noqa: E402
from test_lexi_sprint4 import FakeExecutor, FakeProvider, _session, _text  # noqa: E402


@pytest.fixture
def store(monkeypatch):
    """Stands in for ai_prowler_mcp.save_attached_files; the real one is tested in tests/mcp_tests/test_save_attached_files.py."""
    calls = []

    def save(ctx, items, job_id="", folder="", new_folder=False, check=False):
        calls.append((ctx.request_context.request.state.user, list(items), job_id, folder, check))
        if job_id.upper() == "JOB-9":
            return {"ok": False, "error": "There is no job JOB-9."}
        return {"ok": True, "where": "job JOB-0042 (Alvarez)" if job_id else f"the folder {folder}", "job_id": "JOB-0042" if job_id else "",
                "folder": folder, "saved": [n for n, _ in items]}
    monkeypatch.setattr(actions, "_server_module", lambda: types.SimpleNamespace(save_attached_files=save))
    return calls


def lexi(tmp_path, monkeypatch, *rounds, mode="both"):
    return _session(tmp_path, monkeypatch, FakeProvider(list(rounds)), FakeExecutor(), identity=DEE, mode=mode)[0]


def ask_save(**a):
    return ("", [("lexi_save_file", a)])


def test_a_card_first_then_exactly_that_is_saved(tmp_path, monkeypatch, store):
    s = lexi(tmp_path, monkeypatch, ask_save(job_id="job-0042"), ("Saved it.", []))
    data = photo((400, 300))
    s.attach_file("valve.jpg", data)
    ev = s.message("save this to the Alvarez job")
    assert "Save valve.jpg to job JOB-0042 (Alvarez)" in s.pending_card()["summary"] and "Alvarez" in _text(ev)
    assert [c[4] for c in store] == [True] and store[0][1] == []                      # only looked where it would go
    res = s.operate_engine.resume(s, True)
    user, items, job, folder, check = store[-1]
    assert (items, job, folder, check) == ([("valve.jpg", data)], "JOB-0042", "", False)
    assert user["id"] == "dee" and user["role"] == "owner" and "Saved" in res["text"]
    assert not s.operate_engine.executor.calls


def test_held_saves_nothing(tmp_path, monkeypatch, store):
    s = lexi(tmp_path, monkeypatch, ask_save(folder="Kitchen"), ("Okay.", []))
    s.attach_file("a.txt", b"hello there")
    s.message("put it in my Kitchen folder")
    s.operate_engine.resume(s, False)
    assert [c[4] for c in store] == [True]


def test_removed_before_the_tap_is_said_plainly(tmp_path, monkeypatch, store):
    s = lexi(tmp_path, monkeypatch, ask_save(job_id="JOB-0042"), ("It's gone.", []))
    fid = s.attach_file("a.txt", b"hello there")["id"]
    s.message("save this file to the job")
    s.remove_file(fid)
    s.operate_engine.resume(s, True)
    assert "isn't attached any more" in str(s.operate_engine.provider.seen_messages[-1]) and len(store) == 1


def test_a_wrong_job_or_file_name_gets_no_card(tmp_path, monkeypatch, store):
    s = lexi(tmp_path, monkeypatch, ask_save(job_id="JOB-9"), ask_save(files=["other.jpg"], job_id="JOB-0042"), ("Which job?", []))
    s.attach_file("a.txt", b"hello there")
    s.message("save this file to job 9")
    seen = str(s.operate_engine.provider.seen_messages)
    assert not s.pending and "There is no job JOB-9" in seen and "no attached file with that name" in seen


def test_only_the_named_ones_and_all_when_none_is_named(tmp_path, monkeypatch, store):
    s = lexi(tmp_path, monkeypatch)
    for n in ("a.txt", "b.txt"):
        s.attach_file(n, b"hello there")
    assert [n for _i, n in s.files.pick(["b.txt"])] == ["b.txt"] and len(s.files.pick(None)) == 2 and len(s.files.pick("all")) == 2
    assert s.files.pick(["a.txt", "zzz"]) == []


def test_the_tool_is_there_only_with_a_file(tmp_path, monkeypatch, store):
    s = lexi(tmp_path, monkeypatch, ("Hi.", []), ("Hi.", []))
    s.message("tell me about the weather in Ocala")
    assert "lexi_save_file" not in s.operate_engine.provider.seen_tools
    s.attach_file("a.txt", b"hello there")
    s.message("what is this")
    assert "lexi_save_file" in s.operate_engine.provider.seen_tools


def test_no_server_code_no_crash(tmp_path, monkeypatch):
    monkeypatch.setattr(actions, "_server_module", lambda: None)
    s = lexi(tmp_path, monkeypatch, ask_save(job_id="JOB-1"), ("Can't.", []))
    s.attach_file("a.txt", b"hello there")
    s.message("save this file to the job")
    assert "isn't available" in str(s.operate_engine.provider.seen_messages[-1]) and not s.pending


# ---- what lands on the disk
def test_the_ending_says_what_it_is():
    jpg = photo((30, 30))
    assert files.to_save("shot.PNG", jpg, "photo") == ("shot.jpg", jpg)                       # shrunk by the phone, so it is a JPG now
    assert files.to_save("a.png", photo((30, 30), "PNG"), "photo")[0] == "a.png"
    assert files.to_save("run.bat", b"del everything", "text")[0] == "run.txt" and files.to_save("n.CSV", b"a,b", "sheet")[0] == "n.csv"
    assert files.to_save("x.exe", pdf(["Some words in a page of this file"]), "pdf")[0] == "x.pdf"
    assert files.to_save("a.docm", docx_file(), "word")[0] == "a.docx" and files.to_save("a.xlsm", xlsx_file(), "sheet")[0] == "a.xlsx"
    assert files.to_save("con.txt", b"x", "text")[0] == "con_.txt" and files.to_save("..\\..\\evil.txt", b"x", "text")[0] == "evil.txt"
    assert files.to_save("noending", b"x", "text")[0] == "noending.txt"


def test_an_iphone_heic_becomes_a_jpg():
    heif = pytest.importorskip("pillow_heif")
    from PIL import Image
    b = io.BytesIO()
    heif.from_pillow(Image.new("RGB", (64, 48), (9, 9, 200))).save(b, format="HEIF")
    tray = files.Tray()
    fid = tray.add("IMG_7.HEIC", b.getvalue())["id"]
    name, data = tray.take([fid])[0]
    assert name == "IMG_7.jpg" and Image.open(io.BytesIO(data)).size == (64, 48)


def test_the_original_is_never_in_what_the_pages_get(monkeypatch):
    tray = files.Tray()
    tray.add("a.txt", b"hello there")
    assert set(tray.public()[0]) == {"id", "name", "kind", "about"}
    monkeypatch.setattr(files, "MAX_KEPT", 15)
    with pytest.raises(files.FileProblem, match="too much at once"):
        tray.add("b.txt", b"hello there")


# ---- "take a picture"
@pytest.mark.parametrize("said", ["take a picture", "Lexi, take a photo of this for the Alvarez job", "open the camera", "can you use my phone's camera",
                                  "I want to take another picture"])
def test_she_says_where_the_camera_is(tmp_path, monkeypatch, store, said):
    s = lexi(tmp_path, monkeypatch)
    assert "camera button" in _text(s.message(said)) and not s.operate_engine.provider.seen_messages


@pytest.mark.parametrize("said", ["how do I take a picture of a job", "what camera do we use", "schedule a job to take pictures"])
def test_other_talk_of_pictures_is_not_that(said):
    from lexi.session import TAKE_PICTURE
    assert not TAKE_PICTURE.match(said.lower())


def test_the_jobs_app_tells_her_which_job_is_open():
    page = Path(__file__).resolve().parents[2] / "jobs" / "index.html"
    if not page.exists():
        pytest.skip("not in this copy")
    t = page.read_text(encoding="utf-8")
    assert "_tellLexiJob(j);" in t and t.count("_tellLexiJob(null);") == 2 and "record: {type: 'job', id: j.id" in t
