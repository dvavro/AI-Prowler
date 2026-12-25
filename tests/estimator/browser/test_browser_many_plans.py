"""Many plan files uploaded at once from the project page (2026-12-23, David: "I have a many doc upload").

    run_tests_estimator.bat browser -k many_plans [--human]
"""
import re
import threading

import pytest

from e2e_helpers import CTX, _pdf
from estimator.drawing_model import engine
from estimator.estimating import service

LIST = "#plan-uploads li"


@pytest.fixture
def slow(monkeypatch):
    """A reader that waits to be let go, so what is waiting and what is being read can be seen."""
    gate, order, now = threading.Semaphore(0), [], []

    def read(path, kind, info):
        now.append(info["original_name"])
        assert len(now) == 1, "two plan sets were read at the same time"
        gate.acquire(timeout=60)
        now.clear()
        order.append(info["original_name"])
        if "broken" in info["original_name"]:
            raise ValueError("this PDF can't be opened")
        return {"page_count": 1, "sheets": [{"page_no": 1, "sheet_no": "A-1", "units": "paper_in", "width": 36, "height": 24}]}
    monkeypatch.setattr(engine, "RUN_INLINE", False)
    old = engine._engine
    engine.register_engine("slow", read)
    yield gate, order
    for _ in range(20):
        gate.release()
    if getattr(engine.start, "last_thread", None):
        engine.start.last_thread.join(30)
    engine._engine = old


def job(page, db, title="Austin school"):
    est = service.create_estimate(db, CTX, title)["id"]
    db.commit()
    page.goto(page.base + f"#/projects/{est}?go=plans")
    page.wait_for_selector("#upload-box")
    return est


def states(page):
    return page.eval_on_selector_all(LIST, "l => l.map(x => x.dataset.state)")


def wait_states(page, want, timeout=20000):
    page.wait_for_function("w => JSON.stringify([...document.querySelectorAll('#plan-uploads li')].map(x => x.dataset.state)) === JSON.stringify(w)",
                           arg=want, timeout=timeout)


def test_many_files_in_one_go_read_one_at_a_time(page, db, tmp_path, slow):
    gate, order = slow
    est = job(page, db)
    (tmp_path / "photo.jpg").write_bytes(b"x" * 50)
    files = [_pdf(tmp_path / f"{n}.pdf", 1, n) for n in ("civil", "broken", "roof")] + [tmp_path / "photo.jpg"]
    page.set_input_files("#plan-file", [str(f) for f in files])
    assert "4 files chosen" in page.inner_text("#plan-chosen")
    page.click("#plan-upload")
    wait_states(page, ["reading", "queued", "queued", "failed"])
    text = page.inner_text("#plan-uploads")
    assert "0 of 4 files read" in text and "Waiting its turn" in text and "photos of plans aren't supported" in text
    page.wait_for_function("() => document.querySelectorAll('#plans tbody tr').length === 3")                        # the page followed by itself
    assert "Waiting its turn" in page.inner_text("#plans")
    page.goto(page.base + "#/dashboard")                                                                             # the list outlives a look elsewhere
    page.goto(page.base + f"#/projects/{est}?go=plans")
    gate.release()
    wait_states(page, ["done", "reading", "queued", "failed"])
    gate.release()
    gate.release()
    wait_states(page, ["done", "unread", "done", "failed"])
    assert order == ["civil.pdf", "broken.pdf", "roof.pdf"]
    text = page.inner_text("#plan-uploads")
    assert "2 of 4 files read" in text and "finished" in text and "can't be opened" in text
    assert page.locator("#plan-read-done").count() == 0                                                              # not a notice per file
    assert db.execute("SELECT COUNT(*) FROM plan_sets WHERE estimate_id = ?", (est,)).fetchone()[0] == 3
    page.click("#plan-ups-clear")
    assert page.is_hidden("#plan-uploads")


def test_dropped_on_the_box_and_a_file_that_needs_an_answer(page, db, tmp_path, slow, monkeypatch):
    from estimator.drawing_model import uploads
    gate, _ = slow
    for _ in range(9):
        gate.release()
    real = uploads.check_file
    est = job(page, db)

    def odd(path):
        r = real(path)
        if "odd" in str(path):
            r["warnings"] = [*r.get("warnings", []), "looks like a scan"]
        return r
    monkeypatch.setattr(uploads, "check_file", odd)
    import base64
    data = [{"name": f"{n}.pdf", "b": base64.b64encode(open(_pdf(tmp_path / f"{n}.pdf", 1, n), "rb").read()).decode()} for n in ("odd1", "good", "odd2")]
    page.evaluate("""d => { const t = new DataTransfer();
      for (const f of d) t.items.add(new File([Uint8Array.from(atob(f.b), c => c.charCodeAt(0))], f.name, {type: 'application/pdf'}));
      const b = document.querySelector('#upload-box');
      for (const e of ['dragover', 'drop']) b.dispatchEvent(new DragEvent(e, {dataTransfer: t, bubbles: true, cancelable: true})); }""", data)
    assert "3 files chosen" in page.inner_text("#plan-chosen")
    page.click("#plan-upload")
    wait_states(page, ["ask", "done", "ask"])                                                                        # the good one didn't wait for the others
    assert "looks like a scan" in page.inner_text("#plan-uploads")
    page.click("#plan-ups-skip-0")
    wait_states(page, ["skipped", "done", "ask"])
    page.click("#plan-ups-add-2")
    wait_states(page, ["skipped", "done", "done"])
    names = [r[0] for r in db.execute("SELECT original_name FROM plan_sets WHERE estimate_id = ? ORDER BY id", (est,))]
    assert names == ["good.pdf", "odd2.pdf"]


def test_a_new_revision_is_one_file(page, db, tmp_path, slow):
    gate, _ = slow
    for _ in range(9):
        gate.release()
    est = job(page, db)
    page.set_input_files("#plan-file", str(_pdf(tmp_path / "a.pdf", 1, "a")))
    page.click("#plan-upload")                                                                                       # one file: as before, no list
    page.wait_for_selector("#plan-read-done", timeout=20000)
    assert page.is_hidden("#plan-uploads")
    page.wait_for_selector("#plan-replaces")
    page.select_option("#plan-replaces", index=1)
    page.set_input_files("#plan-file", [str(_pdf(tmp_path / f"{n}.pdf", 1, n)) for n in "bc"])
    page.click("#plan-upload")
    assert re.search("replaces one plan set with one file", page.inner_text("#upload-box"))
    assert db.execute("SELECT COUNT(*) FROM plan_sets WHERE estimate_id = ?", (est,)).fetchone()[0] == 1


def test_a_reading_cut_off_by_a_restart_can_be_read_again(page, db, tmp_path, slow):
    from estimator.drawing_model import store
    gate, _ = slow
    est = service.create_estimate(db, CTX, "Cut off")["id"]
    ps = store.upload(db, CTX, est, _pdf(tmp_path / "x.pdf", 1, "x"), confirm=True)["plan_set_id"]
    db.execute("UPDATE plan_sets SET status = 'processing' WHERE id = ?", (ps,))                                     # AI-Prowler was closed here
    db.commit()
    page.goto(page.base + f"#/projects/{est}?go=plans")
    page.wait_for_selector(f"[data-reread='{ps}']")
    assert "Stopped" in page.inner_text("#plans")
    gate.release()
    page.click(f"[data-reread='{ps}']")
    page.click(f"#plan-reread-{ps}-confirm")
    page.wait_for_function("() => document.querySelector('#plans') && /processed|read/i.test(document.querySelector('#plans tbody').innerText)"
                           " && !/Stopped|Waiting|Reading/.test(document.querySelector('#plans tbody').innerText)", timeout=20000)
    assert db.execute("SELECT status FROM plan_sets WHERE id = ?", (ps,)).fetchone()[0] == "processed"
