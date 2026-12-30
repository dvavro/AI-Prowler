"""2026-12-26: the automatic backup's controls on the 🏗 Estimator tab."""
import pytest

pytest.importorskip("tkinter")
from estimator.database import auto_backup as ab  # noqa: E402
from tests.estimator.unit.test_sprint16_tab import (FakeApp, _texts, _tk_root, db_home, root, switch,  # noqa: E402,F401
                                                    wizard)


def test_the_switch_is_in_data_and_backups_and_saves_at_once(root, db_home, switch, wizard):  # noqa: F811
    from estimator.ui.gui_tab import build_estimator_tab
    app = FakeApp(root)
    build_estimator_tab(app)
    tab = app._estimator_tab
    texts = " ".join(_texts(tab.sections["data"]))
    assert "Back up automatically" in texts and "No automatic backup yet" in texts and "Restore a backup" in texts
    on, often = tab.auto_backup_vars
    assert on.get() is True and often.get() == "Daily"

    def find(w, text):
        for c in w.winfo_children():
            try:
                if text in str(c.cget("text")):
                    return c
            except Exception:  # noqa: BLE001
                pass
            hit = find(c, text)
            if hit is not None:
                return hit
    find(tab.sections["data"], "Back up automatically").invoke()
    assert ab.settings()["enabled"] is False
    assert "Automatic backups are off" in " ".join(_texts(tab.sections["data"]))
    often.set("Weekly")
    find(tab.sections["data"], "Back up automatically").invoke()
    assert ab.settings()["enabled"] is True and ab.settings()["frequency"] == "weekly"
