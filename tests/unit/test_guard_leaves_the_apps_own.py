"""The installed-files guard and AI-Prowler's own scheduled backup, which can run while the tests do (2026-12-29)."""
import json

import installed_files_guard as g


def _b(**k):
    return json.dumps({"mode": "personal", "db_backup_schedule_last_run": "a", **k}).encode()


def test_the_backup_time_is_the_apps_own_and_nothing_else_is():
    assert g._the_apps_own("config.json", _b(), _b(db_backup_schedule_last_run="b"))
    assert not g._the_apps_own("config.json", _b(), _b(db_backup_schedule_last_run="b", mode="server"))
    assert not g._the_apps_own("config.json", _b(), _b(extra=1))
    assert not g._the_apps_own("config.json", _b(), b"not json")
    assert not g._the_apps_own("config.json", _b(), None) and not g._the_apps_own("users.json", _b(), _b(db_backup_schedule_last_run="b"))
