"""Lexi's sign-ins on a server are still good after AI-Prowler is started again (2026-12-29, the owner: she flashed up over the HR app and was gone)."""
import json

from oauth_store import AppSignIns, token_hash

DAY = 86400


class Clock:
    t = 1_000_000.0

    def __call__(self):
        return self.t


def test_still_good_after_a_restart_and_only_checksums_on_disk(tmp_path):
    p = tmp_path / "s.json"
    AppSignIns(p, 30 * DAY).add("sign-in-1", "olives-password")
    assert AppSignIns(p, 30 * DAY).find("sign-in-1")["user"] == token_hash("olives-password")
    text = p.read_text(encoding="utf-8")
    assert "sign-in-1" not in text and "olives-password" not in text


def test_signed_out_is_signed_out_after_a_restart_too(tmp_path):
    p = tmp_path / "s.json"
    s = AppSignIns(p, 30 * DAY)
    s.add("a", "x"); s.add("b", "x")
    s.drop("a"); s.drop(""); s.drop("never-was")
    again = AppSignIns(p, 30 * DAY)
    assert again.find("a") is None and again.find("b") and again.find("") is None and again.find(None) is None


def test_ends_when_unused_and_goes_on_when_used(tmp_path):
    p, c = tmp_path / "s.json", Clock()
    s = AppSignIns(p, 30 * DAY, clock=c)
    s.add("used", "x"); s.add("unused", "x")
    c.t += 20 * DAY
    s.used("used")
    c.t += 20 * DAY
    s = AppSignIns(p, 30 * DAY, clock=c)
    assert s.find("used") and s.find("unused") is None
    s.add("new", "x")
    assert len(json.loads(p.read_text(encoding="utf-8"))["sign_ins"]) == 2            # the ended one is cleared out


def test_not_written_at_every_use(tmp_path):
    p, c = tmp_path / "s.json", Clock()
    s = AppSignIns(p, 30 * DAY, clock=c)
    s.add("a", "x")
    before = p.read_text(encoding="utf-8")
    c.t += 3600
    s.used("a")
    assert p.read_text(encoding="utf-8") == before


def test_a_broken_file_only_means_signing_in_again(tmp_path):
    p = tmp_path / "s.json"
    for text in ("{half", "[]", '{"sign_ins": [1]}', '{"sign_ins": {"k": {"user": "u"}}}'):
        p.write_text(text, encoding="utf-8")
        s = AppSignIns(p, 30 * DAY)
        assert s.find("k") is None
        s.add("a", "x")
        assert AppSignIns(p, 30 * DAY).find("a")
