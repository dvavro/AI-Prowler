"""The license the installer shows warns about AI results (2026-12-27, the owner: "update the license in the installer to include these warnings")."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RAW = (ROOT / "AI-Prowler Setup License.txt").read_bytes()
TEXT = RAW.decode("utf-8").replace("\r\n", "\n")
FLAT = re.sub(r"\s+", " ", TEXT)


def test_the_installer_shows_this_file():
    assert "LicenseFile=AI-Prowler Setup License.txt" in (ROOT / "AI-Prowler-Setup.iss").read_text(encoding="utf-8", errors="replace")


@pytest.mark.parametrize("said", ["AI CAN MAKE MISTAKES; YOU MUST CHECK ITS RESULTS", "sales tax rates, tax rules", "estimates, quotes, bids", "inspection and building-code reviews",
                                  "license, permit and bid requirements", "NOT PROFESSIONAL ADVICE", "YOU ARE RESPONSIBLE FOR WHAT YOU DO WITH THE RESULTS",
                                  "LIMIT OF LIABILITY FOR THE WHOLE PRODUCT", "AI can make mistakes: Tax rates"])
def test_it_says_what_the_user_must_know(said):
    assert said in FLAT


def test_it_no_longer_says_the_program_has_no_ai_features():
    assert "does not provide a Large Language Model" not in FLAT and "with an API key that you supply" in FLAT


def test_the_apache_license_is_still_whole():
    for n, name in enumerate(["Definitions", "Grant of Copyright License", "Grant of Patent License", "Redistribution", "Submission of Contributions", "Trademarks",
                              "Disclaimer of Warranty", "Limitation of Liability", "Accepting Warranty or Additional Liability"], 1):
        assert f"{n}. {name}." in FLAT, name
    assert "do not take away any right to use, copy, modify or redistribute" in FLAT


def test_it_fits_the_installers_window():
    assert max(map(len, TEXT.splitlines())) <= 78 and RAW.count(b"\n") == RAW.count(b"\r\n")
    letters = re.findall(r"(?m)^  ([a-i])\) [A-Z]", TEXT[TEXT.index("ADDITIONAL DISCLAIMERS"):TEXT.index("PART 2 ")])
    assert letters == list("abcdefghi")
