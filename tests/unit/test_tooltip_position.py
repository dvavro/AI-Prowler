"""Hover boxes stay on the screen (2026-12-02, David: the Natural voice help ran off the bottom)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from desk_gui_agent import tip_position  # noqa: E402

SW, SH = 1920, 1080


def test_fits_below_goes_below():
    assert tip_position(100, 200, 20, 300, 100, SW, SH) == (112, 224)


def test_near_the_bottom_goes_above():
    x, y = tip_position(100, 900, 20, 300, 400, SW, SH)
    assert y == 900 - 400 - 4 and y + 400 <= SH


def test_too_tall_for_either_side_still_fits_on_screen():
    x, y = tip_position(100, 500, 20, 300, 900, SW, SH)
    assert y >= 8 and y + 900 <= SH - 8


def test_never_off_the_right_or_left_edge():
    x, _ = tip_position(1800, 200, 20, 640, 100, SW, SH)
    assert x + 640 <= SW - 8
    x, _ = tip_position(-50, 200, 20, 300, 100, SW, SH)
    assert x >= 8
