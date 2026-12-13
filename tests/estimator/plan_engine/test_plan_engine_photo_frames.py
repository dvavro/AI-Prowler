"""2026-12-10 (David: "why did it create 2 sheets when I only loaded 1 sheet"): a phone photo of a plan page is often an MPO
JPEG - the photo plus a hidden, smaller grey picture (a depth / HDR gain map). That is one page, read from the full photo.
A multi-page TIFF still gives one sheet per page, each page its own picture.
Run: run_tests.bat tests\\estimator\\plan_engine\\test_plan_engine_photo_frames.py
"""
import pytest

from estimator.plan_engine import images


def _mpo(path):
    from PIL import Image
    photo = Image.new("RGB", (1200, 900), "white")
    photo.paste((0, 0, 255), (0, 0, 600, 450))                  # top-left blue: the real photo
    hidden = Image.new("L", (600, 450), 128)                    # the camera's hidden grey picture
    try:
        photo.save(path, "MPO", save_all=True, append_images=[hidden.convert("RGB")])
    except (KeyError, ValueError, OSError):
        pytest.skip("this Pillow can't write MPO files")
    with Image.open(path) as im:
        if (im.format or "").upper() != "MPO" or getattr(im, "n_frames", 1) != 2:
            pytest.skip("this Pillow didn't write a two-picture MPO")
    return path


def test_a_phone_photo_with_a_hidden_picture_is_one_sheet(tmp_path):
    from PIL import Image
    p = _mpo(tmp_path / "NSB Home Plan1.jpeg")
    (tmp_path / "work").mkdir()
    out = images.read(p, tmp_path / "work", 200)
    assert out["page_count"] == 1 and len(out["sheets"]) == 1
    s = out["sheets"][0]
    with Image.open(s["image_path"]) as im:
        assert im.size[0] >= 1100                               # the full photo, not the hidden 600 px picture
        assert im.convert("RGB").getpixel((100, 100))[2] > 200  # and it is the photo (blue corner)
    assert "photo" in (s.get("note") or "")                     # an MPO is a camera photo: 150 DPI assumed


def test_a_multi_page_tiff_gives_each_page_its_own_picture(tmp_path):
    from PIL import Image
    p = tmp_path / "set.tif"
    pages = [Image.new("RGB", (800, 600), c) for c in ("white", (255, 0, 0), (0, 128, 0))]
    pages[0].save(p, "TIFF", save_all=True, append_images=pages[1:], dpi=(100, 100))
    (tmp_path / "work").mkdir()
    out = images.read(p, tmp_path / "work", 200)
    assert out["page_count"] == 3
    seen = []
    for s in out["sheets"]:
        with Image.open(s["image_path"]) as im:
            seen.append(im.convert("RGB").getpixel((5, 5)))
    assert len(set(seen)) == 3                                  # not the last page three times


def test_page_frames_copies_each_page():
    from PIL import Image
    img = Image.new("RGB", (10, 10), "white")
    img.format = "PNG"
    frames = images.page_frames(img)
    assert len(frames) == 1 and frames[0] is not img
