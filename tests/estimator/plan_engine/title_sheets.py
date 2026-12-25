"""Made-up plan sheets whose letters are only drawn as lines (no text in the PDF at all), the way many CAD programs save them."""
import os
import zlib
from pathlib import Path

DPI = 300


def font(px, bold=False):
    from PIL import ImageFont
    names = (["arialbd.ttf", "LiberationSans-Bold.ttf", "DejaVuSans-Bold.ttf"] if bold else ["arial.ttf", "LiberationSans-Regular.ttf", "DejaVuSans.ttf"])
    folders = [Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts", Path("/usr/share/fonts")]
    for n in names:
        for d in folders:
            for f in ([d / n] if (d / n).is_file() else d.rglob(n) if d.is_dir() and d.name != "Fonts" else []):
                return ImageFont.truetype(str(f), px)
    raise RuntimeError("no font to draw with")


def _put(im, xy, text, f, turn=0):
    from PIL import Image, ImageDraw
    b = f.getbbox(text)
    t = Image.new("L", (b[2] + 8, b[3] + 8), 255)
    ImageDraw.Draw(t).text((4, 2), text, font=f, fill=0)
    im.paste(t.rotate(turn, expand=True) if turn else t, xy)


def picture(no, title, total=None, side=True, project="SCHOOL DRAINAGE", w_in=36, h_in=24, extra=()):
    """A sheet: a title block down the right edge. side: the title runs up the side. extra: [(x_in, y_in, text, px)]."""
    from PIL import Image, ImageDraw
    W, H = w_in * DPI, h_in * DPI
    im = Image.new("L", (W, H), 255)
    d = ImageDraw.Draw(im)
    R, B, L = W - 150, H - 150, W - 1100
    d.rectangle((150, 150, R, B), outline=0, width=6)
    d.line((L, 150, L, B), fill=0, width=6)
    d.rectangle((1500, 1500, 5500, 4000), outline=0, width=8)
    cy = B - 520
    d.line((L, cy, R, cy), fill=0, width=5)
    _put(im, (L + 30, cy + 25), "SHEET NO.", font(36))
    if no:
        _put(im, (L + 330, cy + 130), no, font(130, True))
    if total:
        _put(im, (L + 30, cy + 400), "OF", font(36))
        _put(im, (L + 200, cy + 370), str(total), font(66))
        _put(im, (L + 600, cy + 400), "SHEETS", font(36))
    if title and side:
        _put(im, (L + 560, cy - 2300), title, font(84), 90)
        _put(im, (L + 160, cy - 2300), project, font(100), 90)
    elif title:
        _put(im, (L + 30, cy - 420), title, font(60))
        _put(im, (L + 30, cy - 700), project, font(56))
    for x, y, t, px in extra:
        _put(im, (int(x * DPI), int(y * DPI)), t, font(px))
    return im


def outline_pdf(path, *pics):
    """Each picture's ink as thousands of tiny filled boxes - line work only, no text and no image."""
    import numpy as np
    objs, kids = [None, None], []
    for im in pics:
        ink = np.asarray(im) < 128
        k, H, live = 72 / DPI, ink.shape[0], {}
        out = ["0 g"]

        def done(run, y0, y1):
            out.append(f"{run[0] * k:.3f} {(H - y1) * k:.3f} {(run[1] - run[0]) * k:.3f} {(y1 - y0) * k:.3f} re")
        for y in range(H):                                   # runs of ink that go on in the next row make one box
            runs = set()
            if ink[y].any():
                e = np.flatnonzero(np.diff(np.concatenate(([0], ink[y].astype("int8"), [0]))))
                runs = set(zip(e[::2].tolist(), e[1::2].tolist()))
            for r in [r for r in live if r not in runs]:
                done(r, live.pop(r), y)
            for r in runs:
                live.setdefault(r, y)
        for r, y0 in live.items():
            done(r, y0, H)
        out.append("f")
        z = zlib.compress("\n".join(out).encode())
        objs.append(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(z) + z + b"\nendstream")
        objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << >> /Contents %d 0 R >>"
                    % (round(ink.shape[1] * k), round(H * k), len(objs)))
        kids.append(b"%d 0 R" % len(objs))
    objs[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objs[1] = b"<< /Type /Pages /Kids [" + b" ".join(kids) + b"] /Count %d >>" % len(kids)
    data, at = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        at.append(len(data))
        data += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(data)
    data += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % p for p in at)
    data += b"trailer << /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
    Path(path).write_bytes(data)
    return Path(path)
