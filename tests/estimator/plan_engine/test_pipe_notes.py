"""The pipe written on storm, sewer and water sheets (2026-12-24, David: "I want AI to do the measurements for pipe sizes and length")."""
from decimal import Decimal

import pytest
from pdfmaker import make_pdf

from estimator.plan_engine import ocr, pipe_notes as pn


@pytest.mark.parametrize("text,ft,size,material", [
    ('127 LF OF 12" HDPE', "127", 12, "HDPE"), ("139.15’ LF of 8”", "139.15", 8, None), ("36 LF 8” @ 0.00%", "36", 8, None), ("162.12’? LF of 8” PVC @ 0.00%", "162.12", 8, "PVC"),
    ("75.52) LF of 10” PVC", "75.52", 10, "PVC"), ("LF of 4” PVC @ —0.30%", None, 4, "PVC"), ('120 L.F. - 18" RCP', "120", 18, "RCP"), ("7-43.37’ LF of 4” PVC", "43.37", 4, "PVC"),
    ('1,204 LF OF 36" RCP', "1204", 36, "RCP"), ("10 LF OF 24 HDPE", "10", 24, "HDPE"), ("28.83 LF of 6° DIP", "28.83", 6, "DIP")])
def test_one_note(text, ft, size, material):
    (n,) = pn.notes_in(text)
    assert (n["ft"], n["size"], n["material"]) == (Decimal(ft) if ft else None, size, material)


@pytest.mark.parametrize("text", ["SHEET 86 OF 179", "STA:1+45.80", "INV OUT=933.61 12\" (NE)", "1-48\" MANHOLE", "4-1/2\" LF", "SILT FENCE 200 LF"])
def test_not_a_pipe(text):
    assert pn.notes_in(text) == []


def test_a_box_culvert():
    assert pn.notes_in("60 LF 6'X4' RCB")[0]["box"] == "6x4"


def note(ft, x=5.0, y=5.0, size=12, line=None, pipe=None, sure=True, name=None, **k):
    return {"ft": Decimal(str(ft)) if ft is not None else None, "size": size, "box": None, "material": "HDPE", "slope": None, "name": name, "pipe": pipe, "old": False, "x": x, "y": y,
            "x0": x - .5, "x1": x + .5, "h": .13, "bbox": [x - .5, y, x + .5, y + .1], "line": line, "sure": sure, **k}


def test_two_readings_agree_or_it_is_looked_at_again():
    looked = []

    def look(n):
        looked.append(n["y"])
        return [note(43.37, size=4)] * 2
    got = pn.merge([[note(127), note(None, y=9, size=4)], [note(127, x=5.05), note(None, y=9, size=4)]], look)
    assert [(str(n["ft"]), n["sure"]) for n in got] == [("127", True), ("43.37", True)] and looked == [9]
    assert pn.merge([[note(18)], [note(13)]], lambda n: [])[0]["sure"] is False


def sheet(notes, marks=(), starts=None, no="1"):
    return {"notes": notes, "marks": list(marks), "starts": starts or {}, "no": no}


def test_the_stations_check_the_line():
    s = sheet([note(18, line="G2"), note(127, line="G2")], [("G2", 18.41), ("G2", 145.8)], {"G2": -50})
    assert pn.settle([s])["G2"] == {"feet": 145.0, "by_stations": 145.8, "ok": True, "missing": []}
    s = sheet([note(18, line="G2"), note(127, line="G2")], [("G2", 18.41)], {"G2": -50})
    assert pn.settle([s])["G2"]["ok"] is None                                           # its last structure's station wasn't read
    s = sheet([note(133, line="A", pipe="1"), note(120, line="A", pipe="3")], [("A", 292.33), ("A", 2492.33)], {"A": 0})
    assert pn.settle([s])["A"] == {"feet": 253.0, "by_stations": 292.33, "ok": False, "missing": ["A-P2"]}      # 24+92 for 2+92 is misread; a pipe's note is missing


def test_stations_a_reader_gets_wrong():
    from estimator.plan_engine.pdf_pages import Line, Word
    ax = [{"pts": [(3, 0), (13, 200)], "x0": 3, "x1": 13, "top": 12, "feet": 20}]

    def st(text, x):
        return pn.stations([Line([Word(text, x, 5, x + 1, 5.1, 9)])], ax)
    assert st("LINE D STA: 1456.30", 10) == [("D", 156.3)] and st("G11-S1 STA:04+92.45", 7) == [("G11", 92.45)] and st("G3-S4 STA:14+34.78", 9) == []
    assert st("G2-—S2 STA:1+45. 80", 10) == [("G2", 145.8)]


def test_a_pipe_on_two_sheets_counts_once():
    a = sheet([note(244, line="F", x=3), note(200, line="F", pipe="5", x=20)], [("F", 244)], {"F": 0}, "81")
    b = sheet([note(200, line="F", x=3), note(226, line="F", x=9)], [("F", 670.31)], {"F": 400}, "82")
    assert pn.settle([a, b])["F"]["ok"] is True and b["notes"][0]["out"] and not a["notes"][1]["out"]           # known by its stations
    a, b = (sheet([note(200, line="F", pipe="5")], no=n) for n in ("81", "82"))
    pn.settle([a, b])
    assert "sheet 81 too" in b["notes"][0]["out"]                                       # known by its name
    a, b = (sheet([note("162.12", size=8), note(20, size=8)], no=n) for n in ("113", "114"))
    pn.settle([a, b])
    assert b["notes"][0]["out"] and not b["notes"][1]["out"]                            # plans that overlap; two 20 ft pieces are two pieces


def test_a_piece_of_a_note_is_dropped_only_when_the_line_adds_up_without_it():
    s = sheet([note(77, line="D"), note(42, line="D"), note(152, line="D"), note(20, line="D", sure=False)], [("D", 270.3)], {"D": 0})
    assert pn.settle([s])["D"]["feet"] == 271 and "misread" in s["notes"][3]["out"]


def test_names_the_reader_mixed_up():
    def lines(views, names, notes):
        vs = [{"label": f"STORM DRAIN - LINE {v} PROFILE", "bbox": [i * 10, 0, i * 10 + 9, 10]} for i, v in enumerate(views)]
        ns = [note(10, x=x, name=n) for x, n in notes]
        pn.assign(ns, names, vs, [])
        return [n["line"] for n in ns]
    assert lines(["F1", "F2", "F4", "FS"], ["F1", "F2", "F3", "F4"], [(35, None)]) == ["F3"]
    assert lines(["E1.1", "E71"], ["E1", "E1.1"], [(15, None)]) == ["E1"]
    assert lines(["DS"], ["D6"], [(3, "D5"), (5, None)]) == ["D5", "D5"]
    assert lines(["H", "|"], ["H", "I"], [(15, None)]) == ["I"]
    assert pn.line_names("STORM SEWER PROFILE - LINE G1, G2, G2.1, G3") == ["G1", "G2", "G2.1", "G3"]


def profile(line, pipes, x=3, top=10):
    """Texts of a storm profile: its stations 20 ft to the inch, its pipes, its structures."""
    out, at = [(x + i * 2.5 - .25, top, 8, f"{i // 2}+{i % 2 * 50:02d}") for i in range(7)], 0
    for i, (ft, size, mat) in enumerate(pipes, 1):
        cx = x + (at + ft / 2) / 20 - .8
        out += [(cx + .3, top - 5 + i % 2, 9, f"{line}-P{i}"), (cx, top - 4.8 + i % 2, 9, f"{ft} LF OF {size}\" {mat}"), (cx + .3, top - 4.6 + i % 2, 9, "@ 1.00%")]
        at += ft
        out.append((x + at / 20 - .5, top - 7 + i % 2, 9, f"LINE {line} STA:{at // 100}+{at % 100:02d}.00"))
    return out


@pytest.mark.parametrize("picture", [False, True])
def test_a_whole_profile_as_text_and_as_a_picture(tmp_path, picture):
    f = make_pdf(tmp_path / "p.pdf", [{"w": 36, "h": 24, "texts": profile("G2", [(80, 12, "HDPE"), (127, 18, "RCP")])}])
    if picture:
        if not ocr.available():
            pytest.skip("Tesseract isn't installed")
        import pypdfium2 as pdfium
        doc = pdfium.PdfDocument(str(f))
        img = doc[0].render(scale=200 / 72).to_pil().convert("RGB")
        doc.close()
        f = tmp_path / "scan.pdf"
        img.save(f, resolution=200)
    got = pn.read_pdf(f, 1, "STORM SEWER PROFILE - LINE G2", [])
    assert got["how"] == ("picture" if picture else "text")
    assert [(str(n["ft"]), n["size"], n["material"], n["line"], n["pipe"], n["sure"]) for n in got["notes"]] == [("80", 12, "HDPE", "G2", "1", True), ("127", 18, "RCP", "G2", "2", True)]
    assert pn.settle([{**got, "no": "86"}])["G2"]["ok"] is True
