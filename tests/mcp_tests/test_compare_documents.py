"""compare_documents (doc_compare.py, 2026-12-23): what changed between two revisions of a long
document. Personal installs only.

Everything here is made up on the spot in tmp_path (small PDFs written by make_pdf), so nothing
touches David's files, index or Documents folder.
"""
import asyncio
import json
import re
import sys
import textwrap
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import doc_compare as dc  # noqa: E402


# ── making documents ─────────────────────────────────────────────────────────
def make_pdf(path, pages):
    """A plain text PDF: pages = [[line, ...], ...]. An empty list makes a page with only a drawn box."""
    objs = []

    def obj(b):
        objs.append(b)
        return len(objs)
    obj(b"")
    obj(b"")
    font = obj(b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>")
    kids = []
    for lines in pages:
        extra = b""
        if isinstance(lines, dict):                    # {"lines": [...], "ops": drawing commands}
            lines, extra = lines["lines"], lines["ops"]
        if lines:
            s = b"BT /F1 9 Tf 11 TL 50 770 Td\n"
            for x in lines:
                s += b"(" + re.sub(rb"([\\()])", rb"\\\1", x.encode("cp1252", "replace")) + b") Tj T*\n"
            s += b"ET"
        else:
            s = b"100 100 300 300 re f"
        s += b"\n" + extra
        c = obj(b"<</Length %d>>stream\n%s\nendstream" % (len(s), s))
        kids.append(obj(b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents %d 0 R/Resources<</Font<</F1 %d 0 R>>>>>>" % (c, font)))
    objs[0] = b"<</Type/Catalog/Pages 2 0 R>>"
    objs[1] = b"<</Type/Pages/Count %d/Kids[%s]>>" % (len(kids), b" ".join(b"%d 0 R" % k for k in kids))
    out, at = bytearray(b"%PDF-1.4\n"), []
    for i, o in enumerate(objs, 1):
        at.append(len(out))
        out += b"%d 0 obj" % i + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % a for a in at)
    out += b"trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF" % (len(objs) + 1, x)
    Path(path).write_bytes(bytes(out))
    return Path(path)


def layout(spec, width=88, per_page=48, stamp="26010.00"):
    """spec = [(number, title, [clause, ...])] -> pages with running headers, wrapped at width."""
    pages = []
    for num, title, clauses in spec:
        body = [w for c in clauses for w in textwrap.wrap(c, width, break_on_hyphens=False)] + ["END OF SECTION"]
        for n in range(0, len(body), per_page):
            pages.append([title, f"SECTION {num}", f"{num} - {n // per_page + 1} {stamp}"] + body[n:n + per_page])
    return pages


ROOF = [
    "PART 1 GENERAL",
    "1.1 SECTION INCLUDES",
    "A. Modified bitumen roofing over rigid insulation, including base sheet, cap sheet and flashings at all walls and curbs.",
    "B. Substitutions are permitted when submitted ten days before bid opening. The Architect shall approve each one in writing.",
    "1.2 WARRANTY",
    "A. Provide a 20 year no dollar limit warranty signed by the manufacturer.",
    "B. The contractor shall repair leaks within 24 hours of notice at no cost to the Owner during the warranty period.",
    "PART 2 PRODUCTS",
    "2.1 MATERIALS",
    "A. Cover board: 1/2 inch thick high density gypsum, ASTM C1177, fully adhered to the insulation in low rise foam adhesive.",
    "B. Fasteners: No. 12 corrosion resistant screws with 3 inch plates.",
    "1. Pull out resistance not less than 300 lbs per fastener in the existing deck.",
    "2. Factory Mutual approved for 1-90 wind uplift.",
]
SEAL = [
    "PART 1 GENERAL",
    "1.1 SUMMARY",
    "A. Joint sealers at windows, doors, control joints and penetrations through exterior walls.",
    "B. Colors as selected by the Architect from the manufacturer's full range.",
    "PART 2 EXECUTION",
    "2.1 INSTALLATION",
    "A. Clean joints of dust, old sealant and moisture before applying primer. Do not apply sealant below 40 degrees F.",
]
SPEC = [("07 52 16", "MODIFIED BITUMEN MEMBRANE ROOFING", ROOF), ("07 92 00", "JOINT SEALERS", SEAL)]


def edit(clauses, *pairs):
    out = list(clauses)
    for a, b in pairs:
        hit = [i for i, c in enumerate(out) if a in c]
        assert len(hit) == 1, a
        out[hit[0]] = out[hit[0]].replace(a, b)
    return out


def run(tmp_path, old, new, **kw):
    a = make_pdf(tmp_path / "old.pdf", layout(old))
    b = make_pdf(tmp_path / "new.pdf", layout(new, **kw))
    return dc.compare(dc.read_any(a), dc.read_any(b))


def kinds(r):
    return dict(r["counts"])


# ── what must NOT count as a change ──────────────────────────────────────────
def test_same_file_has_no_changes(tmp_path):
    r = run(tmp_path, SPEC, SPEC)
    assert r["changes"] == [] and r["adds_up"] and r["same"] > 20
    assert "NO WORDING CHANGES" in dc.render(r)


@pytest.mark.parametrize("width,per_page", [(60, 48), (100, 9), (47, 20)])
def test_new_line_breaks_pages_and_headers_are_not_changes(tmp_path, width, per_page):
    r = run(tmp_path, SPEC, SPEC, width=width, per_page=per_page, stamp="26010.01")
    assert r["changes"] == [], [dc._line(c) for c in r["changes"]]
    assert r["adds_up"]


def test_curly_quotes_and_spacing_are_not_changes():
    assert dc.key("the manufacturer's  “full” range – 1/2 inch") == dc.key("the manufacturer’s \"full\" range - ½ inch")
    assert dc.key("fire- rated") == dc.key("fire-rated")


@pytest.mark.parametrize("a,b", [("1 1/2 inch", "11/2 inch"), ("$500", "$5,00"), ("Do not cut.", "Do cut."), ("3.5", "35"),
                                 ("5/8 inch", "1/2 inch"), ("2 x 4", "2 x 6"), ("shall", "should"), ("R-20", "R-30")])
def test_real_differences_are_never_treated_as_the_same(a, b):
    assert dc.key(a) != dc.key(b) and dc.soft_key(a) != dc.soft_key(b)


def test_text_that_repeats_near_page_edges_is_not_taken_for_a_footer(tmp_path):
    """The last line of a paragraph ("directs on site.") often lands at the foot of a page."""
    cl = ["PART 1 GENERAL"] + [f"{n + 1}. Store the {w} delivered under this contract where the Owner directs\non site." for n, w in
                               enumerate("anchors bolts curbs decks edges flashings gaskets hangers joists lintels nailers panels".split() * 9)]
    lines = [x for c in cl for x in c.split("\n")]
    pages = [["ROOFING", "SECTION 07 52 16", f"07 52 16 - {n // 10 + 1}"] + lines[n:n + 10] for n in range(0, len(lines), 10)]
    d = dc.read_any(make_pdf(tmp_path / "x.pdf", pages))
    assert sum("on site." in x[0] for x in d.lines) == 108
    assert not any("on site" in t for t, _n in d.furniture)


def test_number_at_the_start_of_a_wrapped_line_is_not_a_list_number():
    s = dc.Section("01 33 00")
    s.lines = [("A. Submit as required by Section 01 60", 1, ""), ("00. Allow time for review.", 1, ""),
               ("B. Complete repairs within", 1, ""), ("30. The Owner decides.", 1, ""), ("1. First item.", 1, ""), ("2. Second item.", 1, "")]
    assert [(u.label, u.text) for u in dc.units(s)] == [
        ("A.", "Submit as required by Section 01 60 00."), ("", "Allow time for review."), ("B.", "Complete repairs within 30."),
        ("", "The Owner decides."), ("1.", "First item."), ("2.", "Second item.")]


def test_contents_page_numbers_do_not_count_but_prices_do(tmp_path):
    names = ["Summary", "Bonds", "Insurance", "Payments", "Closeout", "Roofing"]

    def pdf(name, step, price):
        toc = [f"{n} {'.' * 20} {i * step + 3}" for i, n in enumerate(names)]
        return dc.read_any(make_pdf(tmp_path / name, [["CONTENTS"] + toc, [f"Unit price for decking {'.' * 20} {price}", "Per square foot."]]))
    a, b, c = pdf("a.pdf", 4, 12), pdf("b.pdf", 5, 12), pdf("c.pdf", 4, 14)
    assert dc.compare(a, b)["changes"] == [] and "contents list" in a.notes[0]
    assert kinds(dc.compare(a, c)) == {"changed": 1}


def test_two_unrelated_files_are_pointed_out(tmp_path):
    r = run(tmp_path, SPEC, [("26 05 00", "ELECTRICAL", ["A. Conductors shall be copper with insulation rated for wet places."])])
    assert "two revisions of the same document" in dc.render(r)
    assert "two revisions of the same document" not in dc.render(run(tmp_path, SPEC, SPEC))


# ── what must be found ───────────────────────────────────────────────────────
@pytest.mark.parametrize("a,b,flag", [
    ("The contractor shall repair", "The contractor should repair", "obligation"),
    ("Substitutions are permitted", "Substitutions are not permitted", "obligation"),
    ("1/2 inch thick", "5/8 inch thick", "number"),
    ("20 year", "10 year", "number"),
    ("ASTM C1177", "ASTM C1278", "number"),
    ("300 lbs", "3000 lbs", "number"),
])
def test_one_small_edit_is_found_and_nothing_else(tmp_path, a, b, flag):
    r = run(tmp_path, SPEC, [(SPEC[0][0], SPEC[0][1], edit(ROOF, (a, b))), SPEC[1]], width=71, per_page=21)
    assert kinds(r) == {"changed": 1} and r["adds_up"]
    c = r["changes"][0]
    assert c["id"] == "07 52 16" and flag in c["flags"] and a.split()[-1] in c["old"] and b.split()[-1] in c["new"]
    assert c["old_page"] and c["new_page"]
    assert "[-" in dc._line(c) or "{+" in dc._line(c)


def test_added_removed_and_moved_sentences(tmp_path):
    new = edit(ROOF, (" The Architect shall approve each one in writing.", ""))
    new.insert(6, "C. Submit the signed warranty before final payment is released.")
    moved = "2. Factory Mutual approved for 1-90 wind uplift."
    new.remove(moved)
    new.insert(9, "C. Factory Mutual approved for 1-90 wind uplift.")
    r = run(tmp_path, SPEC, [(SPEC[0][0], SPEC[0][1], new), SPEC[1]])
    assert kinds(r) == {"removed": 1, "added": 1, "moved": 1} and r["adds_up"]
    by = {c["kind"]: c for c in r["changes"]}
    assert by["removed"]["old"] == "The Architect shall approve each one in writing."
    assert by["added"]["new"].startswith("Submit the signed warranty")
    assert by["moved"]["old_where"] != by["moved"]["new_where"]


def test_whole_sections_added_and_removed(tmp_path):
    extra = ("08 62 00", "UNIT SKYLIGHTS", ["PART 1 GENERAL", "1.1 SUMMARY", "A. Provide four domed skylights with aluminum curbs."])
    r = run(tmp_path, SPEC, [SPEC[0], extra])
    assert r["sections_added"] == ["08 62 00 UNIT SKYLIGHTS"] and r["sections_removed"] == ["07 92 00 JOINT SEALERS"]
    assert r["adds_up"] and set(kinds(r)) == {"added", "removed"}


def test_section_in_another_place_or_with_a_new_number(tmp_path):
    r = run(tmp_path, SPEC, [SPEC[1], SPEC[0]])
    assert r["changes"] == []
    r = run(tmp_path, SPEC, [SPEC[0], ("07 92 13", "JOINT SEALERS", SEAL)])
    assert r["changes"] == [] and r["sections_renamed"] == [["07 92 00 JOINT SEALERS", "07 92 13 JOINT SEALERS"]]


def test_paragraph_that_only_got_a_new_letter(tmp_path):
    new = list(ROOF)
    new.insert(2, "A. Removal of the existing gravel surfaced roof down to the deck.")
    new = edit(new, ("A. Modified bitumen", "B. Modified bitumen"), ("B. Substitutions", "C. Substitutions"))
    r = run(tmp_path, SPEC, [(SPEC[0][0], SPEC[0][1], new), SPEC[1]])
    assert kinds(r) == {"added": 1}
    assert len(r["renumbered"]) == 2


def test_capitals_and_punctuation_only_is_minor(tmp_path):
    r = run(tmp_path, SPEC, [(SPEC[0][0], SPEC[0][1], edit(ROOF, ("to the Owner during", "to the owner, during"))), SPEC[1]])
    assert kinds(r) == {"minor": 1}


def test_contract_articles_and_plain_text(tmp_path):
    t = ("ARTICLE 1 THE WORK\nContractor shall furnish all labor.\n\nARTICLE 2 PAYMENT\nLiquidated damages are $500 per day.\n"
         "Retainage is 5 percent.\n")
    (tmp_path / "a.txt").write_text(t, encoding="utf-8")
    (tmp_path / "b.txt").write_text(t.replace("$500", "$5,000"), encoding="utf-8")
    r = dc.compare(dc.read_any(tmp_path / "a.txt"), dc.read_any(tmp_path / "b.txt"))
    assert r["cut_by"] == "word" and kinds(r) == {"changed": 1}
    assert r["changes"][0]["section"] == "Article 2 PAYMENT" and "money" in r["changes"][0]["flags"]


# ── Word ─────────────────────────────────────────────────────────────────────
def _docx(path, spec, table=(("Item", "Qty"), ("Skylights", "4"))):
    from docx import Document
    d = Document()
    for num, title, clauses in spec:
        d.add_heading(f"SECTION {num} {title}", 1)
        for c in clauses:
            d.add_paragraph(c)
    if table:
        t = d.add_table(rows=len(table), cols=len(table[0]))
        for r, row in enumerate(table):
            for c, v in enumerate(row):
                t.cell(r, c).text = v
        d.add_paragraph("After the table.")
    d.save(path)
    return path


def test_word_tables_are_compared_in_place(tmp_path):
    a = _docx(tmp_path / "a.docx", SPEC)
    b = _docx(tmp_path / "b.docx", SPEC, (("Item", "Qty"), ("Skylights", "6")))
    da = dc.read_any(a)
    assert [x[0] for x in da.lines][-3:] == ["Item | Qty", "Skylights | 4", "After the table."]
    r = dc.compare(da, dc.read_any(b))
    assert kinds(r) == {"changed": 1} and r["changes"][0]["new"] == "Skylights | 6"


def test_word_against_pdf_of_the_same_spec(tmp_path):
    a = _docx(tmp_path / "a.docx", SPEC, table=())
    b = make_pdf(tmp_path / "b.pdf", layout([(n, t, c) for n, t, c in SPEC], width=64))
    r = dc.compare(dc.read_any(a), dc.read_any(b))
    left = [c for c in r["changes"] if "END OF SECTION" not in (c.get("new") or "")]
    assert left == [], [dc._line(c) for c in left]


def test_word_tracked_changes_read_as_accepted(tmp_path):
    from docx import Document
    from docx.oxml import parse_xml
    ns = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    d = Document()
    p = d.add_paragraph("Damages are ")
    p._p.append(parse_xml(f'<w:del {ns} w:id="1" w:author="x"><w:r><w:delText>$500</w:delText></w:r></w:del>'))
    p._p.append(parse_xml(f'<w:ins {ns} w:id="2" w:author="x"><w:r><w:t>$900</w:t></w:r></w:ins>'))
    d.save(tmp_path / "t.docx")
    doc = dc.read_any(tmp_path / "t.docx")
    assert doc.lines[0][0] == "Damages are $900" and "tracked changes" in doc.notes[0]


# ── honest about what it could not read ──────────────────────────────────────
def test_page_without_text_is_named_not_ignored(tmp_path):
    a = make_pdf(tmp_path / "a.pdf", layout(SPEC) + [[]])
    b = make_pdf(tmp_path / "b.pdf", layout(SPEC))
    r = dc.compare(dc.read_any(a, ocr=False), dc.read_any(b, ocr=False))
    assert r["old"]["unread"] == [3]
    assert "NOT compared" in dc.render(r) and "NOT compared" in dc.report_html(r, "today")


def test_scanned_page_is_read_with_ocr(tmp_path):
    if not dc._tesseract():
        pytest.skip("Tesseract is not installed")
    from PIL import Image, ImageDraw, ImageFont
    pages = []
    for amount in ("500", "900"):
        im = Image.new("L", (1700, 2200), 255)
        f = ImageFont.truetype("arial.ttf", 40)
        for i, s in enumerate(["The contractor shall pay liquidated damages", f"of ${amount} for every day the work is late."]):
            ImageDraw.Draw(im).text((150, 200 + 70 * i), s, font=f, fill=0)
        im.save(tmp_path / f"{amount}.pdf", resolution=200)
        pages.append(dc.read_any(tmp_path / f"{amount}.pdf"))
    assert pages[0].ocr == [1] and not pages[0].unread
    r = dc.compare(*pages)
    assert kinds(r) == {"changed": 1} and "money" in r["changes"][0]["flags"]
    assert "OCR" in dc.render(r)


def test_wrong_files_get_a_plain_message(tmp_path):
    for name, data, say in (("x.pdf", b"not a pdf", "could not be opened"), ("x.doc", b"x", "save it as .docx"),
                            ("x.xlsx", b"x", "only PDF, Word"), ("x.txt", b"a\0b", "not a text file")):
        (tmp_path / name).write_bytes(data)
        with pytest.raises(dc.CompareError, match=say):
            dc.read_any(tmp_path / name)


def test_a_count_that_does_not_add_up_is_said(tmp_path):
    r = run(tmp_path, SPEC, SPEC)
    r["adds_up"] = False
    assert "does not add up" in dc.render(r) and "accounted for" not in dc.render(r)


# ── showing it ───────────────────────────────────────────────────────────────
@pytest.fixture
def many(tmp_path):
    new = [re.sub(r"\b(the|of|and)\b", r"\1 new", c) if c[1:2] == "." and c[0].isalpha() else c for c in ROOF]
    return run(tmp_path, SPEC, [(SPEC[0][0], SPEC[0][1], new), (SPEC[1][0], SPEC[1][1], edit(SEAL, ("40 degrees", "50 degrees")))])


def test_never_cuts_off_silently(many):
    total = len(many["changes"])
    assert total >= 5
    t = dc.render(many, max_changes=2)
    assert f"{total - 2} more not shown" in t and "start=3" in t
    seen, start = [], 1
    while start <= total:
        seen += re.findall(r"^#(\d+) ", dc.render(many, start=start, max_changes=2), re.M)
        start += 2
    assert seen == [str(i) for i in range(1, total + 1)]


def test_filter_by_section_and_kind(many):
    t = dc.render(many, section="07 92")
    assert re.findall(r"^#\d+ \w+  (\S+ \S+ \S+)", t, re.M) == ["07 92 00"]
    assert dc.render(many, section="sealers").count("\n#") == 1
    assert dc.render(many, kind="removed").count("\n#") == 0


def test_report_escapes_and_marks(tmp_path):
    r = run(tmp_path, SPEC, [(SPEC[0][0], SPEC[0][1], edit(ROOF, ("3 inch plates", "<script>4</script> inch plates"))), SPEC[1]])
    h = dc.report_html(r, "today")
    assert "<script>" not in h and "<del>" in h and "<ins>" in h


# ── the tool ─────────────────────────────────────────────────────────────────
@pytest.fixture
def hooks(tmp_path, monkeypatch):
    docs = tmp_path / "docs"
    docs.mkdir()

    def resolve(p):
        q = Path(p).resolve()
        return (q, None) if docs.resolve() in q.parents else (None, "Access denied: not in a tracked folder.")
    h = SimpleNamespace(resolve_read=resolve, state_dir=str(tmp_path / "state"), report_dir=str(tmp_path / "reports"),
                        python_exe=sys.executable, server_mode=lambda: False, docs=docs, learned=[])
    h.record_learning = lambda title, content, tags: h.learned.append((title, content, tags)) or "✅ Learning recorded"
    monkeypatch.setattr(dc, "_H", h)
    monkeypatch.setattr(dc, "_jobs", {})
    return h


def _two(hooks):
    a = make_pdf(hooks.docs / "Spec rev A.pdf", layout(SPEC))
    b = make_pdf(hooks.docs / "Spec rev B.pdf", layout([(SPEC[0][0], SPEC[0][1], edit(ROOF, ("20 year", "10 year"))), SPEC[1]]))
    return str(a), str(b)


def test_tool_runs_reports_and_reuses_the_result(hooks, monkeypatch):
    a, b = _two(hooks)
    t = asyncio.run(dc.compare_documents(a, b))
    assert "1 changed, 0 added" in t and "[-20-] {+10+}" in t.replace("  ", " ")
    rep = Path(re.search(r"marked: (.+)$", t, re.M)[1])
    assert rep.is_file() and rep.parent == Path(hooks.report_dir) and "10" in rep.read_text(encoding="utf-8")
    monkeypatch.setattr(dc.subprocess, "Popen", lambda *a, **k: pytest.fail("compared again"))
    rep.unlink()
    assert dc.compare_impl(a, b, section="07 52") and rep.is_file()


def test_changed_file_is_compared_again(hooks):
    a, b = _two(hooks)
    assert "1 changed" in dc.compare_impl(a, b)
    make_pdf(b, layout(SPEC, per_page=30))
    assert "NO WORDING CHANGES" in dc.compare_impl(a, b)


def test_still_working_then_the_result(hooks):
    a, b = _two(hooks)
    t = dc.compare_impl(a, b, wait=0)
    assert t.startswith("STILL WORKING") and len(dc._jobs) == 1
    proc = list(dc._jobs.values())[0]
    t = dc.compare_impl(a, b)
    assert "1 changed" in t and proc.poll() == 0


def test_paths_outside_tracked_folders_are_refused(hooks, tmp_path):
    a, _ = _two(hooks)
    out = make_pdf(tmp_path / "secret.pdf", layout(SPEC))
    assert "Access denied" in dc.compare_impl(a, str(out)) and "Access denied" in dc.compare_impl(str(out), a)
    assert not (tmp_path / "state").exists()


def test_failures_are_plain_and_can_be_retried(hooks):
    a, b = _two(hooks)
    Path(b).write_bytes(b"broken")
    assert "could not be opened as a PDF" in dc.compare_impl(a, b)
    assert "File not found" in dc.compare_impl(a, str(hooks.docs / "none.pdf"))
    assert "kind must be" in dc.compare_impl(a, a, kind="nonsense")
    assert not dc._jobs


# ── only revisions of the same document ──────────────────────────────────────
def test_two_different_documents_are_refused(hooks):
    a, _ = _two(hooks)
    other = make_pdf(hooks.docs / "Lease.pdf", layout([("26 05 00", "ELECTRICAL", [
        "A. Conductors shall be copper with insulation rated for wet places at all times.",
        "B. The tenant shall pay rent on the first day of every month without being asked."])]))
    t = dc.compare_impl(a, str(other))
    assert "not two revisions of the same document" in t and "#1" not in t
    add = make_pdf(hooks.docs / "Addendum 1.pdf", [["ADDENDUM NO. 1", "Section 07 52 16, Paragraph 1.2.A: Delete the warranty paragraph."]])
    assert "Give it as addenda" in dc.compare_impl(a, str(add))


def test_a_heavily_changed_revision_is_still_compared(tmp_path):
    new = [re.sub(r"\b(the|of|and)\b", r"\1 new", c) for c in ROOF]
    r = run(tmp_path, SPEC, [(SPEC[0][0], SPEC[0][1], new), SPEC[1]])
    assert dc.is_revision(r)


# ── summary and learning ─────────────────────────────────────────────────────
def test_summary_puts_money_and_shall_first(tmp_path):
    new = edit(ROOF, ("shall repair", "should repair"), ("within 24 hours", "within 72 hours"), ("including base sheet", "with base sheet"))
    s = dc.summary(run(tmp_path, SPEC, [(SPEC[0][0], SPEC[0][1], new), SPEC[1]]))
    assert s["text"] == "2 sentences changed, in 1 section."
    assert "[shall -> should]" in s["points"][0] and "[24 -> 72]" in s["points"][0] and "para 1.2.B" in s["points"][0]
    assert "[including -> with]" in s["points"][1]


def test_asks_before_learning_and_saves_once(hooks):
    a, b = _two(hooks)
    t = dc.compare_impl(a, b)
    assert "ASK THE USER" in t and "learn=True" in t and hooks.learned == []
    assert "✅" in dc.compare_impl(a, b, learn=True)
    title, content, tags = hooks.learned[0]
    assert title == "What changed: Spec rev A.pdf to Spec rev B.pdf" and "[20 -> 10]" in content and "out of date" in content
    assert "already saved" in dc.compare_impl(a, b, learn=True) and len(hooks.learned) == 1
    t = dc.compare_impl(a, b)
    assert "ASK THE USER" not in t and "were saved" in t


# ── addenda ──────────────────────────────────────────────────────────────────
ADD = ["ADDENDUM NO. 1", "The bid opening is extended to January 20, 2027 at 2:00 pm.",
       "1. Section 07 52 16, Paragraph 1.2.A: Delete “20 year” and insert “10 year”.",
       "2. Section 07 52 16, Paragraph 2.1.A: Change the cover board from 1/2 inch to 5/8 inch.",
       "3. Section 07 92 00, Paragraph 1.1.B: Delete “full range”.",
       "4. Section 07 92 00, Paragraph 2.1.A: Replace “45 degrees” with “50 degrees”.",
       "5. Section 08 44 00, Paragraph 1.1.A: Add “Provide storefront.”",
       "6. Section 07 52 16, Paragraph 2.1.B: Add the following: “Provide stainless steel plates at the perimeter.”",
       "7. Section 07 52 16, Paragraph 1.1.B: Revise the substitution requirements."]


def _addendum(hooks, lines=ADD, name="Addendum 1.pdf"):
    return str(make_pdf(hooks.docs / name, [lines]))


def _status(t):
    r = json.loads(next(Path(t).rglob("result.json")).read_text(encoding="utf-8"))
    return {x["text"][:1] if x["text"][:1].isdigit() else (x["section"], x["para"]): x for x in r["addenda"]["items"]}, r


def test_addendum_against_the_new_revision(hooks):
    new = edit(ROOF, ("20 year", "10 year"), ("with 3 inch plates.", "with 3 inch plates. Provide stainless steel plates at the perimeter."),
               ("300 lbs", "400 lbs"))
    a = str(make_pdf(hooks.docs / "A.pdf", layout(SPEC)))
    b = str(make_pdf(hooks.docs / "B.pdf", layout([(SPEC[0][0], SPEC[0][1], new), SPEC[1]])))
    t = dc.compare_impl(a, b, _addendum(hooks))
    got, r = _status(hooks.state_dir)
    want = {("07 52 16", "1.2.A"): "done", ("07 52 16", "2.1.A"): "not_done", ("07 92 00", "1.1.B"): "not_done",
            ("07 92 00", "2.1.A"): "problem", ("08 44 00", "1.1.A"): "problem", ("07 52 16", "2.1.B"): "done",
            ("07 52 16", "1.1.B"): "check"}
    assert {k: v["status"] for k, v in got.items() if k in want} == want
    assert "no Section 08 44 00" in got["08 44 00", "1.1.A"]["why"]
    assert "not in the old document" in got["07 92 00", "2.1.A"]["why"]
    assert [x["status"] for x in r["addenda"]["items"]].count("notice") == 1
    extra = [c for c in r["changes"] if c["n"] in r["addenda"]["uncovered"]]
    assert [("400" in c["new"]) for c in extra] == [True]
    assert "ADDENDUM CHECK" in t and "NOT CARRIED OUT" in t and "no addendum mentions" in t


def test_addendum_without_a_new_revision(hooks):
    a = str(make_pdf(hooks.docs / "A.pdf", layout(SPEC)))
    t = dc.compare_impl(a, "", _addendum(hooks))
    got, r = _status(hooks.state_dir)
    assert got["07 52 16", "1.2.A"]["status"] == "ready" and got["07 92 00", "2.1.A"]["status"] == "problem"
    assert "NEW: not given" in t and Path(r["report"]).is_file()
    assert "Please give new_file" in dc.compare_impl(a)


def test_later_addendum_wins(hooks):
    a = str(make_pdf(hooks.docs / "A.pdf", layout(SPEC)))
    b = str(make_pdf(hooks.docs / "B.pdf", layout([(SPEC[0][0], SPEC[0][1], edit(ROOF, ("20 year", "15 year"))), SPEC[1]])))
    one = _addendum(hooks, ["ADDENDUM NO. 1", "1. Section 07 52 16, Paragraph 1.2.A: Replace “20 year” with “10 year”."])
    two = _addendum(hooks, ["ADDENDUM NO. 2", "1. Section 07 52 16, Paragraph 1.2.A: Replace “20 year” with “15 year”."], "Addendum 2.pdf")
    dc.compare_impl(a, b, one + ";" + two)
    r = json.loads(next(Path(hooks.state_dir).rglob("result.json")).read_text(encoding="utf-8"))
    assert [x["status"] for x in r["addenda"]["items"]] == ["replaced", "done"] and r["addenda"]["uncovered"] == []


def test_inch_marks_do_not_break_quotes():
    import doc_compare_addenda as ad
    assert ad._texts('Change "1/2" thick board" to "5/8" thick board".') == ("change", '1/2" thick board', '5/8" thick board')
    assert ad._texts('Paragraph 2.1: Insert "5/8 inch" in lieu of "1/2 inch".') == ("change", "1/2 inch", "5/8 inch")
    assert ad._texts("Delete Section 07 92 00 in its entirety.")[0] == "delete"


# ── tables and pictures ──────────────────────────────────────────────────────
def table_page(rows, above=("PART 3 SCHEDULE", "Fastener spacing schedule")):
    """Ruled table drawn like a real spec's, with text in the cells."""
    ops, x0, y0, w, h = [], 60, 640, 150, 20
    for r in range(len(rows) + 1):
        ops.append(b"%d %d m %d %d l S" % (x0, y0 - r * h, x0 + w * len(rows[0]), y0 - r * h))
    for c in range(len(rows[0]) + 1):
        ops.append(b"%d %d m %d %d l S" % (x0 + c * w, y0, x0 + c * w, y0 - h * len(rows)))
    for r, row in enumerate(rows):
        for c, v in enumerate(row):
            ops.append(b"BT /F1 9 Tf %d %d Td (%s) Tj ET" % (x0 + c * w + 4, y0 - r * h - 14, v.encode()))
    return {"lines": ["ROOFING", "SECTION 07 52 16", "07 52 16 - 9"] + [""] * 4 + list(above), "ops": b"\n".join(ops)}


TABLE = [["Zone", "Spacing", "Fasteners"], ["Field", "12 inches", "No. 12"], ["Perimeter", "8 inches", "No. 12"], ["Corners", "6 inches", "No. 14"]]


def test_table_cells_are_compared_by_row_and_column(tmp_path):
    new = [list(r) for r in TABLE]
    new[3][1] = "4 inches"
    new.append(["Curbs", "4 inches", "No. 14"])
    a = make_pdf(tmp_path / "a.pdf", layout(SPEC) + [table_page(TABLE)])
    b = make_pdf(tmp_path / "b.pdf", layout(SPEC) + [table_page(new)])
    r = dc.full_compare(a, b, [], tmp_path)
    t = [t for t in r["tables"] if t["status"] != "same"]
    assert len(t) == 1 and t[0]["title"] == "Fastener spacing schedule"
    assert t[0]["cells"] == [{"row": "Corners", "col": "Spacing", "old": "6 inches", "new": "4 inches"}]
    assert t[0]["rows_added"] == [["Curbs", "4 inches", "No. 14"]]
    assert set(kinds(r)) <= {"table_text"}, kinds(r)                 # not listed twice
    assert "Corners / Spacing: 6 inches -> 4 inches" in dc.render(r)
    assert "4 inches" in dc.report_html(r, "today")


def test_word_table_change_names_the_cell(tmp_path):
    a, b = _docx(tmp_path / "a.docx", SPEC), _docx(tmp_path / "b.docx", SPEC, (("Item", "Qty"), ("Skylights", "6")))
    r = dc.full_compare(a, b, [], tmp_path)
    assert r["tables"][0]["cells"] == [{"row": "Skylights", "col": "Qty", "old": "4", "new": "6"}] and kinds(r) == {"table_text": 1}


def photo(kind, x=0):
    """An inline picture, 60 x 60 grey, 200 pt wide on the page."""
    import numpy as np
    g = np.full((60, 60), 230, dtype="uint8")
    yy, xx = np.mgrid[:60, :60]
    if kind == "roof":
        g[(yy > 30) & (abs(xx - 30) < yy - 20)] = 60
        g[40:50, 25 + x:32 + x] = 200
    else:
        g[(yy - 30) ** 2 + (xx - 30) ** 2 < 300] = 20
    return b"q 200 0 0 200 100 300 cm BI /W 60 /H 60 /BPC 8 /CS /G /F /AHx ID " + g.tobytes().hex().encode() + b"> EI Q"


def test_pictures_same_changed_and_new(tmp_path):
    head = ["ROOFING", "SECTION 07 52 16", "07 52 16 - 9", "Existing roof photo for reference only."]

    def pdf(name, *ops):
        return make_pdf(tmp_path / name, layout(SPEC) + [{"lines": head, "ops": o} for o in ops])
    a = pdf("a.pdf", photo("roof"))
    assert dc.full_compare(a, pdf("b.pdf", photo("roof")), [], tmp_path)["pictures"] == []
    r = dc.full_compare(a, pdf("c.pdf", photo("roof", 8), photo("tank")), [], tmp_path)
    assert [(p["status"], p["new_page"]) for p in r["pictures"]] == [("changed", 3), ("added", 4)]
    assert Path(r["pictures"][0]["file"]).is_file() and 0 < r["pictures"][0]["share"] < 20
    assert "data:image/jpeg" in dc.report_html(r, "today") and "Picture 1" in dc.render(r)


def test_drawing_page_is_compared_as_a_picture(tmp_path):
    def drawing(gap):
        ops = [b"%d 200 m %d %d l S" % (80 + i * 3, 80 + i * 3, 400 + (i % 7) * 20) for i in range(140)]
        return {"lines": ["DETAIL 3 ROOF EDGE"], "ops": b"\n".join(ops) + b"\n%d 500 60 40 re f" % (200 + gap)}
    a = make_pdf(tmp_path / "a.pdf", layout(SPEC) + [drawing(0)])
    assert dc.full_compare(a, make_pdf(tmp_path / "b.pdf", layout(SPEC) + [drawing(0)]), [], tmp_path)["pictures"] == []
    r = dc.full_compare(a, make_pdf(tmp_path / "c.pdf", layout(SPEC) + [drawing(90)]), [], tmp_path)
    assert [(p["kind"], p["status"]) for p in r["pictures"]] == [("drawing", "changed")] and r["changes"] == []


def test_the_tool_returns_the_side_by_side_picture(hooks):
    head = ["ROOFING", "SECTION 07 52 16", "07 52 16 - 9", "Existing roof photo for reference only."]
    a = str(make_pdf(hooks.docs / "a.pdf", layout(SPEC) + [{"lines": head, "ops": photo("roof")}]))
    b = str(make_pdf(hooks.docs / "b.pdf", layout(SPEC) + [{"lines": head, "ops": photo("roof", 8)}]))
    out = asyncio.run(dc.compare_documents(a, b, picture=1))
    assert "CHANGED" in out[0] and out[1].to_image_content().mimeType.startswith("image/")
    assert "no changed picture 5" in dc.compare_impl(a, b, picture=5)


def test_off_in_server_mode(hooks):
    hooks.server_mode = lambda: True
    a, b = _two(hooks)
    assert "personal installs only" in dc.compare_impl(a, b)


def test_hidden_registered_listed_and_shipped():
    src = (ROOT / "ai_prowler_mcp.py").read_text(encoding="utf-8")
    block = src[src.index("_TIER_A_SUPPRESSED"):]
    block = block[:block.index("})")]
    assert '"compare_documents"' in block
    assert "import doc_compare" in src and src.index("import doc_compare") > src.index("_TIER_A_SUPPRESSED")
    import mcp_tool_catalog
    assert "'compare_documents'" in Path(mcp_tool_catalog.__file__).read_text(encoding="utf-8")
    assert '"doc_compare.py"' in (ROOT / "scripts" / "release.py").read_text(encoding="utf-8")
    iss, rel = (ROOT / "AI-Prowler-Setup.iss").read_text(encoding="utf-8-sig", errors="replace"), (ROOT / "scripts" / "release.py").read_text(encoding="utf-8")
    for name in ("doc_compare_addenda.py", "doc_compare_media.py"):
        assert f'Source: "{name}"' in iss and f'"{name}"' in rel
    assert 'Source: "doc_compare.py"' in (ROOT / "AI-Prowler-Setup.iss").read_text(encoding="utf-8-sig", errors="replace")


def test_wired_into_ai_prowler_for_personal_installs_only(mcp_module):
    mcp_mod = mcp_module
    from mcp_tool_catalog import PERSONAL, TOOL_CATALOG
    assert "compare_documents" in mcp_mod._TIER_A_SUPPRESSED
    assert TOOL_CATALOG["compare_documents"].modes == PERSONAL
    seen = []
    old = dc._H
    h = mcp_mod._doc_compare_hooks()
    try:
        assert dc.register(SimpleNamespace(tool=lambda *a, **k: (lambda fn: seen.append(fn.__name__) or fn)), h) == 1
    finally:
        dc.set_hooks(old)
    assert seen == list(dc.TOOL_NAMES) == ["compare_documents"]
    assert h.server_mode() == bool(mcp_mod._IS_SERVER_MODE) and Path(h.python_exe).is_file()
    assert Path(h.report_dir).parts[-2:] == ("AI-Prowler", "Comparisons")
    listed = {t.name for t in mcp_mod.mcp._tool_manager.list_tools()}
    assert ("compare_documents" in listed) == (not mcp_mod._IS_SERVER_MODE)
    from lexi import policy
    assert "compare_documents" in Path(policy._DATA).read_text(encoding="utf-8")


# ── size ─────────────────────────────────────────────────────────────────────
def big_spec(sections=100, clauses=130):
    out = []
    words = ("anchor bracket curb deck edge flashing gasket hanger insulation joist lintel membrane nailer opening panel "
             "roof sealant truss underlayment valve washer").split()
    for s in range(sections):
        cl = ["PART 1 GENERAL"]
        for c in range(clauses):
            w = [words[(s * 7 + c * k + k) % len(words)] for k in range(1, 6)]
            cl.append(f"{c // 8 + 1}.{c % 8 + 1}.{c} The {w[0]} and {w[1]} shall be set {(s + c) % 17 + 1} inches from the {w[2]}. "
                      f"Provide {c * 3 + s} spare {w[3]} units for each {w[4]} and store them where the Owner directs on site.")
        out.append((f"{s // 4 + 1:02d} {s % 4 + 10} 00", f"TRADE WORK {words[s % len(words)].upper()} {words[s // 21].upper()}", cl))
    return out


def test_thousand_pages_every_planted_edit_found(tmp_path):
    old = big_spec()
    new = [(n, t, list(c)) for n, t, c in old]
    truth = 0
    for s in range(0, 100, 5):
        c = new[s][2]
        c[20] = c[20].replace("shall", "should")
        c[50] = re.sub(r"Provide (\d+)", lambda m: f"Provide {int(m[1]) + 1}", c[50])
        truth += 2
    a = make_pdf(tmp_path / "a.pdf", layout(old, per_page=26))
    b = make_pdf(tmp_path / "b.pdf", layout(new, width=80, per_page=26))
    t = time.time()
    da, db = dc.read_any(a), dc.read_any(b)
    r = dc.compare(da, db)
    took = time.time() - t
    assert da.pages >= 1000 and r["adds_up"]
    assert kinds(r) == {"changed": truth}
    assert took < 120, took
    print(f"{da.pages} + {db.pages} pages in {took:.1f} s; {took / (da.pages + db.pages) * 1000:.1f} ms a page")


def test_a_cover_page_wrapped_another_way_is_not_a_change(tmp_path):
    """The first line in capitals is taken as the title; with other line breaks it is another line (2026-12-23)."""
    def cover(x):
        return "SECTION 00 00 10\nPlans for the work at\n" + x + "\nfor the county office, second floor.\nSECTION 01 11 00\nSUMMARY OF WORK\n" \
            "A. The contractor shall remove the old roof down to the deck.\nB. The contractor shall keep the building dry at all times.\n"
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text(cover("COUNTY SERVICE COMPLEX\nROOF REPLACEMENT BUILDING B"), encoding="utf-8")
    b.write_text(cover("COUNTY SERVICE COMPLEX ROOF\nREPLACEMENT BUILDING B"), encoding="utf-8")
    r = dc.compare(dc.read_any(a), dc.read_any(b))
    assert r["changes"] == [] and r["adds_up"]
