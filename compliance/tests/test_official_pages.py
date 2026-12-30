"""The government pages AI-Prowler reads itself (2026-12-27): the rate without AI, the page book that finds a state's pages once and repairs them,
and the check that an answer really is on the page. No network and no real AI: pages and answers are made up here."""

import datetime as dt
import json
from decimal import Decimal as D

import pytest

from compliance import ai, official_pages as op, web

TODAY = dt.date(2026, 12, 27)
FILL = "This page is about sales tax. " * 20
GA_LIST = "https://dor.georgia.gov/sales-tax-rates-general"
GA_RULE = "https://dor.georgia.gov/contractors"
GA_SVC = "https://dor.georgia.gov/services"
GA_RENT = "https://dor.georgia.gov/rentals"
MARIETTA = {"city": "Marietta", "state": "Georgia", "state_abbr": "GA", "county": "Cobb County"}


def chart(start, end, rate="6"):
    return f"GEORGIA SALES AND USE TAX RATE CHART\nThe state tax rate of 4% is included.\nEffective {start}\n032 Clinch 8 L E S T\n033 Cobb {rate} E S\n" + FILL


def chart_url(slug):
    return f"https://dor.georgia.gov/document/general-rate-chart-effective-{slug}/download"


Q3, Q4, NEXT = "july-1-2026-through-september-30-2026", "october-1-2026-through-december-31-2026", "january-1-2027-through-march-31-2027"


@pytest.fixture
def net(tmp_path, monkeypatch):
    """The web as a dictionary; the copies and the page book go in a folder of this test."""
    monkeypatch.setattr(op, "DIR", tmp_path / "pages")
    monkeypatch.setattr(op, "FRESH_DAYS", 0)                    # every read goes to the (made up) web
    pages, links, asked = {}, {}, []

    def fetch(url):
        asked.append(url)
        return (pages[url], "") if url in pages else (None, "HTTP 404")
    monkeypatch.setattr(web, "FETCH_TEXT", fetch)
    monkeypatch.setattr(web, "FETCH_LINKS", lambda url: links.get(url, []))

    class Net:
        pass
    n = Net()
    n.pages, n.links, n.asked = pages, links, asked
    return n


@pytest.fixture
def finder(monkeypatch):
    """The AI that looks for a state's pages: gives box["pages"], counts its calls."""
    box = {"pages": [], "asked": []}

    def ask_json(agent, system, user, *, web=False, summary=""):
        assert web and system == op.FINDER
        box["asked"].append(user)
        if box["pages"] is None:
            raise ai.AgentAnswerError("no answer")
        return {"pages": box["pages"]}, {"cost": 0.25}
    monkeypatch.setattr(ai, "ask_json", ask_json)
    return box


def georgia(net):
    net.pages.update({GA_LIST: "Sales tax rates, one chart for every quarter " + FILL, chart_url(Q3): chart("July 1, 2026", ""), chart_url(Q4): chart("October 1, 2026", ""),
                      chart_url(NEXT): chart("January 1, 2027", "", "7"),
                      GA_RULE: "A contractor who improves real property is the consumer of the materials. " + FILL,
                      GA_SVC: "Services are not taxed unless the law names them. " + FILL, GA_RENT: "Rental of equipment is taxed. " + FILL})
    net.links[GA_LIST] = [("Motor vehicle rate chart - October 1, 2026", chart_url("motor-vehicle-october-1-2026"))] + [
        ("General Rate Chart", chart_url(s)) for s in (NEXT, Q4, Q3)]
    return [{"topic": "rate", "title": "Rates", "url": GA_LIST}, {"topic": "rules", "title": "Contractors", "url": GA_RULE},
            {"topic": "services", "title": "Services", "url": GA_SVC}, {"topic": "rentals", "title": "Rentals", "url": GA_RENT}]


ALL = ("rate", "rules", "services", "rentals")


def prepare(today=TODAY, topics=ALL):
    return op.prepare("tax_guide", "GA", "Georgia", topics, today)


# ---------------------------------------------------------------- the page book

def test_a_new_state_is_searched_once_then_its_pages_are_used(net, finder):
    finder["pages"] = georgia(net)
    assert prepare() == 0.25
    assert "Georgia (GA)" in finder["asked"][0] and all(f"- {t}:" in finder["asked"][0] for t in ALL)
    assert prepare() == 0.0 and prepare(TODAY + dt.timedelta(days=3)) == 0.0
    assert len(finder["asked"]) == 1
    assert [p["topic"] for p in op.tax_pages("GA", ("rules", "services", "rentals", "rate"), TODAY)] == ["rules", "services", "rentals", "rate"]


def test_a_page_that_stopped_opening_is_found_again_and_only_that_one(net, finder):
    finder["pages"] = georgia(net)
    prepare()
    later = TODAY.replace(year=2027, month=3, day=1)
    net.pages[chart_url("april")] = ""
    moved = "https://dor.georgia.gov/new-address/contractors"
    net.pages[moved] = net.pages.pop(GA_RULE)
    (op.DIR / (op._copy(GA_RULE).name)).unlink()                 # no copy left either
    finder["pages"] = [{"topic": "rules", "title": "Contractors", "url": moved}]
    assert prepare(later) == 0.25
    assert "- rules:" in finder["asked"][1] and "- rentals:" not in finder["asked"][1]
    assert [p["url"] for p in op.found("GA", "rules")] == [moved] and [p["url"] for p in op.found("GA", "rentals")] == [GA_RENT]
    assert prepare(later) == 0.0


def test_a_short_outage_uses_the_copy_and_searches_nothing(net, finder):
    finder["pages"] = georgia(net)
    prepare()
    net.pages.clear()
    assert op.read(GA_RULE).startswith("A contractor who improves") and prepare() == 0.0


def test_an_old_copy_is_not_used_for_ever(net, finder):
    georgia(net)
    op.read(GA_RULE)
    path = op._copy(GA_RULE)
    got = json.loads(path.read_text(encoding="utf-8"))
    got["at"] = (dt.datetime.now() - dt.timedelta(days=op.KEEP_DAYS + 1)).isoformat()
    path.write_text(json.dumps(got), encoding="utf-8")
    net.pages.clear()
    assert op.read(GA_RULE) == ""


@pytest.mark.parametrize("day, slug", [(TODAY, Q4), (dt.date(2026, 9, 30), Q3), (dt.date(2027, 1, 1), NEXT)])
def test_the_chart_in_force_now_is_followed_from_the_list(net, day, slug):
    georgia(net)
    assert [p["url"] for p in op._rate_pages("Rates", GA_LIST, day)] == [chart_url(slug)]


def test_file_sizes_on_a_list_of_charts_are_not_taken_for_rates(net):
    georgia(net)
    net.pages[GA_LIST] += " ".join(f"(PDF, {n}.49 KB)" for n in range(40))
    assert op._rate_pages("Rates", GA_LIST, TODAY)[0]["url"] == chart_url(Q4)


def test_a_table_with_one_link_to_an_older_chart_stays_the_table(net):
    url = "https://tax.example.gov/rates"
    net.pages[url] = "Rates 2026 " + " ".join(f"Town{n} 7.25%" for n in range(40)) + FILL
    net.links[url] = [("Rate chart January 1, 2026", "https://tax.example.gov/rate-chart-january-1-2026")]
    net.pages[net.links[url][0][1]] = "Rate chart 2026 " + FILL
    assert op._rate_pages("Rates", url, TODAY)[0]["url"] == url


@pytest.mark.parametrize("text, ok", [("Rates for 2026", True), ("Rates for 2025", False), ("Rates for 2025 and, from January, 2027", True), ("No year on it", False),
                                      ("Effective January 1, 2026 through March 31, 2026", False), ("Effective October 1, 2026 through December 31, 2026", True)])
def test_only_this_years_rates_count(text, ok):
    assert op.current("rate", text, TODAY) is ok
    assert op.current("rules", text, TODAY) is True


def test_one_quarters_chart_is_refused_when_that_quarter_is_over(net, finder):
    georgia(net)
    old = chart_url("january-1-2026-through-march-31-2026")
    net.pages[old] = chart("January 1, 2026", "")
    finder["pages"] = [{"topic": "rate", "title": "Chart", "url": old}]
    prepare(topics=("rate",))
    assert op.found("GA", "rate") == []


def test_what_was_not_found_is_tried_again_after_a_month_or_in_a_new_year(net, finder):
    finder["pages"] = []
    day = dt.date(2026, 11, 1)
    assert prepare(day) == 0.25 and prepare(day + dt.timedelta(days=29)) == 0.0
    assert prepare(day + dt.timedelta(days=30)) == 0.25
    assert prepare(dt.date(2026, 12, 20)) == 0.0 and prepare(dt.date(2027, 1, 1)) == 0.25


def test_the_finder_failing_costs_nothing_more_that_month(net, finder):
    finder["pages"] = None
    assert prepare() == 0.0 and prepare() == 0.0 and len(finder["asked"]) == 1


@pytest.mark.parametrize("url", ["https://www.avalara.com/georgia", "https://dor.georgia.gov.example.com/x", "javascript:alert(1)", "", None])
def test_only_official_addresses_go_in_the_book(net, finder, url):
    net.pages[url] = "contractor real property " + FILL
    finder["pages"] = [{"topic": "rules", "title": "x", "url": url}, "nonsense", {"topic": "made up", "url": GA_RULE}]
    prepare(topics=("rules",))
    assert op._book()["GA"]["pages"] == []


def test_a_page_about_something_else_or_that_does_not_open_is_refused(net, finder):
    net.pages[GA_RULE] = "Fishing seasons and boat launches. " * 30
    finder["pages"] = [{"topic": "rules", "title": "x", "url": GA_RULE}, {"topic": "rules", "title": "y", "url": GA_SVC}]
    prepare(topics=("rules",))
    assert op.found("GA", "rules") == []


@pytest.mark.parametrize("junk", ["", "{", "[]", "null", '{"GA": null}', '{"GA": "x"}', '{"GA": {"pages": [], "tried": [1]}}', '{"GA": {"pages": ["x", 3]}}', '{"GA": {"pages": null, "tried": {"rules": "soon"}}}'])
def test_a_damaged_book_is_started_again(net, finder, junk):
    finder["pages"] = georgia(net)
    op.DIR.mkdir(parents=True, exist_ok=True)
    (op.DIR / "book.json").write_text(junk, encoding="utf-8")
    assert prepare() == 0.25 and op.found("GA", "rules")[0]["url"] == GA_RULE


def test_tests_never_touch_the_owners_book_or_copies(monkeypatch, finder):
    monkeypatch.setattr(web, "FETCH_TEXT", lambda url: (FILL, ""))
    assert op._book_file() is None and op._copy(GA_RULE) is None and prepare() == 0.0 and finder["asked"] == []


@pytest.mark.parametrize("state, name", [("FL", "Florida"), ("TX", "Texas"), ("GA", "Georgia"), ("NY", "New York")])
def test_every_state_starts_with_nothing_and_is_looked_up_the_same_way(net, finder, state, name):
    finder["pages"] = georgia(net)
    assert op.tax_pages(state, ALL, TODAY) == [] and net.asked == []                 # no address is built in, for any state
    assert op.prepare("tax_guide", state, name, ALL, TODAY) == 0.25 and op.prepare("tax_guide", state, name, ALL, TODAY) == 0.0
    assert len(finder["asked"]) == 1 and {p["topic"] for p in op.tax_pages(state, ALL, TODAY)} == set(ALL)


def test_no_state_page_address_is_written_in_the_program():
    from pathlib import Path
    code = Path(op.__file__).read_text(encoding="utf-8")
    assert "https://" not in code.replace('"url": "https://..."', "")


# ---------------------------------------------------------------- layouts of real rate tables

FL_PAGE = "Discretionary Sales Surtax Information for Calendar Year 2026\nFlorida's general state sales tax rate is 6%.\nVolusia 0.5% Jan 1 Dec 2030\nCitrus None\n" + FILL
TX_PAGE = """TEXAS SALES AND USE TAX RATES October 2026
Leander (Travis Co) 2246102 .010000 .082500
Austin MTA 3227999 .010000
Leander (Williamson Co) 2246102 .010000 .082500
Houston MTA 3101990 .010000
Houston Co 4113004 .005000
Houston (Harris Co) 2101017 .010000 .082500
Houston (Harris Co) 2101017 .010000 .072500
Houston (Fort Bend Co) 2101017 .010000 .082500
""" + FILL


def _read(text, quote, sr, lr, total, **place):
    return op.rate_from({"state_rate": sr, "local_rate": lr, "rate": total, "rate_proof": {"quote": quote}}, [{"title": "t", "url": "u", "topic": "rate", "text": text}], place)


def test_a_table_with_only_the_local_part():
    assert _read(FL_PAGE, "Volusia 0.5%", "0.06", "0.005", "0.065", county="Volusia County")["rate"] == D("0.065")
    assert _read(FL_PAGE, "Citrus None", "0.06", "0", "0.06", county="Citrus County")["rate"] == D("0.06")
    assert _read(FL_PAGE, "Volusia 0.5%", "0.07", "0.005", "0.075", county="Volusia County") is None          # the state's part isn't on the page
    assert _read(FL_PAGE, "Citrus None", "0.06", "0.01", "0.07", county="Citrus County") is None
    assert _read(FL_PAGE, "Volusia 0.5% Jan 1 Dec 2030", "0.06", "0.01", "0.07", county="Volusia County") is None      # the 1 is a date


def test_a_place_with_more_than_one_total_goes_to_a_search():
    ok = _read(TX_PAGE, "Leander (Travis Co) 2246102 .010000 .082500", "0.0625", "0.02", "0.0825", city="Leander", county="Travis County")
    assert ok["rate"] == D("0.0825")
    q = "Houston (Harris Co) 2101017 .010000 .082500"
    assert _read(TX_PAGE, q, "0.0625", "0.02", "0.0825", city="Houston", county="Harris County") is None
    assert _read(TX_PAGE, "Houston (Fort Bend Co) 2101017 .010000 .082500", "0.0625", "0.02", "0.0825", city="Houston", county="Fort Bend County")["rate"] == D("0.0825")


def test_last_years_table_that_names_later_years_is_old():
    assert op.current("rate", FL_PAGE, TODAY) and not op.current("rate", FL_PAGE.replace("Year 2026", "Year 2025"), TODAY)


def test_a_year_in_the_copyright_line_says_nothing_about_the_rates():
    assert not op.current("rate", "City sales tax rates Austin 8.25% " + FILL + " Copyright 2026 State of Texas", TODAY)


def test_the_table_of_this_calendar_year_is_followed_from_a_list(net):
    page, base = "https://floridarevenue.com/surtax", "https://floridarevenue.com/forms/dr15dss_"
    net.pages.update({page: "Discretionary sales surtax " + FILL, base + "27.pdf": FL_PAGE.replace("2026", "2027"), base + "26.pdf": FL_PAGE})
    net.links[page] = [("Surtax rates for calendar year 2027", base + "27.pdf"), ("Surtax rates for calendar year 2026", base + "26.pdf")]
    assert op._rate_pages("x", page, TODAY)[0]["url"] == base + "26.pdf" and op._rate_pages("x", page, dt.date(2027, 1, 1))[0]["url"] == base + "27.pdf"


# ---------------------------------------------------------------- what the AI says must be on the page

PAGES = [{"title": "Rule", "url": GA_RULE, "topic": "rules", "text": "The contractor is the consumer of the materials and pays the tax when buying them."},
         {"title": "Chart", "url": GA_LIST, "topic": "rate", "text": "032 Clinch 8 L E S T\n033 Cobb 6 E S\n"}]


def test_a_rule_needs_words_that_are_really_there():
    data = {"grounds": [{"id": "A", "page": 1, "quote": "contractor is the consumer of the materials and pays the tax"},
                        {"id": "B", "page": 1, "quote": "contractor never pays any tax on the materials it buys"}, {"id": "C", "page": "x", "quote": ""}, "junk"]}
    g = op.proven(data, PAGES)
    assert set(g) == {"A"} and op.rests_on({"basis": ["A"]}, g)
    for bad in (["B"], ["A", "B"], [], None, "Z"):
        assert not op.rests_on({"basis": bad}, g)


def _rate(**kw):
    return {"state_rate": "0.04", "local_rate": "0.02", "rate": "0.06", "rate_proof": {"page": 2, "quote": "033 Cobb 6 E S"}, **kw}


def test_the_rate_is_read_off_the_states_page():
    got = op.rate_from(_rate(), PAGES, MARIETTA)
    assert (got["rate"], got["local_rate"], got["url"]) == (D("0.06"), D("0.02"), GA_LIST)
    assert op.rate_from(_rate(state_rate="4", local_rate="2", rate="6"), PAGES, MARIETTA)["rate"] == D("0.06")


@pytest.mark.parametrize("change", [{"rate": "0.07"}, {"local_rate": "0.03", "rate": "0.07"}, {"rate_proof": {"quote": "032 Clinch 8 L E S T"}}, {"rate_proof": {"quote": "033 Cobb 6 X"}},
                                    {"rate_proof": None}, {"not_answered": ["rate"]}, {"rate": "a lot"}, {"rate_proof": {"quote": ""}}])
def test_a_rate_that_is_not_proven_is_not_used(change):
    assert op.rate_from(_rate(**change), PAGES, MARIETTA) is None


def test_a_rate_quoted_from_a_rule_page_is_not_used():
    assert op.rate_from(_rate(), [{**PAGES[1], "topic": "rules"}], MARIETTA) is None


# ---------------------------------------------------------------- what is sent

def test_a_long_page_keeps_the_parts_about_the_trade():
    text = "\n".join(["Boats and fishing gear. " * 25] * 60 + ["Window cleaning of buildings is taxed. " * 15] + ["Aircraft parts. " * 35] * 60)
    got = op.excerpt(text, ["window", "cleaning"], 4_000)
    assert "Window cleaning" in got and len(got) < 4_600 and "[...]" in got


def test_everything_sent_stays_within_the_limit():
    pages = [{"title": str(n), "url": "", "text": "contractor materials tax " * 8_000} for n in range(9)]
    assert len(op.as_text(pages, ["contractor"])) < op.ALL_CHARS + 60_000 and op.as_text([], []) == ""


def test_a_pdf_is_read_and_a_broken_one_is_empty():
    import pypdfium2 as pdfium
    import io
    doc = pdfium.PdfDocument.new()
    doc.new_page(200, 200)
    buf = io.BytesIO()
    doc.save(buf)
    assert web.pdf_to_text(buf.getvalue()).strip() == ""
    with pytest.raises(Exception):                               # the fetcher turns this into "couldn't be read"
        web.pdf_to_text(b"%PDF-1.7 broken")


@pytest.mark.parametrize("url, ok", [
    ("https://dor.georgia.gov/x", True), ("http://www.leg.state.fl.us/x", True), ("https://floridarevenue.com/a.pdf", True), ("https://www2.myfloridalicense.com/a", True),
    ("https://library.municode.com/fl/x", True), ("https://www.law.cornell.edu/regulations/x", True), ("HTTPS://DOR.GEORGIA.GOV/X", True),
    ("https://dor.georgia.gov.example.com/x", False), ("https://example.com/?x=.gov", False), ("https://example.com#.gov", False), ("https://example.com?.gov", False),
    ("https://dor.georgia.gov@example.com/", False), ("https://notfloridarevenue.com", False), ("https://fakemyfloridalicense.com", False), ("https://texas-legislature.com", False),
    ("ftp://dor.georgia.gov/x", False), ("dor.georgia.gov", False), ("https://[bad", False), ("", False), (None, False)])
def test_only_the_end_of_the_host_name_says_whose_site_it_is(url, ok):
    assert web.is_official(url) is ok


def test_links_are_not_fetched_in_tests():
    assert web.fetch_links(GA_LIST) == []


# ---------------------------------------------------------------- learning from a search that had to help

def _src(*urls):
    return [{"title": "a page", "url": u} for u in urls]


def test_the_rate_page_a_search_used_is_kept(net):
    georgia(net)
    op.learn("GA", _src("https://www.avalara.com/ga", GA_LIST), MARIETTA, D("0.06"), TODAY)
    assert [p["url"] for p in op.found("GA", "rate")] == [GA_LIST]
    assert op.tax_pages("GA", ("rate",), TODAY)[0]["url"] == chart_url(Q4)


def test_a_page_that_does_not_show_that_rate_there_is_not_kept(net):
    georgia(net)
    op.learn("GA", _src(GA_LIST), MARIETTA, D("0.07"), TODAY)
    op.learn("GA", _src(GA_LIST), {"city": "Nowhere"}, D("0.06"), TODAY)
    op.learn("GA", _src(GA_RULE), MARIETTA, D("0.06"), TODAY)
    assert op.found("GA", "rate") == []


def test_the_rule_pages_a_search_used_are_kept_a_few_at_most(net):
    georgia(net)
    more = [f"https://dor.georgia.gov/contractors-{n}" for n in range(9)]
    net.pages.update({u: "contractor sales tax " + FILL for u in more})
    op.learn("GA", _src(GA_SVC, "https://law-firm.example.com/x", "", more[0], more[0]), today=TODAY)
    assert [p["url"] for p in op.found("GA", "services")] == [GA_SVC] and [p["url"] for p in op.found("GA", "rules")] == [more[0]]
    for _ in range(3):
        op.learn("GA", _src(*more), today=TODAY)
    assert len(op.found("GA", "rules")) + len(op.found("GA", "services")) == op.LEARN


def test_nothing_is_learned_without_a_state(net):
    georgia(net)
    for state in ("", None, "Georgia"):
        op.learn(state, _src(GA_RULE), today=TODAY)
    assert not (op.DIR / "book.json").exists()


# ---------------------------------------------------------------- the table a rate page links to

HUB, TABLE = "https://floridarevenue.com/rates", "https://pointmatch.floridarevenue.com/surtax"
VOLUSIA = {"city": "New Smyrna Beach", "county": "Volusia County"}


def _hub(net):
    net.pages.update({HUB: "Tax and interest rates for 2026 " + FILL, TABLE: FL_PAGE, HUB + "/history": "Volusia 1% in 2026 " + FILL, HUB + "/fuel": "Volusia 7% fuel 2026 " + FILL,
                      "https://example.com/surtax": "Volusia 9% 2026 " + FILL})
    net.links[HUB] = [("History of Local Sales Tax and Current Rates", HUB + "/history"), ("County fuel rates", HUB + "/fuel"), ("Surtax rate table", "https://example.com/surtax"),
                      ("Local office", HUB + "/office"), ("Discretionary Sales SurtaxRate Table", TABLE)]


def test_the_table_with_the_place_is_found_through_the_rate_page(net):
    _hub(net)
    assert op._rate_pages("Rates", HUB, TODAY, VOLUSIA)[0]["url"] == TABLE
    assert op._rate_pages("Rates", HUB, TODAY)[0]["url"] == HUB
    assert op._rate_pages("Rates", HUB, TODAY, {"county": "Nowhere"})[0]["url"] == HUB            # not on any: the page itself, and the rate gets a search


def test_a_linked_table_of_last_year_is_not_used(net):
    _hub(net)
    net.pages[TABLE] = FL_PAGE.replace("Year 2026", "Year 2025")
    assert op._rate_pages("Rates", HUB, TODAY, VOLUSIA)[0]["url"] == HUB


def test_a_rate_page_without_the_place_gives_way_to_a_better_one(net):
    net.pages.update({HUB: "Tax and interest rates for 2026 " + FILL, TABLE: FL_PAGE})
    op._write("FL", [{"topic": "rate", "title": "Rates", "url": HUB}])
    op.learn("FL", _src(TABLE), VOLUSIA, D("0.07"), TODAY, D("0.01"))
    assert op.found("FL", "rate")[0]["url"] == HUB                    # that rate isn't in the county's line: not proven, not kept
    op.learn("FL", _src(TABLE), VOLUSIA, D("0.065"), TODAY, D("0.005"))
    assert [p["url"] for p in op.found("FL", "rate")] == [TABLE]


@pytest.mark.parametrize("year", [2026, 2027])
def test_the_years_pdf_is_found_through_a_list_of_forms(net, year):
    forms, base = "https://floridarevenue.com/forms", "https://floridarevenue.com/lib/dr15dss_"
    net.pages.update({HUB: "Rates for 2026 and 2027 " + FILL, forms: "All forms 2026 " + FILL, base + "27.pdf": FL_PAGE.replace("Year 2026", "Year 2027"), base + "26.pdf": FL_PAGE})
    net.links[HUB] = [("Discretionary Sales Surtax Information (Form DR-15DSS)", forms + "#discretionary")]
    net.links[forms + "#discretionary"] = [("PDF", "https://floridarevenue.com/lib/dr1.pdf"), ("PDF", base + "27.pdf"), ("PDF", base + "26.pdf"), ("Local help", forms)]
    assert op._rate_pages("Rates", HUB, dt.date(year, 12, 27), VOLUSIA)[0]["url"] == f"{base}{year % 100}.pdf"


def test_next_years_table_is_not_used_early():
    assert not op.current("rate", FL_PAGE.replace("Year 2026", "Year 2027"), TODAY)


def test_a_link_that_only_says_pdf_takes_its_name_from_its_row():
    p = web._Links()
    p.feed("<table><tr><td>DR-15DSS</td><td>Discretionary Sales Surtax Information for Calendar Year 2026</td><td><a href='a.pdf'>PDF</a></td></tr>"
           "<tr><td>Other form</td><td><a href='b.pdf'>PDF</a> <a href='/c'>A long enough name</a></td></tr></table>")
    assert p.out[0][0].endswith("Calendar Year 2026 PDF") and "Other form PDF" in p.out[1][0] and p.out[2] == ("A long enough name", "/c")


def test_of_the_rate_pages_named_the_one_that_leads_to_the_place_is_kept(net, finder):
    _hub(net)
    net.pages[HUB + "/other"] = "Interest rates 2026, tax " + FILL
    finder["pages"] = [{"topic": "rate", "title": "a", "url": HUB + "/other"}, {"topic": "rate", "title": "b", "url": HUB}, {"topic": "rate", "title": "c", "url": HUB + "/fuel"}]
    op.prepare("tax_guide", "FL", "Florida", ("rate",), TODAY, {"county": "Volusia County"})
    assert HUB in [p["url"] for p in op.found("FL", "rate")] and HUB + "/other" not in [p["url"] for p in op.found("FL", "rate")]
