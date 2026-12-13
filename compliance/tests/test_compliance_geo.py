from compliance import geo, schema


def test_schema_applies_twice(tmp_path):
    p = str(tmp_path / "x.db")
    assert schema.apply_schema(p)["changed"] is True
    assert schema.apply_schema(p)["changed"] is False


def test_address_gives_state_county_city_and_is_cached(conn, net):
    a = geo.resolve_location(conn, address="100 Flagler Ave, NSB, FL 32168")
    assert a["verified"] and a["method"] == "address"
    assert (a["state_code"], a["state_fips"], a["county_fips"], a["place_fips"]) == ("FL", "12", "12127", "1248625")
    assert geo.chain(a) == ["12", "12127", "1248625"]
    n = len(net.calls)
    geo.resolve_location(conn, address="100 Flagler Ave, NSB, FL 32168")
    assert len(net.calls) == n                          # second time from the cache
    names = {r["fips"]: r["name"] for r in conn.execute("SELECT fips, name FROM compliance_jurisdictions")}
    assert names["12127"] == "Volusia County"


def test_address_outside_city_limits_is_unincorporated(conn, net):
    a = geo.resolve_location(conn, address="5 Pioneer Trail, rural, FL 32168")
    assert a["county_fips"] == "12127" and a["place_fips"] is None
    assert any("unincorporated" in n for n in a["notes"])


def test_zip_only_from_centre(conn, net):
    a = geo.resolve_location(conn, zip_code="77002")
    assert a["verified"] and a["state_code"] == "TX" and a["county_fips"] == "48201"
    assert any("centre" in n for n in a["notes"])


def test_zip_split_between_counties_asks(conn, net, monkeypatch):
    monkeypatch.setattr(geo, "hud_key", lambda: "k")
    net.hud = [{"geoid": "12127", "tot_ratio": 0.6}, {"geoid": "12035", "tot_ratio": 0.4}]
    a = geo.resolve_location(conn, zip_code="32168")
    assert a["needs_choice"] is True and [c["fips"] for c in a["counties"]] == ["12127", "12035"]
    b = geo.choose_county(a, "12035")
    assert b["county_fips"] == "12035" and b["place_fips"] is None and not b["needs_choice"]


def test_zip_mostly_one_county_does_not_ask(conn, net, monkeypatch):
    monkeypatch.setattr(geo, "hud_key", lambda: "k")
    net.hud = [{"geoid": "12127", "tot_ratio": 0.97}, {"geoid": "12035", "tot_ratio": 0.03}]
    a = geo.resolve_location(conn, zip_code="32168")
    assert a["needs_choice"] is False and a["county_fips"] == "12127"


def test_services_down_never_raise_and_are_not_cached(conn, net):
    net.down = True
    a = geo.resolve_location(conn, address="100 Flagler Ave, NSB, FL 32168")
    assert a["verified"] is False and a["state_fips"] is None
    net.down = False
    b = geo.resolve_location(conn, address="100 Flagler Ave, NSB, FL 32168")
    assert b["verified"] is True


def test_no_address_or_zip(conn, net):
    a = geo.resolve_location(conn)
    assert a["verified"] is False and a["method"] == "none"
