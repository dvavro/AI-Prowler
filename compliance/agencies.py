"""compliance/agencies.py - the 50-state (and DC) starter list of where licensing rules come from (2026-12-09).

For each state: who licenses contractors and the regulated trades, and a one-line
note on how licensing works there. This is a STARTING POINT for the License
Research agent, not a rule source: every row is stored unverified (verified=0),
has no web address yet, and is never used to answer a license check by itself.
The agent finds each agency's official site, checks the name, and saves the
address (verified=1); the owner can correct any row.

Roles: contractor_licensing (general / building / home improvement),
trade_licensing (electrical, plumbing, HVAC/mechanical, ...).
"""

from __future__ import annotations

import json

from compliance import schema

SEED_ACTOR = "seed:agencies"
ALL = "*"
ELEC, PLUMB, MECH = ["electrical"], ["plumbing"], ["hvac"]
TRADES = ["electrical", "plumbing", "hvac"]

# state FIPS: (code, name, how licensing works, [(role, agency, covers)])
STATES = {
    "01": ("AL", "Alabama", "State licenses for residential building over a value threshold and for commercial general "
           "contracting over a value threshold; separate state trade boards.",
           [("contractor_licensing", "Alabama Home Builders Licensure Board", ALL),
            ("contractor_licensing", "Alabama Licensing Board for General Contractors", ALL),
            ("trade_licensing", "Alabama Electrical Contractors Board", ELEC),
            ("trade_licensing", "Alabama Plumbers and Gas Fitters Examining Board", PLUMB),
            ("trade_licensing", "Alabama Board of Heating, Air Conditioning and Refrigeration Contractors", MECH)]),
    "02": ("AK", "Alaska", "State contractor registration (residential endorsement for home building); state trade "
           "licenses.",
           [("contractor_licensing", "Alaska Division of Corporations, Business and Professional Licensing", ALL),
            ("trade_licensing", "Alaska Department of Labor and Workforce Development - Mechanical Inspection", TRADES)]),
    "04": ("AZ", "Arizona", "One state agency licenses contractors of all trades.",
           [("contractor_licensing", "Arizona Registrar of Contractors", ALL)]),
    "05": ("AR", "Arkansas", "State contractor licenses (commercial and residential, value thresholds); state trade "
           "licenses.",
           [("contractor_licensing", "Arkansas Contractors Licensing Board", ALL),
            ("trade_licensing", "Arkansas Department of Labor and Licensing - Electrical, Plumbing and HVACR", TRADES)]),
    "06": ("CA", "California", "One state board licenses contractors of all trades for work over a small value.",
           [("contractor_licensing", "California Contractors State License Board", ALL)]),
    "08": ("CO", "Colorado", "No state general contractor license - cities and counties license builders; state "
           "electrical and plumbing licenses.",
           [("trade_licensing", "Colorado State Electrical Board", ELEC),
            ("trade_licensing", "Colorado State Plumbing Board", PLUMB)]),
    "09": ("CT", "Connecticut", "State home improvement contractor registration and new home builder registration; "
           "state occupational trade licenses.",
           [("contractor_licensing", "Connecticut Department of Consumer Protection", ALL),
            ("trade_licensing", "Connecticut Department of Consumer Protection - Occupational Trades", TRADES)]),
    "10": ("DE", "Delaware", "State contractor business license; state trade licenses.",
           [("contractor_licensing", "Delaware Division of Revenue", ALL),
            ("trade_licensing", "Delaware Division of Professional Regulation", TRADES)]),
    "11": ("DC", "District of Columbia", "District business license and home improvement contractor license; "
           "District trade licenses.",
           [("contractor_licensing", "DC Department of Licensing and Consumer Protection", ALL)]),
    "12": ("FL", "Florida", "State certified (statewide) or registered (local) contractor licenses; separate electrical "
           "board; local business tax receipts.",
           [("contractor_licensing", "Florida DBPR Construction Industry Licensing Board", ALL),
            ("trade_licensing", "Florida DBPR Electrical Contractors' Licensing Board", ELEC)]),
    "13": ("GA", "Georgia", "State residential and general contractor licenses; state trade licenses.",
           [("contractor_licensing", "Georgia State Licensing Board for Residential and General Contractors", ALL),
            ("trade_licensing", "Georgia Construction Industry Licensing Board", TRADES)]),
    "15": ("HI", "Hawaii", "One state board licenses contractors.",
           [("contractor_licensing", "Hawaii Contractors License Board", ALL)]),
    "16": ("ID", "Idaho", "State contractor registration; state electrical, plumbing and HVAC licenses.",
           [("contractor_licensing", "Idaho Division of Occupational and Professional Licenses", ALL)]),
    "17": ("IL", "Illinois", "No state general contractor license - local; state roofing and plumbing licenses.",
           [("trade_licensing", "Illinois Department of Financial and Professional Regulation - Roofing", ["roofing"]),
            ("trade_licensing", "Illinois Department of Public Health - Plumbing", PLUMB)]),
    "18": ("IN", "Indiana", "No state general contractor license - local; state plumbing license.",
           [("trade_licensing", "Indiana Professional Licensing Agency - Plumbing", PLUMB)]),
    "19": ("IA", "Iowa", "State contractor registration; state electrical and plumbing/mechanical licenses.",
           [("contractor_licensing", "Iowa Division of Labor - Contractor Registration", ALL),
            ("trade_licensing", "Iowa Electrical Examining Board", ELEC),
            ("trade_licensing", "Iowa Plumbing and Mechanical Systems Board", PLUMB + MECH)]),
    "20": ("KS", "Kansas", "No state general contractor license - local; state roofing registration.",
           [("trade_licensing", "Kansas Attorney General - Roofing Registration", ["roofing"])]),
    "21": ("KY", "Kentucky", "No state general contractor license - local; state electrical, plumbing and HVAC "
           "licenses.",
           [("trade_licensing", "Kentucky Department of Housing, Buildings and Construction", TRADES)]),
    "22": ("LA", "Louisiana", "One state board licenses commercial, residential and home improvement contractors.",
           [("contractor_licensing", "Louisiana State Licensing Board for Contractors", ALL)]),
    "23": ("ME", "Maine", "No state general contractor license; state electrical, plumbing and fuel licenses.",
           [("trade_licensing", "Maine Office of Professional and Occupational Regulation", TRADES)]),
    "24": ("MD", "Maryland", "State home improvement license; state electrical, plumbing and HVACR licenses.",
           [("contractor_licensing", "Maryland Home Improvement Commission", ALL),
            ("trade_licensing", "Maryland Department of Labor - Occupational and Professional Licensing", TRADES)]),
    "25": ("MA", "Massachusetts", "State construction supervisor license and home improvement contractor registration; "
           "state trade boards.",
           [("contractor_licensing", "Massachusetts Office of Public Safety and Inspections", ALL),
            ("trade_licensing", "Massachusetts Board of State Examiners of Electricians", ELEC),
            ("trade_licensing", "Massachusetts Board of State Examiners of Plumbers and Gas Fitters", PLUMB)]),
    "26": ("MI", "Michigan", "State residential builder and maintenance & alteration contractor licenses; state "
           "electrical, mechanical and plumbing licenses.",
           [("contractor_licensing", "Michigan LARA - Residential Builders", ALL),
            ("trade_licensing", "Michigan LARA - Bureau of Construction Codes", TRADES)]),
    "27": ("MN", "Minnesota", "State residential building contractor license; state electrical and plumbing licenses.",
           [("contractor_licensing", "Minnesota Department of Labor and Industry", ALL)]),
    "28": ("MS", "Mississippi", "One state board licenses commercial and residential contractors.",
           [("contractor_licensing", "Mississippi State Board of Contractors", ALL)]),
    "29": ("MO", "Missouri", "No state general contractor license - cities and counties license contractors.",
           []),
    "30": ("MT", "Montana", "State construction contractor registration; state electrical and plumbing licenses.",
           [("contractor_licensing", "Montana Department of Labor and Industry - Contractor Registration", ALL)]),
    "31": ("NE", "Nebraska", "State contractor registration; state electrical license.",
           [("contractor_licensing", "Nebraska Department of Labor - Contractor Registration", ALL),
            ("trade_licensing", "Nebraska State Electrical Division", ELEC)]),
    "32": ("NV", "Nevada", "One state board licenses contractors of all trades.",
           [("contractor_licensing", "Nevada State Contractors Board", ALL)]),
    "33": ("NH", "New Hampshire", "No state general contractor license; state electrical and plumbing licenses.",
           [("trade_licensing", "New Hampshire Office of Professional Licensure and Certification", TRADES)]),
    "34": ("NJ", "New Jersey", "State home improvement contractor registration; state electrical, plumbing and HVACR "
           "boards.",
           [("contractor_licensing", "New Jersey Division of Consumer Affairs", ALL),
            ("trade_licensing", "New Jersey Board of Examiners of Electrical Contractors", ELEC),
            ("trade_licensing", "New Jersey State Board of Master Plumbers", PLUMB)]),
    "35": ("NM", "New Mexico", "One state division licenses contractors of all trades.",
           [("contractor_licensing", "New Mexico Regulation and Licensing Department - Construction Industries "
             "Division", ALL)]),
    "36": ("NY", "New York", "No state general contractor license - cities and counties (New York City licenses home "
           "improvement contractors and trades).",
           []),
    "37": ("NC", "North Carolina", "State general contractor license over a value threshold; state electrical and "
           "plumbing/heating boards.",
           [("contractor_licensing", "North Carolina Licensing Board for General Contractors", ALL),
            ("trade_licensing", "North Carolina State Board of Examiners of Electrical Contractors", ELEC),
            ("trade_licensing", "North Carolina State Board of Examiners of Plumbing, Heating and Fire Sprinkler "
             "Contractors", PLUMB + MECH)]),
    "38": ("ND", "North Dakota", "State contractor license over a value threshold; state electrical and plumbing "
           "boards.",
           [("contractor_licensing", "North Dakota Secretary of State - Contractor Licensing", ALL),
            ("trade_licensing", "North Dakota State Electrical Board", ELEC),
            ("trade_licensing", "North Dakota State Plumbing Board", PLUMB)]),
    "39": ("OH", "Ohio", "No state general contractor license - local; state licenses for electrical, HVAC, plumbing, "
           "hydronics and refrigeration contractors.",
           [("trade_licensing", "Ohio Construction Industry Licensing Board", TRADES)]),
    "40": ("OK", "Oklahoma", "State licenses for electrical, plumbing and mechanical trades and roofing registration.",
           [("trade_licensing", "Oklahoma Construction Industries Board", TRADES + ["roofing"])]),
    "41": ("OR", "Oregon", "One state board licenses construction contractors.",
           [("contractor_licensing", "Oregon Construction Contractors Board", ALL)]),
    "42": ("PA", "Pennsylvania", "State home improvement contractor registration; trades licensed locally.",
           [("contractor_licensing", "Pennsylvania Attorney General - Home Improvement Contractor Registration",
             ALL)]),
    "44": ("RI", "Rhode Island", "State contractor registration; state trade licenses.",
           [("contractor_licensing", "Rhode Island Contractors' Registration and Licensing Board", ALL),
            ("trade_licensing", "Rhode Island Department of Labor and Training - Professional Regulation", TRADES)]),
    "45": ("SC", "South Carolina", "State contractor licenses (commercial) and residential builder licenses.",
           [("contractor_licensing", "South Carolina Contractor's Licensing Board", ALL),
            ("contractor_licensing", "South Carolina Residential Builders Commission", ALL)]),
    "46": ("SD", "South Dakota", "No state general contractor license; state electrical and plumbing licenses.",
           [("trade_licensing", "South Dakota Electrical Commission", ELEC),
            ("trade_licensing", "South Dakota State Plumbing Commission", PLUMB)]),
    "47": ("TN", "Tennessee", "State contractor license over a value threshold; home improvement licenses in some "
           "counties.",
           [("contractor_licensing", "Tennessee Board for Licensing Contractors", ALL)]),
    "48": ("TX", "Texas", "No state general contractor license - cities and counties; state licenses for "
           "electrical, HVAC and plumbing.",
           [("trade_licensing", "Texas Department of Licensing and Regulation", ELEC + MECH),
            ("trade_licensing", "Texas State Board of Plumbing Examiners", PLUMB)]),
    "49": ("UT", "Utah", "One state division licenses contractors of all trades.",
           [("contractor_licensing", "Utah Division of Professional Licensing", ALL)]),
    "50": ("VT", "Vermont", "State residential contractor registration; state electrical and plumbing licenses.",
           [("contractor_licensing", "Vermont Office of Professional Regulation", ALL),
            ("trade_licensing", "Vermont Division of Fire Safety", ELEC + PLUMB)]),
    "51": ("VA", "Virginia", "One state board licenses contractors (classes by value) and trades.",
           [("contractor_licensing", "Virginia DPOR Board for Contractors", ALL)]),
    "53": ("WA", "Washington", "State contractor registration; state electrical and plumbing certification.",
           [("contractor_licensing", "Washington State Department of Labor and Industries", ALL)]),
    "54": ("WV", "West Virginia", "One state board licenses contractors.",
           [("contractor_licensing", "West Virginia Contractor Licensing Board", ALL)]),
    "55": ("WI", "Wisconsin", "State dwelling contractor credential; state trade credentials.",
           [("contractor_licensing", "Wisconsin Department of Safety and Professional Services", ALL)]),
    "56": ("WY", "Wyoming", "No state general contractor license - local; state electrical license.",
           [("trade_licensing", "Wyoming Department of Fire Prevention and Electrical Safety", ELEC)]),
}


def state_info(state_fips: str) -> dict | None:
    s = STATES.get(str(state_fips)[:2])
    if not s:
        return None
    code, name, note, _ = s
    return {"state_fips": str(state_fips)[:2], "state_code": code, "state_name": name, "how": note}


def fips_for_code(code: str) -> str | None:
    code = (code or "").strip().upper()
    return next((f for f, s in STATES.items() if s[0] == code or s[1].upper() == code), None)


def seed(conn) -> dict:
    """Add the starter rows once (and the 51 state jurisdictions). Never overwrites a row the agent or owner changed."""
    now = schema.utcnow_iso()
    added = 0
    for fips, (code, name, note, agencies) in STATES.items():
        conn.execute("INSERT OR IGNORE INTO compliance_jurisdictions (fips, level, name, state_code, kind_note,"
                     " created_at) VALUES (?, 'state', ?, ?, ?, ?)", (fips, name, code, note, now))
        for role, agency, covers in agencies:
            cur = conn.execute(
                "INSERT OR IGNORE INTO compliance_agencies (state_fips, role, name, url, covers, notes, verified,"
                " created_by, created_at) VALUES (?, ?, ?, NULL, ?, ?, 0, ?, ?)",
                (fips, role, agency, json.dumps(covers), None, SEED_ACTOR, now))
            added += cur.rowcount
    return {"agencies_added": added, "states": len(STATES)}


def agencies_for(conn, state_fips: str, work_type: str | None = None) -> list[dict]:
    rows = [dict(r) for r in conn.execute("SELECT * FROM compliance_agencies WHERE state_fips = ? ORDER BY role, name",
                                          (str(state_fips)[:2],))]
    out = []
    for r in rows:
        try:
            covers = json.loads(r["covers"]) if r.get("covers") else ALL
        except ValueError:
            covers = ALL
        r["covers"] = covers
        if work_type and work_type != ALL and covers != ALL and work_type not in covers:
            continue
        out.append(r)
    return out
