"""compliance/seed_florida.py - starter rules for FLORIDA jurisdictions only (2026-12-09).

From "AI-Prowler Estimator - Florida Licenses and Permits by Trade.md". These are
rows for Florida's state jurisdiction (FIPS 12): they apply only to Florida
addresses. Every other state starts empty and is filled in by the License
Research agent. All rows are ai_researched: rules saying a license or permit IS
needed are used right away (marked confirm); rules saying none is needed count
only after the owner confirms them.

Work types are Estimator module ids; '*' = any business.
"""

from __future__ import annotations

from compliance import rules

FL = "12"
SEED_ACTOR = "seed:florida"

DBPR_FAQ = "https://www2.myfloridalicense.com/construction-industry/faqs/"
S489_105 = "https://www.flsenate.gov/Laws/Statutes/2026/489.105"
SPECIALTY = "https://www.law.cornell.edu/regulations/florida/Fla-Admin-Code-Ann-R-61G4-15-100"
SPEC_STRUCT = "https://www.law.cornell.edu/regulations/florida/Fla-Admin-Code-Ann-R-61G4-15-015"
ELECTRICAL = "https://www2.myfloridalicense.com/electrical-contractors/faqs/"
PREEMPT = "https://flsenate.gov/Committees/DownloadBillSummary/2090"
CH482 = "https://flsenate.gov/Laws/Statutes/2022/Chapter482/All"
POOL = "https://www.flsenate.gov/Session/Bill/2025/570/BillText/__/PDF"
CH205 = "https://www.flsenate.gov/Laws/Statutes/2023/205.065"
HB803 = "https://flsenate.gov/Committees/BillSummaries/2026/html/803"

DIV1 = ["general", "building", "residential"]

# work_type: (license_needed, license_name, category, accepted, source, note)
LICENSES = {
    "roofing": ("required", "Certified or registered roofing contractor", "roofing", DIV1 + ["roofing"], S489_105,
                "General, building and residential contractors may install shingles on their own new buildings."),
    "hvac": ("required", "Class A or B air-conditioning or mechanical contractor", "ac_class_a",
             ["ac_class_a", "ac_class_b", "mechanical"], S489_105, None),
    "plumbing": ("required", "Plumbing contractor", "plumbing", ["plumbing"], S489_105, None),
    "electrical": ("required", "Certified (EC) or registered (ER) electrical contractor", "electrical",
                   ["electrical"], ELECTRICAL, "Registered (ER) licenses only count in the counties/cities where held."),
    "windows_doors": ("required", "Window and door installation specialty, specialty structure, or Division I",
                      "window_door_specialty", DIV1 + ["window_door_specialty", "specialty_structure"], SPECIALTY,
                      "Blinds, shades and interior shutters alone need no license."),
    "garage_doors": ("required", "Garage door installation specialty contractor or Division I", "garage_door_specialty",
                     DIV1 + ["garage_door_specialty"], SPECIALTY, "Openers: wiring by an electrical contractor where needed."),
    "siding": ("required", "Division I or specialty structure contractor", "specialty_structure",
               DIV1 + ["specialty_structure"], SPEC_STRUCT, "Stucco and plaster alone need no state license."),
    "framing": ("required", "General, building or residential contractor", "residential", DIV1, S489_105, None),
    "steel": ("required", "Structural steel work specialty or Division I", "structural_steel",
              ["structural_steel", "general", "building"], SPECIALTY, None),
    "pest_control": ("required", "FDACS pest control business license with a certified operator in charge",
                     "fdacs_pest_control", ["fdacs_pest_control"], CH482, None),
    "masonry": ("depends", None, None, None, SPECIALTY,
                "Structural masonry (CMU walls, footings, lintels) needs structural masonry specialty or Division I; "
                "veneer and decorative stone need no state license."),
    "concrete": ("depends", None, None, None, PREEMPT,
                 "Structural slabs, footings and foundations need Division I or structural masonry; driveways, "
                 "patios and sidewalks need no state license."),
    "demolition": ("depends", None, None, None, DBPR_FAQ,
                   "Demolishing buildings needs building demolition specialty or Division I; interior selective demo "
                   "within a remodel - confirm."),
    "excavation": ("depends", None, None, None, S489_105,
                   "Underground water, sewer, storm and utility lines need an underground utility and excavation "
                   "contractor; clearing and grading alone - confirm."),
    "landscaping": ("depends", None, None, None, CH482,
                    "Backflow connections need a plumbing contractor; fertilizer and pesticide application need FDACS "
                    "certificates; planting, sod, pavers and turf need no state license."),
    "landscaping_maintenance": ("depends", None, None, None, CH482,
                                "Mowing and trimming need no license; fertilizing needs the FDACS urban landscape "
                                "fertilizer certificate, pesticides the FDACS landscape maintenance certificate."),
    "pool_service": ("depends", None, None, None, POOL,
                     "Cleaning and water treatment need no license; repairs, equipment and piping need a swimming "
                     "pool/spa servicing (or pool/spa) contractor; public pools need a DOH technician certificate."),
    "generic_service": ("depends", None, None, None, PREEMPT,
                        "Handyman work needs no license unless the job includes licensed work (electrical, plumbing, "
                        "HVAC, roofing, structural)."),
    "window_cleaning": ("none", None, None, None, PREEMPT,
                        "Work above three stories may need a local license where the county or city licensed it before 2021."),
    "pressure_washing": ("none", None, None, None, PREEMPT,
                         "Work above three stories may need a local license where licensed before 2021."),
    "house_cleaning": ("none", None, None, None, PREEMPT, None),
    "carpet_cleaning": ("none", None, None, None, PREEMPT, None),
    "car_detailing": ("none", None, None, None, PREEMPT, None),
    "junk_removal": ("none", None, None, None, PREEMPT, "Some counties require a hauler permit or franchise."),
    "flooring": ("none", None, None, None, PREEMPT, "Local licensing of flooring is preempted (HB 735)."),
    "painting": ("none", None, None, None, PREEMPT,
                 "Local licensing of painting is preempted, except above three stories where licensed before 2021."),
    "drywall": ("none", None, None, None, PREEMPT, "Non-structural drywall; confirm."),
    "insulation": ("none", None, None, None, DBPR_FAQ, "No specific state license found; confirm."),
    "fencing": ("none", None, None, None, PREEMPT,
                "Fence installation may be locally licensed where the county or city licensed it before 2021."),
    "asphalt": ("none", None, None, None, PREEMPT, "Driveway licensing is preempted locally."),
}

# work_type: (permit_needed, permit_name, note)
PERMITS = {
    "roofing": ("required", "Re-roof / roofing permit", None),
    "hvac": ("required", "Mechanical permit", None),
    "plumbing": ("required", "Plumbing permit", None),
    "electrical": ("required", "Electrical permit", None),
    "windows_doors": ("required", "Window/door replacement permit", None),
    "garage_doors": ("required", "Garage door permit", "Repairs and springs usually need no permit."),
    "siding": ("required", "Building permit", None),
    "framing": ("required", "Building permit", None),
    "steel": ("required", "Building permit", "Engineered drawings and special inspections on commercial work."),
    "demolition": ("required", "Demolition permit", "Asbestos survey and notice before demolishing buildings - confirm."),
    "masonry": ("depends", None, "Walls, footings and veneer on buildings need a building permit."),
    "concrete": ("depends", None, "Driveways need right-of-way/zoning permits; structural slabs a building permit."),
    "excavation": ("depends", None, "Clearing, tree, right-of-way and stormwater permits; call 811 before digging."),
    "fencing": ("depends", None, "Most cities require a fence (zoning) permit; pool barriers need a building permit."),
    "asphalt": ("depends", None, "Right-of-way permit for aprons; site/stormwater permits for new parking lots."),
    "landscaping": ("depends", None, "Irrigation and tree permits in many places."),
    "pool_service": ("depends", None, "Equipment replacement and heaters may need permits."),
    "insulation": ("depends", None, "Energy code inspections on new work."),
    "drywall": ("depends", None, "Usually part of a remodel permit."),
    "generic_service": ("depends", None, "Depends on the task."),
    "window_cleaning": ("none", None, None),
    "pressure_washing": ("none", None, "Keep wash water out of storm drains."),
    "house_cleaning": ("none", None, None),
    "carpet_cleaning": ("none", None, None),
    "car_detailing": ("none", None, "Mobile washing: local runoff rules."),
    "junk_removal": ("none", None, "Dumpster placement permits in some cities."),
    "landscaping_maintenance": ("none", None, None),
    "pest_control": ("none", None, None),
    "painting": ("none", None, "EPA lead-safe rules for pre-1978 homes."),
    "flooring": ("none", None, None),
}

HB803_EXEMPTION = {
    "max_value": 7500,
    "property_types": ["single_family"],
    "excluded_categories": ["electrical", "plumbing", "structural", "mechanical", "gas"],
    "not_in_flood_zone": True,
    "request_required": False,
    "note": "Florida HB 803 (2026): single-family work valued under $7,500 needs no building permit, except "
            "electrical, plumbing, structural, mechanical or gas work, and not in flood hazard areas. Some cities "
            "require a written exemption request first.",
}


def seed(conn) -> dict:
    """Add the Florida rows once. Returns counts; does nothing if already seeded."""
    done = conn.execute("SELECT COUNT(*) FROM compliance_license_rules WHERE created_by = ?", (SEED_ACTOR,)).fetchone()[0]
    if done:
        return {"license": 0, "permit": 0, "already": True}
    conn.execute("BEGIN IMMEDIATE")
    try:
        n_l = n_p = 0
        rules.add_license_rule(
            conn, jurisdiction_fips=FL, work_type="*", applies_by="business_location",
            license_needed="business_tax_receipt", license_name="County and city local business tax receipts",
            license_category="business_tax_receipt", agency="County tax collector / city",
            rule_details={"note": "Receipts expire September 30 each year. A DBPR-regulated business that paid where "
                                  "its permanent location is can't be charged by another Florida county or city."},
            source_url=CH205, actor=SEED_ACTOR)
        n_l += 1
        for wt, (need, name, cat, acc, src, note) in LICENSES.items():
            rules.add_license_rule(conn, jurisdiction_fips=FL, work_type=wt, license_needed=need, license_name=name,
                                   license_category=cat, accepted_categories=acc, source_url=src,
                                   rule_details={"note": note} if note else None, actor=SEED_ACTOR)
            n_l += 1
        for wt, (need, name, note) in PERMITS.items():
            rules.add_permit_rule(conn, jurisdiction_fips=FL, work_type=wt, permit_needed=need, permit_name=name,
                                  rule_details={"note": note} if note else None, actor=SEED_ACTOR)
            n_p += 1
        rules.add_permit_rule(conn, jurisdiction_fips=FL, work_type="*", permit_needed="exemption",
                              exemption=HB803_EXEMPTION, source_url=HB803, effective_from="2026-07-01",
                              actor=SEED_ACTOR)
        n_p += 1
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return {"license": n_l, "permit": n_p, "already": False}
