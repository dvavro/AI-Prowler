"""The Inspector's reference requirements: the code checklist per construction trade.

(2026-11-18, David): the Inspector started electrical-only; it now reviews every
construction trade on an estimate. The AI MATCHES the estimate against the list
for that trade — it does not invent code sections (inspection_review.py sends the
list in the prompt and demands STRICT JSON). Every code_ref below is a real
section, verified against the Florida Building Code 8th Edition (2023), the
Florida Plumbing and Mechanical Codes, ACI 318-19, or the federal rule named.

2026-12-01 (David: the software is sold nationwide - "the whole inspection must be zip code based and work across
all 50 states"): the Florida codes number their sections like the I-codes they're based on (FBC-R = IRC, FBC-EC =
IECC, FPC = IPC, FMC = IMC), so the section numbers stand for every state; the code NAME comes from the job's state
(trade_code), climate-zone values are worded "for the job's climate zone" (the prompt carries the county and the AI
names the zone), and a few states add items (STATE_EXTRA: California's wildfire rules).
Where a requirement depends on a local amendment or ordinance, the item carries
a "note" saying so, and the AI flags it as 'verify with the AHJ' rather than
asserting it.

Trades with genuinely thin code content get short honest lists — they are not
padded. A trade with no inspection items at all has no list and is named in
NO_CHECKLIST with the reason, so the refusal names the trade instead of
pretending a checklist exists. Service trades are never reviewed: the Inspector
checks construction work against the building code, and a cleaning or detailing
job has no code to check against.
"""
from __future__ import annotations

# The reference requirements per trade: {module_id: ({id, description, code_ref}
# [, note])}. The electrical list is the original 18-item NEC 2020 list, verbatim.
# The wire-gauge limits are 240.4(D) (14/12/10 AWG) with 8 AWG from Table 310.16.
REFERENCE_REQUIREMENTS: dict[str, tuple[dict, ...]] = {
    "electrical": (
        {"id": "afci", "description": "AFCI protection on bedroom and living-area circuits",
         "code_ref": "210.12"},
        {"id": "gfci", "description": "GFCI protection in bathrooms, kitchens, garage, laundry, outdoors,"
                                     " basement/crawl — all 125–250V receptacles in those areas",
         "code_ref": "210.8"},
        {"id": "kitchen_circuits", "description": "Two 20A small-appliance circuits in the kitchen",
         "code_ref": "210.11(C)(1)"},
        {"id": "laundry_circuit", "description": "Dedicated 20A laundry circuit",
         "code_ref": "210.11(C)(2)"},
        {"id": "bathroom_circuit", "description": "Dedicated 20A bathroom circuit",
         "code_ref": "210.11(C)(3)"},
        {"id": "receptacle_spacing", "description": "A receptacle within 6 ft of any point along a wall",
         "code_ref": "210.52(A)"},
        {"id": "tamper_resistant", "description": "Tamper-resistant receptacles",
         "code_ref": "406.12"},
        {"id": "tub_clearance", "description": "No receptacle within 3 ft horizontal / 8 ft vertical of the tub rim",
         "code_ref": "406.9(C)"},
        {"id": "switched_light", "description": "Switch-controlled light in every habitable room, hallway and garage",
         "code_ref": "210.70(A)"},
        {"id": "outdoor_receptacles", "description": "Outdoor receptacle at the front and the back",
         "code_ref": "210.52(E)"},
        {"id": "service_receptacle", "description": "A receptacle within 25 ft of equipment needing service",
         "code_ref": "210.63"},
        {"id": "surge_protection", "description": "Whole-house surge protection device",
         "code_ref": "230.67"},
        {"id": "panel_clearance", "description": "Panel working clearance 30\"W x 36\"D x 6.5'H",
         "code_ref": "110.26"},
        {"id": "panel_directory", "description": "Panel directory labeled",
         "code_ref": "408.4"},
        {"id": "subpanel_grounds", "description": "Neutral and ground separated in subpanels",
         "code_ref": "250.24(A)(5)"},
        {"id": "grounding_electrode", "description": "Grounding electrode system",
         "code_ref": "250.50"},
        {"id": "wire_gauge", "description": "Wire gauge matches the breaker"
                                            " (14 AWG/15A, 12 AWG/20A, 10 AWG/30A, 8 AWG/40A)",
         "code_ref": "240.4(D), Table 310.16"},
        {"id": "smoke_co", "description": "Hardwired interconnected smoke/CO detectors",
         "code_ref": "NFPA 72"},
    ),
    "concrete": (
        {"id": "slab_thickness", "description": "Slab-on-grade at least 3.5 in thick",
         "code_ref": "R506.1"},
        {"id": "vapor_retarder", "description": "6-mil polyethylene vapor retarder under the slab,"
                                                " joints lapped 6 in",
         "code_ref": "R506.2.3"},
        {"id": "concrete_strength", "description": "Concrete strength per Table R402.2"
                                                   " (2,500 psi minimum; 3,000–3,500 psi for garage floors"
                                                   " and exterior concrete)",
         "code_ref": "Table R402.2"},
        {"id": "footing_depth", "description": "Footings bear on undisturbed soil at least 12 in below grade,"
                                               " and below the local frost depth",
         "code_ref": "R403.1.4", "note": "the frost depth is set by the jurisdiction (IRC Table R301.2)"},
        {"id": "footing_size", "description": "Footing width per Table R403.1, at least 6 in thick",
         "code_ref": "R403.1.1"},
        {"id": "slab_reinforcement", "description": "Slab reinforcement at least 0.0018 of the gross concrete area",
         "code_ref": "ACI 318-19 7.6.1.1"},
        {"id": "reinforcement_cover", "description": "Reinforcement cover 3 in where concrete is cast against earth",
         "code_ref": "ACI 318-19 20.5.1"},
        {"id": "drainage", "description": "Grade falls at least 6 in within the first 10 ft away from the foundation",
         "code_ref": "R401.3"},
    ),
    "demolition": (
        {"id": "permit", "description": "Demolition permit from the building department",
         "code_ref": "R105.1"},
        {"id": "asbestos_survey", "description": "Asbestos survey before demolition starts",
         "code_ref": "40 CFR 61.145",
         "note": "the federal NESHAP rule covers facilities; single-family homes are federally exempt,"
                 " but many states and cities still require a survey or affidavit with the"
                 " demolition permit — verify with the AHJ"},
        {"id": "engineering_survey", "description": "Engineering survey of the structure before work starts"
                                                    " (framing, floors, walls, collapse risk)",
         "code_ref": "OSHA 1926.850(a)"},
        {"id": "utility_disconnect", "description": "Water, electric and gas disconnected and capped before demolition",
         "code_ref": "Local ordinance",
         "note": "disconnect requirements and sign-offs vary by jurisdiction and utility —"
                 " verify with the AHJ"},
    ),
    "drywall": (
        {"id": "garage_separation", "description": "Garage separated from the dwelling by 1/2 in gypsum board"
                                                   " on the garage side; 5/8 in Type X under habitable rooms",
         "code_ref": "Table R302.6"},
        {"id": "water_resistant_backer", "description": "Water-resistant gypsum backing board behind tile"
                                                        " in tub and shower areas",
         "code_ref": "R702.3.7"},
        {"id": "tile_backer", "description": "Tile backers in tub and shower areas are cement board,"
                                             " fiber-cement or glass-mat gypsum",
         "code_ref": "R702.4.2"},
        {"id": "fastening", "description": "Fasteners per Table R702.3.5"
                                           " (screws 16 in on center on walls, 12 in on ceilings)",
         "code_ref": "Table R702.3.5"},
    ),
    "fencing": (
        {"id": "pool_barrier_height", "description": "Pool barrier fence at least 4 ft high, no opening passing"
                                                    " a 4 in sphere, bottom gap 2 in or less",
         "code_ref": "R4501.17",
         "note": "only where the fence is a pool barrier"},
        {"id": "pool_gate", "description": "Pool gates open outward, self-close and self-latch, latch release"
                                           " at least 54 in high or on the pool side",
         "code_ref": "R4501.17.1.8",
         "note": "only where the fence is a pool barrier"},
        {"id": "height_setback", "description": "Fence height and setback meet the local ordinance",
         "code_ref": "Local ordinance",
         "note": "height and setback limits vary by city and county — verify with the AHJ"},
    ),
    "flooring": (
        {"id": "subfloor", "description": "Floor sheathing per R503 (thickness and span for the joist spacing)",
         "code_ref": "R503"},
        {"id": "floor_fire_protection", "description": "Floor assemblies protected with a 1/2 in gypsum membrane"
                                                       " or equivalent where required",
         "code_ref": "R501.3",
         "note": "applies where the floor framing is exposed or changed"},
        {"id": "stair_nosings", "description": "Stair nosings project 3/4 in to 1-1/4 in",
         "code_ref": "R311.7.5.3",
         "note": "only where stairs are part of the job"},
    ),
    "framing": (
        {"id": "fastening", "description": "Fasteners per the fastening schedule (Table R602.3(1))",
         "code_ref": "Table R602.3(1)"},
        {"id": "stud_notching", "description": "Studs notched or bored within the R602.6 limits",
         "code_ref": "R602.6"},
        {"id": "headers", "description": "Headers sized per Table R602.7(1) with the required trimmers",
         "code_ref": "R602.7"},
        {"id": "wall_bracing", "description": "Braced wall panels per R602.10",
         "code_ref": "R602.10"},
        {"id": "roof_ties", "description": "Roof-to-wall uplift connections (hurricane ties)"
                                           " for the design wind speed",
         "code_ref": "R802.11"},
        {"id": "trusses", "description": "Trusses built to the engineered shop drawings, with no field alteration",
         "code_ref": "R802.10"},
        {"id": "joist_notching", "description": "Floor joists notched or bored within the R502.8 limits",
         "code_ref": "R502.8"},
    ),
    "hvac": (
        {"id": "sizing", "description": "Equipment sized from a Manual J load calculation (Manual S selection)",
         "code_ref": "M1401.3"},
        {"id": "condensate_disposal", "description": "Condensate drains to an approved point, 3/4 in minimum,"
                                                     " sloped to drain",
         "code_ref": "IMC 307.2.1, 307.2.2"},
        {"id": "condensate_overflow", "description": "Secondary drain or overflow shutoff switch on the condensate pan",
         "code_ref": "IMC 307.2.3"},
        {"id": "duct_insulation", "description": "Ducts outside the conditioned space insulated per the energy code"
                                                 " (R-8 for supply ducts in attics in most editions, R-6 elsewhere)",
         "code_ref": "IECC R403.3"},
        {"id": "duct_leakage", "description": "Duct leakage tested: 4 cfm per 100 sq ft or less"
                                              " with the air handler installed",
         "code_ref": "IECC R403.3"},
        {"id": "ventilation", "description": "Whole-house mechanical ventilation provided",
         "code_ref": "IECC R403.6"},
    ),
    "insulation": (
        {"id": "ceiling_r_value", "description": "Ceiling insulation R-value for the job's climate zone"
                                                 " (e.g. R-38 in zone 2 under the Florida code)",
         "code_ref": "IECC Table R402.1.2 / R402.1.3",
         "note": "the value depends on the climate zone and the adopted IECC edition"},
        {"id": "wall_r_value", "description": "Wood-frame wall insulation R-value for the job's climate zone"
                                              " (e.g. R-13 in zone 2)",
         "code_ref": "IECC Table R402.1.2 / R402.1.3",
         "note": "the value depends on the climate zone and the adopted IECC edition"},
        {"id": "floor_r_value", "description": "Floor insulation over unconditioned space for the job's climate"
                                               " zone (e.g. R-13 in zone 2)",
         "code_ref": "IECC Table R402.1.2 / R402.1.3",
         "note": "the value depends on the climate zone and the adopted IECC edition"},
        {"id": "air_leakage", "description": "Envelope air-sealed and blower-door tested to the adopted code's limit"
                                            " (Florida 7 ACH50; IECC editions 3 to 5 ACH50 by climate zone)",
         "code_ref": "IECC R402.4.1.2"},
        {"id": "eave_baffle", "description": "Baffles keep attic insulation clear of soffit vents",
         "code_ref": "R402.2.3"},
    ),
    "landscaping": (
        {"id": "drainage", "description": "Grade falls at least 6 in within the first 10 ft away from the foundation",
         "code_ref": "R401.3"},
        {"id": "irrigation_backflow", "description": "Irrigation connected through an approved backflow preventer",
         "code_ref": "IPC 608.17", "note": "in a UPC state, the matching UPC backflow section"},
        {"id": "tree_protection", "description": "Protected trees kept or removed only with the local permit",
         "code_ref": "Local ordinance",
         "note": "tree protection rules vary by city and county — verify with the AHJ"},
    ),
    "plumbing": (
        {"id": "drain_slope", "description": "Horizontal drains sloped 1/4 in per ft (2-1/2 in and smaller)"
                                             " or 1/8 in per ft (3–6 in)",
         "code_ref": "704.1"},
        {"id": "trap_seal", "description": "Every fixture trapped with a 2–4 in water seal; no S-traps",
         "code_ref": "1002.4, 1002.3"},
        {"id": "water_pressure", "description": "Static water pressure 80 psi or less, or a pressure-reducing valve fitted",
         "code_ref": "604.8"},
        {"id": "thermal_expansion", "description": "Thermal expansion control (expansion tank) on closed systems",
         "code_ref": "607.3"},
        {"id": "tp_discharge", "description": "T&P relief valve discharge piped to a safe, visible place"
                                              " through an air gap",
         "code_ref": "504.6"},
        {"id": "heater_pan", "description": "Drain pan under a tank water heater where a leak would cause damage",
         "code_ref": "504.7"},
        {"id": "backflow", "description": "Backflow protection at cross-connections (air gaps, vacuum breakers)",
         "code_ref": "608"},
        {"id": "cleanouts", "description": "Cleanouts at the base of stacks, at direction changes over 45 degrees,"
                                           " and within 100 ft spacing",
         "code_ref": "708"},
    ),
    "roofing": (
        {"id": "underlayment", "description": "Underlayment per R905.1.1 (sealed or self-adhering in high-wind"
                                              " areas such as Florida), with an ice barrier at the eaves where"
                                              " the jurisdiction requires one",
         "code_ref": "R905.1.1, R905.1.2"},
        {"id": "shingle_slope", "description": "Asphalt shingles only on slopes of 2:12 or greater",
         "code_ref": "R905.2.2"},
        {"id": "sheathing", "description": "Shingles fastened to solidly sheathed decks",
         "code_ref": "R905.2.1"},
        {"id": "wind_resistance", "description": "Shingles rated for the design wind speed (Table R905.2.6.1)",
         "code_ref": "R905.2.6.1"},
        {"id": "ventilation", "description": "Attic ventilation at least 1 sq ft of net free area per 150 sq ft of attic",
         "code_ref": "R806.2"},
        {"id": "flashing", "description": "Flashing at roof-wall intersections, valleys and penetrations",
         "code_ref": "R903.2"},
        {"id": "drip_edge", "description": "Drip edge at eaves and rakes",
         "code_ref": "R905.2.8.5"},
    ),
    "siding": (
        {"id": "wrb", "description": "Water-resistive barrier behind the siding",
         "code_ref": "R703.2"},
        {"id": "flashing", "description": "Flashing at openings, intersections and penetrations",
         "code_ref": "R703.4"},
        {"id": "fastener_penetration", "description": "Siding fasteners penetrate at least 1-1/2 in into framing",
         "code_ref": "R703.3.4"},
        {"id": "stucco", "description": "Stucco (exterior plaster) applied per R703.7,"
                                        " with a water-resistive barrier behind it",
         "code_ref": "R703.7"},
    ),
    "windows_doors": (
        {"id": "egress", "description": "Bedroom and basement escape openings: 5.7 sq ft clear, 24 in high"
                                        " by 20 in wide, sill no more than 44 in above the floor",
         "code_ref": "R310.2"},
        {"id": "safety_glazing", "description": "Safety glazing in hazardous locations"
                                                " (doors, tub/shower enclosures, low windows)",
         "code_ref": "R308.4"},
        {"id": "fall_protection", "description": "Fall protection on operable windows with sills under 24 in"
                                                 " and more than 72 in above grade",
         "code_ref": "R312.2"},
        {"id": "wind_rating", "description": "Windows and doors tested and labeled for the design wind pressure",
         "code_ref": "R609"},
        {"id": "impact", "description": "Impact-resistant glazing or shutters in wind-borne debris regions",
         "code_ref": "R609.11"},
        {"id": "flashing", "description": "Windows and doors flashed per R703.4",
         "code_ref": "R703.4"},
        {"id": "energy", "description": "Fenestration U-factor and SHGC meet the energy code for the job's climate"
                                        " zone (e.g. zone 2: U-0.40 or less, SHGC 0.25 or less)",
         "code_ref": "IECC Table R402.1.2 / R402.1.3",
         "note": "the limits depend on the climate zone and the adopted IECC edition; northern zones have no"
                 " SHGC limit"},
    ),
    # 2026-11-27 (Jamie): garage doors - wind rating for the door, entrapment protection for the opener
    "garage_doors": (
        {"id": "wind_rating", "description": "Garage door tested and labeled for the design wind pressure",
         "code_ref": "R609.4"},
        {"id": "entrapment", "description": "Automatic opener listed for entrapment protection, with photo eyes"
                                           " mounted no more than 6 in above the floor",
         "code_ref": "UL 325"},
        {"id": "auto_reverse", "description": "Opener reverses when the door hits an object or the photo-eye beam"
                                             " is blocked while closing",
         "code_ref": "16 CFR 1211"},
    ),
    # 2026-12-04 (takeoff parity F8): masonry - anchored brick veneer, adhered stone veneer, block walls
    "masonry": (
        {"id": "veneer_ties", "description": "Anchored veneer tied to the backing: at least one tie per 2.67 sq ft,"
                                             " spaced no more than 32 in across and 24 in up",
         "code_ref": "R703.8.4", "note": "only for anchored (brick) veneer"},
        {"id": "veneer_flashing", "description": "Flashing under the first course above grade and over every"
                                                 " opening, turned up behind the veneer",
         "code_ref": "R703.8.5", "note": "only for anchored (brick) veneer"},
        {"id": "weep_holes", "description": "Weep holes at least 3/16 in across, no more than 33 in apart, right"
                                            " above the flashing",
         "code_ref": "R703.8.6", "note": "only for anchored (brick) veneer"},
        {"id": "lintels", "description": "Veneer over openings carried by a noncombustible lintel sized for the span",
         "code_ref": "R703.8.3"},
        {"id": "adhered_veneer", "description": "Adhered stone veneer over a water-resistive barrier and lath, with a"
                                               " scratch coat, installed to the manufacturer's instructions",
         "code_ref": "R703.12", "note": "only for adhered (stone) veneer"},
        {"id": "masonry_footing", "description": "Masonry walls on a footing sized for the wall and the soil, below"
                                                 " the frost depth",
         "code_ref": "R403.1", "note": "only for new block walls"},
    ),
    # 2026-12-04 (takeoff parity F8): asphalt - the residential code doesn't cover paving; parking lots fall under the
    # 2010 ADA Standards, driveway aprons under the local right-of-way rules
    "asphalt": (
        {"id": "accessible_count", "description": "Enough accessible parking spaces for the lot's total, with at least"
                                                  " one van space for every six accessible spaces",
         "code_ref": "2010 ADA Standards 208.2, 208.2.4", "note": "only for a public or commercial parking lot"},
        {"id": "accessible_size", "description": "Accessible spaces at least 96 in wide (van 132 in, or 96 in with a"
                                                 " 96 in aisle), with a marked access aisle at least 60 in wide",
         "code_ref": "2010 ADA Standards 502.2, 502.3", "note": "only for a public or commercial parking lot"},
        {"id": "accessible_slope", "description": "Accessible spaces and aisles no steeper than 1:48 in any direction",
         "code_ref": "2010 ADA Standards 502.4", "note": "only for a public or commercial parking lot"},
        {"id": "right_of_way", "description": "Driveway apron or curb cut onto a public road permitted by the city,"
                                              " county or state road department",
         "code_ref": "Local ordinance", "note": "apron width, flare and setback rules vary - verify with the AHJ"},
    ),
    # 2026-12-04 (takeoff parity F8): excavation and sitework
    "excavation": (
        {"id": "utility_locate", "description": "Utilities located and marked through the state one-call (811) center"
                                                " before digging",
         "code_ref": "State one-call law", "note": "notice period varies by state - usually 2 to 3 working days"},
        {"id": "trench_protection", "description": "Trenches 5 ft deep or more protected by sloping, shoring or a"
                                                   " trench box",
         "code_ref": "OSHA 29 CFR 1926.652", "note": "only where a trench reaches 5 ft"},
        {"id": "grade_away", "description": "Finished grade falls at least 6 in in the first 10 ft away from the"
                                            " foundation",
         "code_ref": "R401.3"},
        {"id": "fill_compaction", "description": "Fill under footings and slabs placed and compacted in lifts to"
                                                 " engineering practice",
         "code_ref": "R401.2", "note": "only where fill supports a footing or slab"},
        {"id": "stormwater_permit", "description": "Construction stormwater permit and erosion control where an acre"
                                                   " or more is disturbed",
         "code_ref": "Clean Water Act NPDES (EPA Construction General Permit)",
         "note": "many states and cities set lower thresholds - verify"},
    ),
    # 2026-12-23 (David): civil construction - site drainage and utilities
    "civil": (
        {"id": "utility_locate", "description": "Utilities located and marked through the state one-call (811) center"
                                                " before digging",
         "code_ref": "State one-call law", "note": "notice period varies by state - usually 2 to 3 working days"},
        {"id": "trench_protection", "description": "Trenches 5 ft deep or more protected by sloping, shoring or a"
                                                   " trench box, checked daily by a competent person",
         "code_ref": "OSHA 29 CFR 1926.651, 1926.652", "note": "many cities also want an engineer's trench safety plan"},
        {"id": "pipe_bedding", "description": "Pipe bedded and backfilled in compacted lifts to the plans and the pipe"
                                              " standard",
         "code_ref": "ASTM D2321 (plastic), ASTM C1479 (concrete)", "note": "the city's standard details usually govern"},
        {"id": "sewer_test", "description": "New gravity sewer tested for leaks, and plastic pipe for deflection, before"
                                            " it's accepted",
         "code_ref": "ASTM F1417 / local utility standard", "note": "only where sewer is laid"},
        {"id": "water_test", "description": "New water main pressure tested and disinfected before it's put in service",
         "code_ref": "AWWA C600 / C605, C651", "note": "only where water main is laid"},
        {"id": "water_sewer_apart", "description": "Water main and sewer kept the required distance apart where they run"
                                                   " side by side or cross",
         "code_ref": "State drinking-water rules", "note": "distances vary by state - verify"},
        {"id": "stormwater_permit", "description": "Construction stormwater permit and erosion control where an acre"
                                                   " or more is disturbed",
         "code_ref": "Clean Water Act NPDES (EPA Construction General Permit)",
         "note": "many states and cities set lower thresholds - verify"},
        {"id": "right_of_way", "description": "Work in a public road or easement permitted by the city, county or state"
                                              " road department, with traffic control",
         "code_ref": "Local ordinance / MUTCD Part 6", "note": "only where the work touches a public road"},
    ),
    # 2026-12-04 (takeoff parity F8): structural steel
    "steel": (
        {"id": "engineered_design", "description": "Beam and column sizes, connections and base plates match the"
                                                   " engineer's sealed drawings",
         "code_ref": "R301.1.3 / IBC 1603"},
        {"id": "aisc_design", "description": "Structural steel designed, fabricated and erected to AISC 360",
         "code_ref": "IBC 2205.1"},
        {"id": "special_inspection", "description": "Special inspection of high-strength bolting and welding where the"
                                                    " building code requires it",
         "code_ref": "IBC 1705.2", "note": "commercial work; most single beams in houses need none"},
        {"id": "fire_protection", "description": "Steel in a fire-rated assembly protected per the listed design",
         "code_ref": "IBC 704", "note": "only where the plans call for a rating"},
    ),
}

# Construction trades deliberately WITHOUT a reference list: the trade has no
# building-code inspection items to check an estimate against. Painting is the
# only one: the EPA lead Renovation, Repair and Painting rule governs work
# practices and certification on pre-1978 homes, not an inspection checklist.
NO_CHECKLIST = {
    "painting": ("painting has no building-code inspection requirements — the only code-adjacent rule"
                 " is the EPA lead Renovation, Repair and Painting rule (40 CFR 745) for pre-1978 homes,"
                 " which governs work practices and certification, not an inspection checklist"),
}

# The code each trade is checked against, for the Inspector's system prompt.
TRADE_CODE = {
    "asphalt": "local right-of-way ordinances and the 2010 ADA Standards for Accessible Design",
    "concrete": "the Florida Building Code and ACI 318",
    "demolition": "the Florida Building Code and the federal asbestos NESHAP",
    "drywall": "the Florida Building Code",
    "electrical": "the National Electrical Code (NEC)",
    "fencing": "the Florida Building Code",
    "flooring": "the Florida Building Code",
    "framing": "the Florida Building Code",
    "hvac": "the Florida Mechanical Code and the Florida Energy Code",
    "insulation": "the Florida Energy Code",
    "landscaping": "the Florida Building Code and the Florida Plumbing Code",
    "masonry": "the Florida Building Code",
    "excavation": "the Florida Building Code, OSHA's excavation rules and Florida's one-call law (Ch. 556, F.S.)",
    "steel": "the Florida Building Code and AISC 360",
    "civil": "the city's or county's utility and drainage standards, FDOT's specifications where a road is touched, OSHA's excavation"
             " rules and Florida's one-call law (Ch. 556, F.S.)",
    "plumbing": "the Florida Plumbing Code",
    "roofing": "the Florida Building Code",
    "siding": "the Florida Building Code",
    "windows_doors": "the Florida Building Code and the Florida Energy Code",
    "garage_doors": "the International Residential Code (IRC), UL 325 and the federal opener safety rule (16 CFR 1211)",
}


# ------------------------------------------------------------------ permitting (2026-12-01, David)
# "when running the inspection review, have it perform a permitting requirements review for the listed zip code".
# The same call reviews these for the job's zip / city / county: who issues the permit, whether this work needs one,
# what goes with the application. Every id starts "permit_" - that's how the checklist tells them apart (group
# "permit"). Like the code items, the AI matches these, it doesn't add others; anything local is "verify with the AHJ".

# Florida (the state the zip lookup says the job is in)
PERMIT_REQUIREMENTS: tuple[dict, ...] = (
    {"id": "permit_authority", "description": "Permitting office for this zip code: the city's building department"
                                              " when the address is inside city limits, otherwise the county's",
     "code_ref": "FBC-B 105", "note": "name the likely office for this zip and say to confirm the address is in"
                                      " or out of city limits"},
    {"id": "permit_required", "description": "A building permit is required for this work before it starts",
     "code_ref": "FBC-B 105.1"},
    {"id": "permit_exemption", "description": "Whether this work is exempt from a permit here (the state's exempt"
                                              " list and any local exemption the jurisdiction has adopted)",
     "code_ref": "FBC-B 105.2", "note": "local exemptions vary - flag, don't assert"},
    {"id": "permit_fee", "description": "A permit fee is on the estimate when a permit is needed",
     "code_ref": "local fee schedule", "note": "flag a sample price - the fee comes from the jurisdiction"},
    {"id": "permit_contractor", "description": "The permit is pulled by a contractor licensed for this work, or by"
                                               " the owner as an owner-builder",
     "code_ref": "F.S. 489.103"},
    {"id": "permit_noc", "description": "A Notice of Commencement recorded and posted on site when the contract is"
                                        " over the statutory amount",
     "code_ref": "F.S. 713.13"},
)

# extra permit items for the trades whose products need a Florida product approval (windows, doors, roofs ...)
PERMIT_TRADE_EXTRA: dict[str, tuple[dict, ...]] = {
    "windows_doors": (
        {"id": "permit_product_approval", "description": "Florida Product Approval (FL#) or Miami-Dade NOA for"
                                                         " each window and door, with its install instructions,"
                                                         " submitted with the permit and kept on site",
         "code_ref": "Rule 61G20-3, F.A.C."},
        {"id": "permit_drawings", "description": "Same-size replacement in the same opening needs no sealed"
                                                 " drawings; a new or resized opening is structural work and does",
         "code_ref": "FBC-B 107.1.1"},
    ),
    "roofing": (
        {"id": "permit_product_approval", "description": "Florida Product Approval for the roof covering and"
                                                         " underlayment, submitted with the permit",
         "code_ref": "Rule 61G20-3, F.A.C."},
    ),
    "siding": (
        {"id": "permit_product_approval", "description": "Florida Product Approval for the siding and soffit,"
                                                         " submitted with the permit",
         "code_ref": "Rule 61G20-3, F.A.C."},
    ),
    "garage_doors": (
        {"id": "permit_product_approval", "description": "Florida Product Approval (FL#) or Miami-Dade NOA for the"
                                                         " garage door, submitted with the permit and kept on site",
         "code_ref": "Rule 61G20-3, F.A.C."},
    ),
}


# 2026-12-01 (David: "this SW will be sold nationwide"): the lists above are FLORIDA's (FL#, F.S. 489 / 713,
# FBC). Every other state gets the IRC-based list below - the IRC as the state or city adopted it, with licensing and
# lien notices "as the state requires" - and Texas adds the TDI windstorm program for its coastal counties.

PERMIT_REQUIREMENTS_US: tuple[dict, ...] = (
    {"id": "permit_authority", "description": "Permitting office for this zip code: the city's building department"
                                              " when the address is inside city limits, otherwise the county's (some"
                                              " states also permit at the state level)",
     "code_ref": "IRC R105 (as adopted)", "note": "name the likely office for this zip and say to confirm the address"
                                                  " is in or out of city limits"},
    {"id": "permit_required", "description": "A building permit is required for this work before it starts",
     "code_ref": "IRC R105.1 (as adopted)"},
    {"id": "permit_exemption", "description": "Whether this work is exempt from a permit here (the adopted code's"
                                              " exempt list and any local exemption)",
     "code_ref": "IRC R105.2 (as adopted)", "note": "local exemptions vary - flag, don't assert"},
    {"id": "permit_fee", "description": "A permit fee is on the estimate when a permit is needed",
     "code_ref": "local fee schedule", "note": "flag a sample price - the fee comes from the jurisdiction"},
    {"id": "permit_contractor", "description": "The permit is pulled by a contractor licensed or registered for this"
                                               " work where the state or city requires it, or by the owner",
     "code_ref": "state contractor licensing", "note": "licensing varies by state and city - flag, don't assert"},
    {"id": "permit_lien_notice", "description": "Any lien or job-start notice the state requires (a notice of"
                                                " commencement, preliminary notice or homeowner lien disclosure)",
     "code_ref": "state lien law", "note": "varies by state - flag when it may apply"},
)

PERMIT_TRADE_EXTRA_US: dict[str, tuple[dict, ...]] = {
    "windows_doors": (
        {"id": "permit_product_label", "description": "Windows and doors labeled for the design wind pressure, and"
                                                      " NFRC-labeled U-factor and SHGC for the energy code; in"
                                                      " wind-borne debris regions, impact rated or protected",
         "code_ref": "IRC R609, N1102.3 (IECC)"},
        {"id": "permit_drawings", "description": "Same-size replacement in the same opening usually needs no"
                                                 " drawings; a new or resized opening is structural work and does",
         "code_ref": "IRC R106.1 (as adopted)"},
    ),
    "roofing": (
        {"id": "permit_product_label", "description": "Roof covering labeled and installed for the design wind speed,"
                                                      " per the manufacturer's instructions",
         "code_ref": "IRC R905"},
    ),
    "siding": (
        {"id": "permit_product_label", "description": "Siding labeled and fastened for the design wind pressure, per"
                                                      " the manufacturer's instructions",
         "code_ref": "IRC R703"},
    ),
    "garage_doors": (
        {"id": "permit_product_label", "description": "Garage door labeled for the design wind pressure (and impact"
                                                      " rated in wind-borne debris regions)",
         "code_ref": "IRC R609.4"},
    ),
}

# Texas: the TDI windstorm program covers the first-tier coastal counties (and part of Harris County)
TX_WINDSTORM_TRADES = ("windows_doors", "roofing", "siding", "garage_doors")
TX_WINDSTORM = {"id": "permit_windstorm", "description": "In the Texas coastal counties covered by the TDI windstorm"
                                                       " program: TDI-evaluated products, a windstorm inspection and"
                                                       " the certificate of compliance (WPI-8)",
                "code_ref": "Tex. Ins. Code ch. 2210", "note": "only in the covered coastal areas - say whether this"
                                                               " zip is in one, or to verify"}


def permit_requirements(module_id: str, state_abbr: str | None = "FL") -> tuple[dict, ...]:
    """The permitting items the Inspector reviews for a trade in a state: Florida's own list (FL#, F.S. 489 / 713),
    or the IRC-based list everywhere else (an unknown state too), plus Texas's windstorm item on the coast trades."""
    state = (state_abbr or "").strip().upper()
    if state == "FL":
        return PERMIT_REQUIREMENTS + PERMIT_TRADE_EXTRA.get(module_id, ())
    out = PERMIT_REQUIREMENTS_US + PERMIT_TRADE_EXTRA_US.get(module_id, ())
    if state == "TX" and module_id in TX_WINDSTORM_TRADES:
        out += (TX_WINDSTORM,)
    return out


# ------------------------------------------------------------------ any state (2026-12-01)
# The model code each trade is checked against outside Florida, "as adopted" in the job's state - the Inspector names
# the edition the state (or, where there's no statewide code, the city or county) has adopted, and flags it to verify.
TRADE_CODE_US = {
    "asphalt": "local right-of-way ordinances and the 2010 ADA Standards for Accessible Design",
    "concrete": "the International Residential Code (IRC) and ACI 318",
    "demolition": "the International Residential Code (IRC) and the federal asbestos NESHAP",
    "drywall": "the International Residential Code (IRC)",
    "electrical": "the National Electrical Code (NEC)",
    "fencing": "the International Residential Code (IRC) and local ordinances",
    "flooring": "the International Residential Code (IRC)",
    "framing": "the International Residential Code (IRC)",
    "hvac": "the International Residential Code (IRC) mechanical chapters, the International Mechanical Code (IMC)"
            " and the International Energy Conservation Code (IECC)",
    "insulation": "the International Energy Conservation Code (IECC)",
    "landscaping": "the International Residential Code (IRC) and the plumbing code",
    "masonry": "the International Residential Code (IRC)",
    "excavation": "the International Residential Code (IRC), OSHA's excavation rules and the state one-call law",
    "steel": "the International Building Code (IBC) or IRC and AISC 360",
    "civil": "the city's or utility's standard specifications and details, the state road department's where a road is touched, the state's"
             " drinking-water and wastewater rules, OSHA's excavation rules and the state one-call law",
    "plumbing": "the plumbing code (the International Plumbing Code, IPC, or in some states the Uniform Plumbing"
                " Code, UPC - the section numbers here are the IPC's; in a UPC state cite the matching UPC section)",
    "roofing": "the International Residential Code (IRC)",
    "siding": "the International Residential Code (IRC)",
    "windows_doors": "the International Residential Code (IRC) and the International Energy Conservation Code (IECC)",
    "garage_doors": "the International Residential Code (IRC), UL 325 and the federal opener safety rule (16 CFR 1211)",
}


def trade_code(module_id: str, state_abbr: str | None = "FL", state_name: str | None = None) -> str:
    """The code a trade is checked against in a state: Florida's own codes, or the model code as adopted there."""
    state = (state_abbr or "").strip().upper()
    if state == "FL":
        return TRADE_CODE.get(module_id, "the Florida Building Code")
    base = TRADE_CODE_US.get(module_id, "the International Residential Code (IRC)")
    if state:
        return f"{base}, as adopted in {state_name or state} (with its state and local amendments)"
    return f"{base}, as adopted in the job's state (the state is unverified)"


# Items a state adds to a trade's list. California: the wildfire (wildland-urban interface) rules for roofs, siding
# and windows in a Fire Hazard Severity Zone (California Residential Code R337).
STATE_EXTRA: dict[str, dict[str, tuple[dict, ...]]] = {
    "CA": {
        "roofing": ({"id": "ca_wui_roof", "description": "In a Fire Hazard Severity Zone: a Class A roof and"
                                                         " ember-resistant vents",
                     "code_ref": "CRC R337.5, R337.6",
                     "note": "only where the address is in a mapped Fire Hazard Severity Zone - verify"},),
        "siding": ({"id": "ca_wui_siding", "description": "In a Fire Hazard Severity Zone: noncombustible or"
                                                          " ignition-resistant exterior wall covering",
                    "code_ref": "CRC R337.7",
                    "note": "only where the address is in a mapped Fire Hazard Severity Zone - verify"},),
        "windows_doors": ({"id": "ca_wui_glazing", "description": "In a Fire Hazard Severity Zone: multipane glazing"
                                                                  " with at least one tempered pane (or a fire-rated"
                                                                  " assembly), and compliant exterior doors",
                           "code_ref": "CRC R337.8",
                           "note": "only where the address is in a mapped Fire Hazard Severity Zone - verify"},),
    },
}


# What the review settles about the place first (ids "jurisdiction_", shown at the top of the checklist): which code
# editions are in force at this address, the county's climate zone (energy trades) and the location's design loads
# (structural and envelope trades). The app has no table of these for every state - the AI names them for this zip
# and county, and they're always worded to verify.
ENERGY_TRADES = ("insulation", "hvac", "windows_doors", "roofing")
LOAD_TRADES = ("concrete", "framing", "roofing", "siding", "windows_doors", "garage_doors", "masonry",
               "excavation", "steel")


def jurisdiction_requirements(module_id: str) -> tuple[dict, ...]:
    """The jurisdiction items for a trade: the codes in force, plus climate zone and design loads where they matter."""
    out = ({"id": "jurisdiction_codes", "description": "The code editions in force for this trade at this address"
                                                       " (the state's adoption, or the city's or county's own where"
                                                       " the state has no statewide code), with any local amendments"
                                                       " that matter here",
            "code_ref": "state / local adoption",
            "note": "name the editions and say they must be confirmed with the building department"},)
    if module_id in ENERGY_TRADES:
        out += ({"id": "jurisdiction_climate_zone", "description": "The energy code climate zone for this county",
                 "code_ref": "IECC Table R301.1",
                 "note": "name the zone (e.g. 2A) the county is in; the energy items use it"},)
    if module_id in LOAD_TRADES:
        out += ({"id": "jurisdiction_design_loads", "description": "The location's design criteria: wind speed and"
                                                                   " whether it's a wind-borne debris (hurricane)"
                                                                   " region, ground snow load, frost depth and"
                                                                   " seismic design category",
                 "code_ref": "IRC Table R301.2",
                 "note": "set by the jurisdiction - give the known values for the area and say to verify"},)
    return out


def code_requirements(module_id: str, state_abbr: str | None = "FL") -> tuple[dict, ...]:
    """A trade's code items for a state: the trade's list plus any the state adds."""
    state = (state_abbr or "").strip().upper()
    return REFERENCE_REQUIREMENTS[module_id] + STATE_EXTRA.get(state, {}).get(module_id, ())


def reviewable_trades() -> list[str]:
    """The module_ids with a reference list, sorted."""
    return sorted(REFERENCE_REQUIREMENTS)


def has_references(module_id: str) -> bool:
    """True when the trade has a reference list to check an estimate against."""
    return module_id in REFERENCE_REQUIREMENTS
