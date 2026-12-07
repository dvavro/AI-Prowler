# Human-style test fixtures — the Smith residence as a full plan set

Made by `make_fixtures.py` (from `plans.py` and `takeoff_exports.py`); no PDF library needed. What the plan engine
and the takeoff importer read from them is recorded in `expected.json`, and `..\test_human_fixtures.py` checks it on
every Estimator run. To change a fixture: edit `plans.py` / `takeoff_exports.py`, run `make_fixtures.py`, then record
(`set HUMAN_FIXTURES_RECORD=1` and run `run_tests_estimator.bat -k human_fixtures`) and read the diff of
`expected.json` before keeping it.

The house: 40 x 28 ft, five rooms, 6 in walls, 1/4" = 1'-0" (site sheets 1" = 20'-0"). `plans.DESIGN` holds the
hand take-off.

## Plan sets (one PDF per auto-run trade group, spec §5.5)

| File | Sheets | By hand | Engine reads (expected.json) |
|---|---|---|---|
| `smith_set_A.pdf` | A-101 floor plan, A-201 elevations, A-301 roof plan | 1,120 sq ft gross; rooms 1,048 sq ft net of walls; roof 44 x 32 = 1,408 sq ft plan, hip, 6/12, ridge 12 ft | rooms 5 / 1,048.25 sq ft; walls 28 faces / 500 ft; A-201 1 of 2 elevations (360 sq ft); A-301 roof outline 1,408 sq ft (4 facets) |
| `smith_set_S.pdf` | S-101 foundation, S-201 framing | slab 1,120 sq ft, footing 136 lf, 24 anchor bolts | slab 1,120 sq ft; anchor bolts 24; framing as A-101 |
| `smith_set_E.pdf` | E-101 power, E-102 lighting | 12 duplex, 3 GFCI, 1 thermostat, 3 smoke detectors | all exact |
| `smith_set_P.pdf` | P-101 plumbing | WC 1, LAV 2, TUB 1, KS 1, WH 1, HB 2 | all exact |
| `smith_set_M.pdf` | M-101 mechanical | SR 6, RG 2, thermostat 1 | all exact |
| `smith_set_CL.pdf` | C-101 site, L-101 landscape | lot 9,600 sq ft, driveway 600 sq ft, sod 1,500 sq ft, 8 shrubs, 2 trees | C-101: house 1,120 sq ft, driveway (concrete) 600 sq ft - the lot line isn't an area to price; sod 1,500 sq ft; shrubs 8; trees 2 |
| `smith_set_D.pdf` | D-101 demolition | remove 24 lf wall, 432 sq ft flooring | living room 411.25 sq ft net; walls 12 faces / 300 ft |

The engine findings these fixtures turned up (spec §12, F1–F6) were fixed on 2026-12-04, and expected.json re-recorded;
tests\estimator\unit\test_human_fixture_findings.py keeps each one fixed. (S-101 had 20 AB marks drawn for a design of
24; it now has 24.)

## Takeoff exports (spec §5.5; replace with real exports when David has them, same names)

| File | Layout | Rows | Placed on a trade question | Listed unmatched |
|---|---|---|---|---|
| `bluebeam_summary.csv` | Markups Summary CSV | 4 (+1 cloud skipped) | slab, footing (concrete), sod (landscaping) | Anchor Bolts |
| `planswift_export_by_page.csv` | Export by Page | 6 | all six: floor area (flooring), exterior and interior wall (framing), duplex and GFCI (electrical), roof area (roofing, on A-301) | none |
| `zztakeoff_report.csv` | Report CSV with a title line, group rows and a total | 7 (the Plumbing and Mechanical group rows and the total skipped) | toilets, sinks, kitchen sinks, hose bibs (plumbing), supply registers, return grilles (HVAC) | Water Heater (a choice in Plumbing, not a count) |

The zzTakeoff CSV found a bug, fixed 2026-12-04: its one-cell title line was read as the header, so the import
couldn't find the columns (`takeoff_import._csv_table`).
