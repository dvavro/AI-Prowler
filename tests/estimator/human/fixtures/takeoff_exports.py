"""Takeoff exports of the same Smith house (spec §5.5, build step 4), in the three layouts the Estimator imports, built from
each program's documented layout (the unit tests in test_takeoff_parity_formats.py use the same layouts). Replace them
with real exports when David has some; keep the file names so the tests pick them up.

* Bluebeam Revu: Markups list > Summary > CSV. Subject is the tool, Label the material, Page Label the sheet, Measurement
  the value with its unit; separate Length / Area / Count columns are sometimes filled instead.
* PlanSwift: Export to Excel by Page. Page, Digitizer Item, Item Number, Qty, Units, Color.
* zzTakeoff: Reports > Export. A title above the header row, a group row above its items with their sum, a total row.

EXPECTED gives every row's name, quantity and unit as the importer reads them, and the trade question each is meant
for; names the importer can't place are listed under "unmapped" there. test_human_fixtures.py checks both.
"""
from __future__ import annotations

from pathlib import Path

HERE = Path(__file__).resolve().parent

BLUEBEAM = (
    "Subject,Label,Page Label,Page Index,Measurement,Length,Area,Count\n"
    "Area Measurement,Concrete Slab,S-101,1,\"1,120.00 sf\",,,\n"
    "Polylength Measurement,Thickened Edge Footing,S-101,1,136' 0\",,,\n"
    "Count Measurement,Anchor Bolts,S-101,1,,,,24\n"
    "Area Measurement,Sod,L-101,7,,,\"1,500 sf\",\n"
    "Cloud,Revision note,A-101,0,,,,\n"
)

PLANSWIFT = (
    "Page,Digitizer Item,Item Number,Qty,Units,Color\n"
    "A-101 First Floor Plan,Floor Area,09-100,1120,SF,Gray\n"
    "A-101 First Floor Plan,Exterior Wall,06-100,136,LF,Blue\n"
    "A-101 First Floor Plan,Interior Wall,06-110,78,LF,Green\n"
    "E-101 Power Plan,Duplex Receptacles,26-100,12,EA,Red\n"
    "E-101 Power Plan,GFCI Receptacles,26-110,3,EA,Red\n"
    "A-301 Roof Plan,Roof Area,07-300,1408,SF,Brown\n"
)

ZZTAKEOFF = (
    "Smith Residence - Takeoff Report\n"
    "\n"
    "Name,Qty,Unit,Sheet\n"
    "Plumbing,7,ea,\n"
    "Toilets,1,ea,P-101\n"
    "Bathroom Sinks,2,ea,P-101\n"
    "Kitchen Sinks,1,ea,P-101\n"
    "Hose Bibs,2,ea,P-101\n"
    "Water Heater,1,ea,P-101\n"
    "Mechanical,8,ea,\n"
    "Supply Registers,6,ea,M-101\n"
    "Return Grilles,2,ea,M-101\n"
    "Total,15,ea,\n"
)

FILES = {"bluebeam_summary.csv": BLUEBEAM, "planswift_export_by_page.csv": PLANSWIFT, "zztakeoff_report.csv": ZZTAKEOFF}


def build(out_dir: Path = HERE) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    out = {}
    for name, text in FILES.items():
        p = out_dir / name
        p.write_text(text, encoding="utf-8", newline="")
        out[name] = p
    return out


if __name__ == "__main__":
    for n, p in build().items():
        print(n, p)
