"""The Tax collection review's reference taxability rules: what the AI matches an estimate against.

(2026-12-06, David): the Tax collection review checks the tax an estimate collects, per
trade, against the sales-tax rules for the job's zip code. The AI MATCHES the
estimate against this list - it does not invent rules (tax_review.py sends the
list in the prompt and demands STRICT JSON). Every tax_ref below is a real
authority, verified 2026-12-06:

- Fla. Stat. section 212.05(1)(i) taxes nonresidential cleaning services;
- Fla. Admin. Code R. 12A-1.0091 is the rule for cleaning services;
- FL DOR publication GT-800015, "Sales and Use Tax on Cleaning Services", is the
  Department's own statement of what is and isn't taxable;
- Fla. Stat. section 212.05(1)(a) is the general tax on retail sales of tangible
  personal property.

Florida first: David's jobs are in Florida. Any other state gets one honest item
- the local table has nothing for it, so the review says to confirm with that
state's revenue department - the same fallback discipline as the Inspector's
"not in the local table - confirm with the AHJ".

The residential / nonresidential split decides the Florida cleaning rules, and
estimates carry no building-type flag: the review states its assumption
explicitly (tax_review.py), and the owner can set the building type on the
review card before running it.
"""
from __future__ import annotations

# The reference taxability rules: ({id, description, tax_ref} [, note]).
# "tax_ref" is the authority to cite, never a number the AI made up.
FLORIDA_RULES: tuple[dict, ...] = (
    {"id": "fl_rate",
     "description": "Florida's state sales tax rate is 6% on a taxable sale, plus the county's discretionary "
                    "sales surtax on top - the surtax rate varies by county",
     "tax_ref": "Fla. Stat. section 212.05(1)(i)",
     "note": "Name the county from the zip when known. Never state a county surtax rate unless it is confirmed - "
             "the rate must be confirmed with the Florida Department of Revenue."},
    {"id": "fl_nonres_cleaning",
     "description": "Nonresidential cleaning services are TAXABLE: office, warehouse and restaurant janitorial, "
                    "floor waxing, restroom cleaning, and window cleaning on the interior or exterior of a "
                    "nonresidential building (NAICS 561720)",
     "tax_ref": "Fla. Stat. section 212.05(1)(i); Fla. Admin. Code R. 12A-1.0091; "
                "FL DOR GT-800015 'Sales and Use Tax on Cleaning Services'"},
    {"id": "fl_res_cleaning",
     "description": "Residential cleaning is NOT taxable: houses, apartments and condos, and their common areas",
     "tax_ref": "Fla. Stat. section 212.05(1)(i); Fla. Admin. Code R. 12A-1.0091; "
                "FL DOR GT-800015 'Sales and Use Tax on Cleaning Services'"},
    {"id": "fl_carpet_cleaning",
     "description": "Carpet cleaning is NOT taxable",
     "tax_ref": "FL DOR GT-800015 'Sales and Use Tax on Cleaning Services'"},
    {"id": "fl_pressure_cleaning",
     "description": "Pressure cleaning / power washing of a building's exterior or parking lots is NOT taxable, "
                    "even for a commercial building",
     "tax_ref": "FL DOR GT-800015 'Sales and Use Tax on Cleaning Services'"},
    {"id": "fl_supplies_consumed",
     "description": "A cleaning company pays tax on its own supplies and equipment - it is the ultimate consumer, "
                    "so materials it consumes are cost, not a taxable sale",
     "tax_ref": "FL DOR GT-800015 'Sales and Use Tax on Cleaning Services'"},
    {"id": "fl_tangible_goods",
     "description": "Tangible goods sold as part of a job are generally TAXABLE in Florida",
     "tax_ref": "Fla. Stat. section 212.05(1)(a)"},
)

# A state with no local table: the review says so and sends the owner to the authority.
OTHER_STATE_RULES: tuple[dict, ...] = (
    {"id": "other_state",
     "description": "This state is not in the local table - confirm whether the work is taxable, and at what rate, "
                    "with the state's revenue department",
     "tax_ref": "state revenue department"},
)


def tax_reference_items(state_abbr: str | None) -> tuple[dict, ...]:
    """The reference list for the job's state: Florida's, or the confirm-with-the-state fallback."""
    if (state_abbr or "").upper() == "FL":
        return FLORIDA_RULES
    return OTHER_STATE_RULES


def has_local_table(state_abbr: str | None) -> bool:
    """True when the job's state has a reference list (Florida today)."""
    return (state_abbr or "").upper() == "FL"
