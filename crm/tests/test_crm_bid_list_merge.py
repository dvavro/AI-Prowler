"""2026-12-15 (David: "We still have duplicate bids for Pressure washing"): opening the bids list merges copies of one
solicitation saved before the dedupe existed - the worked copy stays. No network, no AI."""

import crm_bids
import crm_pwa_bids
from crm_db import transaction

from test_crm_bid_mail import db  # noqa: F401 - the fixture
from test_crm_leads_and_bids import _setup_area, day


def test_list_merges_old_copies(db):
    _setup_area(db)
    page = crm_bids.add_source(db, "Canaveral Port Authority (VendorLink)", "https://a.example/bids",
                               status="approved")["source_id"]
    mail = crm_bids.add_source(db, "VendorLink", "https://www.myvendorlink.com", status="approved",
                               read_method="email_alert")["source_id"]
    keep = crm_bids.save_bid(db, page, {"title": "Pressure Washing Services (IDIQ)", "external_ref": "RFP-27-2",
                                        "agency": "Canaveral Port Authority", "due_at": day(20),
                                        "site_zip": "32720"})["bid_id"]
    with transaction(db) as conn:                         # the email copy, saved before copies were merged
        conn.execute("UPDATE crm_bids SET doc_status = 'read' WHERE bid_id = ?", (keep,))
        conn.execute("INSERT INTO crm_bids (source_id, external_ref, title, agency, status, found_at, due_at,"
                     " area_status) VALUES (?, 'RFP-27-2', 'Pressure Washing Services (IDIQ)',"
                     " 'Canaveral Port Authority', 'found', '2026-12-15T18:23:01', ?, 'unknown')", (mail, day(20)))
    ids = [c["bid_id"] for c in crm_pwa_bids.bids(db, status="all")["bids"] if c["title"].startswith("Pressure")]
    assert ids == [keep]
