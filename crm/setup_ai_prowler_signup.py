"""Set up the website sign-up page as "Try AI Prowler free" and turn it on (Jamie, 2026-12-06).
python setup_ai_prowler_signup.py         turn it on with the AI Prowler words
python setup_ai_prowler_signup.py off     turn it off again
Change the words any time in the AI-Prowler window: Business tab, CRM section, "Page words..."."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import crm_signup  # noqa: E402

TITLE = "Try AI Prowler free"
INTRO = ("AI Prowler is an AI helper for small businesses. It runs on your own computer and keeps your "
         "business in one place.\n"
         "- Jobs, quotes, invoices and routes\n"
         "- Customer messages, follow-ups and a simple CRM\n"
         "- Works on your computer and your phone\n"
         "- We help you get set up")

db = crm_signup.db_path()
if len(sys.argv) > 1 and sys.argv[1] == "off":
    print(crm_signup.set_on(db, False))
else:
    print(crm_signup.save_settings(db, "trial", TITLE, INTRO))
    print(crm_signup.set_on(db, True))
print(crm_signup.page_info(db))
