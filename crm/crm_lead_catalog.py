"""
crm_lead_catalog.py - AI Prowler CRM: what every lead source is, how it charges and how its leads reach the CRM
(2026-12-10, spec 9.14). Used by the Lead sources tab (crm_pwa_leadsources.py).

The words here ship with releases (they are not in the database) so they can be corrected as the sites change;
the Change Watch agent (spec 9.12) is meant to keep them current. Prices are "typical" with the month they were
checked - every card says "check the site, prices change". Nothing here buys, signs up or signs in for the owner.

Placeholders in setup steps, filled in by the app from the browser's own address:
  {webhook:<provider>}  the secret web address for that provider (crm_webhooks)
  {request_page}        the company's Request-a-bid page (/crm/request)
"""

from __future__ import annotations

CHECKED = "Dec 2026"

GROUPS = (
    ("free", "Free and your own", "Cost nothing but your time - set these up first."),
    ("per_lead", "Pay per lead", "Sites that sell you homeowners' requests. Leads are often shared with other pros: "
                                 "answer fast."),
    ("ads", "Ads", "You pay for clicks or views; leads come to your phone, website or Request-a-bid page."),
    ("commercial", "Commercial work", "Businesses, property managers and facility networks."),
)

COST_WORDS = {
    "free": "Free",
    "per_lead": "Pay per lead",
    "credits": "Credits - you pick which leads to buy",
    "per_click": "Pay per click / view (ads)",
    "subscription": "Monthly subscription",
    "invite": "Free to join - customers invite you",
    "referral": "Free (or a referral reward you choose)",
}

CONNECTION_WORDS = {
    "webhook": "Live - each lead arrives in the CRM the moment it is sent",
    "zapier": "Through Zapier - a Zap sends each lead to the CRM",
    "email": "Lead emails - the CRM reads the site's lead email when it reaches your inbox",
    "direct": "Direct - it is your own page or phone",
    "api": "Needs the site's API (later)",
    "manual": "By hand - add each lead with + Add a lead",
}

ZAPIER_STEPS = [
    "In Zapier (zapier.com), make a Zap: trigger = this site's new lead (search the site's name in Zapier).",
    "Action = Webhooks by Zapier > POST. URL: {webhook:zapier}",
    "Payload type: JSON. Data: name, phone, email, service, message, zip, cost - and source = {source_key}.",
    "Turn the Zap on and send a test lead: it shows up in Sales and on Today.",
]

_SOURCES = [
    # -- free and your own ------------------------------------------------------------------------------
    {"key": "google_profile", "name": "Google Business Profile", "group": "free", "kind": "organic",
     "reply_minutes": 60, "cost": "free", "connection": ["direct", "manual"], "tags": ["all"],
     "suits": "Every local business - the first thing to set up.",
     "what": "Your free listing on Google Search and Maps: hours, photos, reviews, and buttons to call, text or visit "
             "your website. Most people find local services here.",
     "charges": "Free.", "typical": "",
     "steps": ["Go to business.google.com and claim or create your profile (Google verifies it by postcard, phone or "
               "video).", "Add your services, service area, photos and hours.",
               "Put your Request-a-bid page as the website or booking link: {request_page}",
               "Ask happy customers for reviews (Marketing > Review requests)."],
     "links": [["Google Business Profile", "https://business.google.com"]]},
    {"key": "bid_request", "name": "Request-a-bid page", "group": "free", "kind": "organic", "reply_minutes": 60,
     "cost": "free", "connection": ["direct"], "tags": ["all"],
     "suits": "Everyone - your own lead form; nothing to pay per lead.",
     "what": "Your company's own page where homeowners and businesses ask you for a bid. Every request becomes a lead "
             "here with the reply timer running.",
     "charges": "Free - it runs on your AI-Prowler.", "typical": "",
     "steps": ["Turn it on and set it up on the Request-a-bid page card (top of this tab).",
               "Share the link everywhere: {request_page}",
               "Put the link (or a QR code made from it) on trucks, yard signs, flyers and door hangers."], "links": []},
    {"key": "website", "name": "Our website", "group": "free", "kind": "organic", "reply_minutes": 60, "cost": "free",
     "connection": ["direct"], "tags": ["all"], "suits": "Everyone with a website.",
     "what": "Your own website. Put a \"Request a bid\" button on it so visitors land on your Request-a-bid page.",
     "charges": "Free (hosting is yours).", "typical": "",
     "steps": ["Add the Request-a-bid button code (Request-a-bid page card) to your website."], "links": []},
    {"key": "referral", "name": "Referrals", "group": "free", "kind": "referral", "reply_minutes": 60,
     "cost": "referral", "connection": ["manual"], "tags": ["all"],
     "suits": "Everyone - usually the cheapest and best customers.",
     "what": "Customers who send you their friends and neighbors.",
     "charges": "Free, or a reward you choose (a discount, a gift card).", "typical": "",
     "steps": ["Log who referred whom (Customers > Referral) so you can thank them.",
               "Ask happy customers when the job is done."], "links": []},
    {"key": "nextdoor", "name": "Nextdoor", "group": "free", "kind": "organic", "reply_minutes": 30,
     "cost": "free", "connection": ["email", "zapier", "manual"], "tags": ["cleaning", "home"],
     "suits": "Neighborhood trust - very good for window cleaning, pressure washing, lawn and handyman work.",
     "what": "The neighborhood network. Neighbors ask \"who do you recommend?\" and recommend businesses. A free "
             "business page collects those recommendations; paid ads reach chosen neighborhoods.",
     "charges": "Free business page. Ads (deals, \"get more messages\") with a budget you set.",
     "typical": "Ads can start at a few dollars; you choose the neighborhoods and budget.",
     "steps": ["Claim your free business page at business.nextdoor.com.",
               "Ask customers to recommend you on Nextdoor.",
               "Optional: connect Nextdoor to the CRM through Zapier (Nextdoor has a Zapier app) - steps below."],
     "zapier": True, "links": [["Nextdoor for Business", "https://business.nextdoor.com"]]},
    {"key": "yelp", "name": "Yelp", "group": "free", "kind": "marketplace", "reply_minutes": 15, "cost": "free",
     "connection": ["email", "zapier", "manual"], "tags": ["home", "cleaning"],
     "suits": "Local services with a Yelp page and reviews.",
     "what": "A free business page with reviews. With Request a Quote turned on, customers send you a job request "
             "from your Yelp page. Yelp Ads put you higher in results.",
     "charges": "Free page and Request a Quote. Yelp Ads: pay per click with a budget.", "typical": "",
     "steps": ["Claim your page at biz.yelp.com and turn on Request a Quote.",
               "Yelp's lead emails are read by the CRM automatically once they reach your Service Desk inbox.",
               "Or use Zapier's \"Yelp Leads\" app to send each request straight here - steps below."],
     "zapier": True, "links": [["Yelp for Business", "https://biz.yelp.com"]]},
    {"key": "facebook", "name": "Facebook / Instagram", "group": "ads", "kind": "ad", "reply_minutes": 30,
     "cost": "per_click", "connection": ["zapier", "manual"], "tags": ["all"],
     "suits": "Seasonal offers and recurring services; showing before/after photos.",
     "what": "A free business page, plus ads. Lead Ads show a short form inside Facebook / Instagram; the answers are "
             "the lead.", "charges": "Free page. Ads: pay per click or per view, with a daily budget.", "typical": "",
     "steps": ["Make a Facebook business page (and link Instagram).",
               "For Lead Ads: connect them through Zapier (\"Facebook Lead Ads\" app) - steps below. (A direct "
               "connection needs Meta to approve an app; that is planned for later.)"],
     "zapier": True, "links": [["Meta Business Suite", "https://business.facebook.com"]]},
    # -- pay per lead -----------------------------------------------------------------------------------
    {"key": "google_lsa", "name": "Google Local Services Ads", "group": "per_lead", "kind": "ad",
     "reply_minutes": 15, "cost": "per_lead", "connection": ["email", "manual", "api"], "tags": ["cleaning", "home"],
     "suits": "Home services, once you have Google reviews. Shows the \"Google Guaranteed\" / \"Google Screened\" "
              "badge at the very top of Google.",
     "what": "Ads at the top of Google for local services. People call, message or book you from the ad.",
     "charges": "Pay per lead (a call, message or booking), not per click. Leads that weren't real can be disputed "
                "for a credit.", "typical": "Price per lead depends on your trade and area.",
     "steps": ["Sign up at ads.google.com/local-services-ads (background check and license / insurance check).",
               "Set your weekly budget and service area.",
               "Google's lead emails are read by the CRM when they reach your Service Desk inbox.",
               "Later: a direct Google Ads connection (also fills in what each lead cost and any credits)."],
     "links": [["Local Services Ads", "https://ads.google.com/local-services-ads/"]]},
    {"key": "thumbtack", "name": "Thumbtack", "group": "per_lead", "kind": "marketplace", "reply_minutes": 15,
     "cost": "per_lead", "connection": ["webhook", "email", "manual"], "tags": ["cleaning", "home"],
     "suits": "Cleaning, painting, handyman and other smaller home jobs.",
     "what": "Homeowners post what they need; Thumbtack matches them to pros by budget and preferences.",
     "charges": "Pay per lead: you set your budget and job preferences, and pay when a customer contacts or hires "
                "you.", "typical": "Often about $15-$70 per lead, depending on job type and area (checked "
                                   + CHECKED + ").",
     "steps": ["Sign up as a pro at thumbtack.com/pro.",
               "In your Thumbtack account, open the webhooks setting and add this address for new leads, messages "
               "and reviews: {webhook:thumbtack}",
               "Each new lead then appears here at once with the reply timer running."],
     "links": [["Thumbtack for Pros", "https://www.thumbtack.com/pro"]]},
    {"key": "angi", "name": "Angi (HomeAdvisor)", "group": "per_lead", "kind": "marketplace", "reply_minutes": 15,
     "cost": "per_lead", "connection": ["webhook", "email", "manual"], "tags": ["home"],
     "suits": "Most home trades; high volume and high competition.",
     "what": "The biggest home-services marketplace (Angi and HomeAdvisor are one company now). Leads are sent to you "
             "automatically and usually to other pros too.",
     "charges": "Pay per lead (or an Angi Ads subscription). Leads are shared, so answer within minutes.",
     "typical": "Lead prices depend on the task, the homeowner's location and demand.",
     "steps": ["Sign up at angi.com/pro.",
               "Email crmintegrations@angi.com with your Angi account number and ask them to send your leads to "
               "this address (JSON, no key): {webhook:angi}",
               "Until that is done, Angi's lead emails are read by the CRM when they reach your inbox."],
     "links": [["Angi for Pros", "https://www.angi.com/pro/"]]},
    {"key": "bark", "name": "Bark", "group": "per_lead", "kind": "marketplace", "reply_minutes": 15,
     "cost": "credits", "connection": ["email", "zapier", "manual"], "tags": ["cleaning", "home"],
     "suits": "Small one-off jobs; you read the job before you pay.",
     "what": "Customers post requests; you see the details and choose which ones to buy with credits.",
     "charges": "Credits bought in packs; each lead costs a number of credits.",
     "typical": "About $1.65 a credit; a lead costs 1-20 credits (checked " + CHECKED + ").",
     "steps": ["Sign up as a seller at bark.com.",
               "Bark has no direct connection; use Zapier's \"Bark\" app (New Purchased Bark) - steps below, or "
               "forward Bark's lead emails to your Service Desk inbox."],
     "zapier": True, "links": [["Bark for sellers", "https://www.bark.com/en/us/sellers/"]]},
    {"key": "porch", "name": "Porch", "group": "per_lead", "kind": "marketplace", "reply_minutes": 15,
     "cost": "per_lead", "connection": ["email", "manual"], "tags": ["home"],
     "suits": "Home repair and improvement trades.", "what": "A home-services marketplace that sends you requests.",
     "charges": "Pay per lead.", "typical": "",
     "steps": ["Sign up as a pro at porch.com.", "Forward Porch's lead emails to your Service Desk inbox."],
     "links": [["Porch for Pros", "https://pro.porch.com"]]},
    {"key": "networx", "name": "Networx", "group": "per_lead", "kind": "marketplace", "reply_minutes": 15,
     "cost": "per_lead", "connection": ["email", "manual"], "tags": ["home"],
     "suits": "Contractors who want an extra lead source.",
     "what": "Sends homeowner requests (shared or exclusive) for your trade and area.",
     "charges": "Pay per lead.", "typical": "About $10-$80 per lead (checked " + CHECKED + ").",
     "steps": ["Sign up at networx.com.", "Forward Networx's lead emails to your Service Desk inbox."],
     "links": [["Networx", "https://www.networx.com"]]},
    {"key": "homeguide", "name": "HomeGuide", "group": "per_lead", "kind": "marketplace", "reply_minutes": 15,
     "cost": "per_lead", "connection": ["email", "manual"], "tags": ["home", "cleaning"],
     "suits": "Home services; you see the job before paying.", "what": "Homeowners post jobs; pros send quotes.",
     "charges": "Pay per lead.", "typical": "",
     "steps": ["Sign up at homeguide.com.", "Forward HomeGuide's lead emails to your Service Desk inbox."],
     "links": [["HomeGuide", "https://homeguide.com"]]},
    {"key": "houzz", "name": "Houzz Pro", "group": "per_lead", "kind": "marketplace", "reply_minutes": 60,
     "cost": "subscription", "connection": ["email", "manual"], "tags": ["home"],
     "suits": "Remodelers, designers, landscapers - photo-heavy work.",
     "what": "A photo portfolio and pro directory for home projects.",
     "charges": "Monthly subscription.", "typical": "",
     "steps": ["Sign up at houzz.com/pro.", "Forward Houzz lead emails to your Service Desk inbox."],
     "links": [["Houzz Pro", "https://pro.houzz.com"]]},
    {"key": "hd_pro_referral", "name": "Home Depot Pro Referral", "group": "per_lead", "kind": "marketplace",
     "reply_minutes": 60, "cost": "referral", "connection": ["email", "manual"], "tags": ["home"],
     "suits": "Installation trades.", "what": "The Home Depot sends you install customers.",
     "charges": "No per-lead cost; referrals are tied to your Home Depot purchases / points.", "typical": "",
     "steps": ["Apply on Home Depot's Pro Referral page.", "Forward its emails to your Service Desk inbox."],
     "links": [["Home Depot Pro Referral", "https://www.homedepot.com/c/pro_referral"]]},
    # -- ads --------------------------------------------------------------------------------------------
    {"key": "google_ads", "name": "Google Search ads", "group": "ads", "kind": "ad", "reply_minutes": 60,
     "cost": "per_click", "connection": ["direct"], "tags": ["all"],
     "suits": "Businesses with a website or a Request-a-bid page to send people to.",
     "what": "Text ads on Google search results.", "charges": "Pay per click, with a daily budget.", "typical": "",
     "steps": ["Point the ad at your Request-a-bid page: {request_page}?from=google_ads",
               "Requests that come in through it are counted for Google ads."],
     "links": [["Google Ads", "https://ads.google.com"]]},
    # -- commercial -------------------------------------------------------------------------------------
    {"key": "servicechannel", "name": "ServiceChannel / Fixxbook", "group": "commercial", "kind": "marketplace",
     "reply_minutes": 240, "cost": "invite", "connection": ["email", "manual", "api"], "tags": ["commercial"],
     "suits": "Commercial facility work - retail chains, restaurants, offices: window cleaning, pressure washing, "
              "janitorial, maintenance.",
     "what": "The system many store chains and facility managers use to send work orders to contractors. You list "
             "your company free on Fixxbook; customers invite you, and their work orders arrive by email and in "
             "ServiceChannel's provider app.",
     "charges": "Free to be listed. Customers may charge network fees; ServiceChannel's API for your own system "
                "costs extra.", "typical": "API from about $500 a month for small providers (checked " + CHECKED + ").",
     "steps": ["Make your free Fixxbook profile (fixxbook.com): trades, area, insurance (COI).",
               "Accept invitations from facility customers and complete their onboarding.",
               "Work-order emails reaching your Service Desk inbox show up here as service requests."],
     "links": [["Fixxbook", "https://www.fixxbook.com"], ["ServiceChannel for providers",
                                                           "https://servicechannel.com/providers/"]]},
    {"key": "property_mgr", "name": "Property managers' vendor programs", "group": "commercial", "kind": "bid",
     "reply_minutes": 240, "cost": "free", "connection": ["email", "manual"], "tags": ["commercial"],
     "suits": "Apartments, HOAs, office parks - recurring work.",
     "what": "Property management companies keep lists of approved vendors. Getting on the list brings repeat "
             "work orders.", "charges": "Free to apply; insurance, W-9 and a certificate of insurance are usually "
                                         "needed.", "typical": "",
     "steps": ["Public bids > Bid sites > Find more sites also looks for property managers' vendor programs.",
               "Apply to the ones in your area; add each one as a bid site with its sign-in."], "links": []},
    {"key": "public_bid", "name": "Public bids", "group": "commercial", "kind": "bid", "reply_minutes": 1440,
     "cost": "free", "connection": ["direct"], "tags": ["commercial"],
     "suits": "Government, schools, colleges, utilities and general contractors.",
     "what": "Formal bids (RFP / RFQ / ITB) found by the Bid Scout - see the Public bids tab.",
     "charges": "Free to bid; some bid boards (BidNet, ConstructConnect) have paid plans.", "typical": "",
     "steps": ["Open the Public bids tab."], "links": []},
]

BY_KEY = {s["key"]: s for s in _SOURCES}
ORDER = [s["key"] for s in _SOURCES]


def entry(key: str) -> dict | None:
    """The catalog entry for a source key, or None (an owner's own source)."""
    s = BY_KEY.get(key)
    if not s:
        return None
    out = dict(s)
    if out.get("zapier"):
        out["steps"] = list(out["steps"]) + [x.replace("{source_key}", key) for x in ZAPIER_STEPS]
    out["cost_words"] = COST_WORDS.get(out["cost"], out["cost"])
    out["connection_words"] = [CONNECTION_WORDS[c] for c in out["connection"]]
    out["checked"] = CHECKED if out.get("typical") else ""
    return out


def starter_rows() -> list:
    """(key, name, kind, reply_minutes) for every catalog source - added to crm_lead_sources by the schema."""
    return [(s["key"], s["name"], s["kind"], s["reply_minutes"]) for s in _SOURCES]


def starting_order(trades: list) -> list:
    """Suggested order to try sources for these trades (spec 9.14.5): free first, one pay-per-lead marketplace,
    Google LSA, commercial, then ads."""
    t = " ".join(trades).lower()
    cleaning = any(w in t for w in ("clean", "wash", "janitor", "custod", "gutter", "solar"))
    commercial = any(w in t for w in ("janitor", "custod", "parking", "commercial", "it support", "software"))
    order = ["google_profile", "bid_request", "nextdoor", "yelp", "referral"]
    order += ["thumbtack"] if cleaning or not t else ["angi"]
    order += ["google_lsa"]
    order += ["servicechannel", "property_mgr"] if (cleaning or commercial) else ["property_mgr"]
    order += ["facebook", "google_ads"]
    return order
