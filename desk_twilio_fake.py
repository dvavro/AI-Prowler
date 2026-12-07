"""desk_twilio_fake.py — a pretend Twilio for the setup wizard (2026-12-03, David).

"We will need testing for this without actually creating a twillo account."

FakeTwilio is a drop-in `transport` for desk_twilio_api.TwilioClient. It answers the same URLs Twilio does, with
the same shapes and error codes, and keeps its own in-memory account: numbers, toll-free verifications,
supporting documents, usage triggers and error-log alerts. Nothing leaves the PC and nothing is charged.

Used two ways:
  • unit tests drive it step by step (upgrade(), review(), add_alert()) to reach every branch;
  • the wizard's Practice mode uses FakeTwilio(auto=True), where the account upgrades and the texting approval
    moves along by itself as the wizard checks, so the whole flow can be walked through on screen.
"""
from __future__ import annotations

import datetime as dt
import itertools
import re

PRACTICE_SID = "AC" + "0" * 32
PRACTICE_TOKEN = "practice-token"


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _err(status: int, code: int, message: str):
    return status, {"status": status, "code": code, "message": message,
                    "more_info": f"https://www.twilio.com/docs/errors/{code}"}


class FakeTwilio:
    def __init__(self, *, accounts: dict | None = None, auto: bool = False):
        # sid -> {"token", "type", "status", "balance"}
        self.accounts = accounts if accounts is not None else {
            PRACTICE_SID: {"token": PRACTICE_TOKEN, "type": "Trial", "status": "active", "balance": "15.50"}}
        self.auto = auto
        self.numbers: dict = {}            # PN sid -> number record
        self.verifications: dict = {}      # HH sid -> record
        self.documents: dict = {}          # RD sid -> record
        self.triggers: dict = {}           # UT sid -> record
        self.alerts_log: list = []
        self.geo: dict = {}                # iso -> may ring it (Voice geo permissions); US and CA on by default
        # A2P 10DLC (local-number texting)
        self.bundles: dict = {}            # BU sid -> {kind, status, policy_sid, assigned: [sids]}
        self.end_users: dict = {}          # IT sid -> {type, attributes}
        self.trust_docs: dict = {}         # RD sid (Trust Hub) -> {type, attributes}
        self.addresses: dict = {}          # AD sid -> record
        self.brands: dict = {}             # BN sid -> record
        self.services: dict = {}           # MG sid -> {..., numbers: [PN]}
        self.campaigns: dict = {}          # QE sid -> record (with messaging_service_sid)
        self.calls: list = []              # (method, url, data) every request, for tests
        self._seq = itertools.count(1)
        self._looks = {}                   # auto mode: how often something was read

    # ── test / practice controls
    def add_account(self, sid: str, token: str, *, type_: str = "Trial", balance: str = "15.50") -> None:
        self.accounts[sid] = {"token": token, "type": type_, "status": "active", "balance": balance}

    def upgrade(self, sid: str = PRACTICE_SID) -> None:
        self.accounts[sid]["type"] = "Full"
        self.accounts[sid]["balance"] = "20.00"

    def review(self, hh: str, *, approve: bool = True, reason: str = "", code: int | None = None) -> None:
        v = self.verifications[hh]
        v["status"] = "TWILIO_APPROVED" if approve else "TWILIO_REJECTED"
        v["rejection_reason"] = None if approve else (reason or "Opt-in information is not clear")
        v["error_code"] = None if approve else (code or 30513)
        v["edit_allowed"] = not approve

    def review_brand(self, bn: str, *, approve: bool = True, reason: str = "") -> None:
        b = self.brands[bn]
        b["status"] = "APPROVED" if approve else "FAILED"
        b["failure_reason"] = None if approve else (reason or "TAX_ID: the EIN doesn't match the business name")

    def review_campaign(self, qe: str, *, approve: bool = True, reason: str = "") -> None:
        c = self.campaigns[qe]
        c["campaign_status"] = "VERIFIED" if approve else "FAILED"
        c["errors"] = [] if approve else [{"error_code": 30896, "description": reason or
                                           "The message flow doesn't say how customers agree to texts"}]

    def add_alert(self, code: int | str, text: str = "") -> None:
        self.alerts_log.append({"sid": f"NO{next(self._seq):032d}", "error_code": str(code),
                                "alert_text": text or f"error {code}", "date_created": _now(), "log_level": "error"})

    # ── the transport
    def __call__(self, method, url, *, data=None, params=None, files=None, auth=("", "")):
        data = dict(data or {})
        self.calls.append((method, url, data))
        sid, token = auth
        acct = self.accounts.get(sid)
        if acct is None or acct["token"] != token:
            return _err(401, 20003, "Authenticate")
        if acct["status"] != "active":
            return _err(401, 20005, "Account not active")
        path = re.sub(r"^https://[^/]+", "", url)
        host = re.match(r"^https://([^/]+)", url).group(1)
        try:
            return self._route(method, host, path, data, params or {}, files or {}, sid, acct)
        except KeyError as e:
            return _err(404, 20404, f"The requested resource {e} was not found")

    def _route(self, method, host, path, data, params, files, sid, acct):
        base = f"/2010-04-01/Accounts/{sid}"
        if host == "trusthub.twilio.com" or (host == "messaging.twilio.com" and re.match(r"^/v1/(a2p|Services)\b", path)) \
                or (host == "api.twilio.com" and path == base + "/Addresses.json"):
            return self._route_10dlc(method, host, path, data, params, acct)
        if host == "api.twilio.com":
            if not path.startswith(base):
                return _err(403, 20003, "Permission Denied")
            rest = path[len(base):]
            if rest == ".json" and method == "GET":
                if self.auto and acct["type"] == "Trial":
                    n = self._looks["account"] = self._looks.get("account", 0) + 1
                    if n >= 3:                              # practice: "upgraded" by the third check
                        self.upgrade(sid)
                return 200, {"sid": sid, "friendly_name": "My first Twilio account", "status": acct["status"],
                             "type": acct["type"]}
            if rest == "/Balance.json":
                return 200, {"account_sid": sid, "balance": acct["balance"], "currency": "USD"}
            m = re.match(r"^/AvailablePhoneNumbers/US/(TollFree|Local)\.json$", rest)
            if m:
                return 200, {"available_phone_numbers": self._available(m.group(1), params)}
            if rest == "/IncomingPhoneNumbers.json":
                if method == "GET":
                    return 200, {"incoming_phone_numbers": list(self.numbers.values())}
                return self._buy(data, acct)
            m = re.match(r"^/IncomingPhoneNumbers/(PN\w+)\.json$", rest)
            if m:
                rec = self.numbers[m.group(1)]
                if method == "POST":
                    for k, field in (("VoiceUrl", "voice_url"), ("SmsUrl", "sms_url"),
                                     ("StatusCallback", "status_callback")):
                        if k in data:
                            rec[field] = data[k]
                return 200, rec
            if rest == "/Usage/Triggers.json":
                if method == "GET":
                    return 200, {"usage_triggers": list(self.triggers.values())}
                if not data.get("CallbackUrl"):
                    return _err(400, 21609, "Invalid CallbackUrl")
                ut = f"UT{next(self._seq):032d}"
                self.triggers[ut] = {"sid": ut, "friendly_name": data.get("FriendlyName", ""),
                                     "usage_category": data.get("UsageCategory"),
                                     "trigger_value": data.get("TriggerValue"), "recurring": data.get("Recurring"),
                                     "callback_url": data.get("CallbackUrl")}
                return 201, self.triggers[ut]
            return _err(404, 20404, "The requested resource was not found")
        if host == "messaging.twilio.com":
            if path == "/v1/Tollfree/Verifications" and method == "POST":
                return self._verify(data, acct)
            m = re.match(r"^/v1/Tollfree/Verifications/(HH\w+)$", path)
            if m:
                v = self.verifications[m.group(1)]
                if method == "POST":
                    if not v.get("edit_allowed"):
                        return _err(400, 30508, "This verification can't be edited now")
                    v.update(self._fields(data))
                    v.update(status="PENDING_REVIEW", rejection_reason=None, error_code=None, edit_allowed=False)
                    return 200, v
                if self.auto and v["status"] in ("PENDING_REVIEW", "IN_REVIEW"):
                    v["status"] = "IN_REVIEW" if v["status"] == "PENDING_REVIEW" else "TWILIO_APPROVED"
                return 200, v
        if host == "numbers-upload.twilio.com" and path == "/v1/SupportingDocuments" and method == "POST":
            if "File" not in files:
                return _err(400, 20001, "File is required")
            rd = f"RD{next(self._seq):032d}"
            name, content, mime = files["File"]
            self.documents[rd] = {"sid": rd, "friendly_name": data.get("FriendlyName", ""),
                                  "type": data.get("Type", ""), "mime_type": mime, "file_name": name,
                                  "bytes": len(content), "status": "draft"}
            return 201, self.documents[rd]
        if host == "monitor.twilio.com" and path == "/v1/Alerts":
            since = str(params.get("StartDate") or "")
            return 200, {"alerts": [a for a in self.alerts_log if not since or a["date_created"] >= since]}
        m = re.match(r"^/v1/DialingPermissions/Countries/([A-Z]{2})$", path)
        if host == "voice.twilio.com" and m and method == "GET":
            iso = m.group(1)
            return 200, {"iso_code": iso, "low_risk_numbers_enabled": self.geo.get(iso, iso in ("US", "CA")),
                         "high_risk_special_numbers_enabled": False, "high_risk_tollfraud_numbers_enabled": False}
        return _err(404, 20404, "The requested resource was not found")

    # ── A2P 10DLC: Trust Hub bundles, brand, Messaging Service, campaign ─────────────────────────────────────
    PROFILE_POLICY = "RNdfbf3fae0e1107f8aded0e7cead80bf5"
    A2P_POLICY = "RNb0d4771c2c98518d916a3d4cd70a8f8b"

    def _new(self, prefix: str) -> str:
        return f"{prefix}{next(self._seq):032d}"

    def _route_10dlc(self, method, host, path, data, params, acct):
        import json as _json
        if host == "api.twilio.com":                                     # Addresses.json
            if not all(data.get(k) for k in ("CustomerName", "Street", "City", "Region", "PostalCode")):
                return _err(400, 21628, "Address is missing a field")
            ad = self._new("AD")
            self.addresses[ad] = {"sid": ad, **data}
            return 201, self.addresses[ad]
        if host == "trusthub.twilio.com":
            m = re.match(r"^/v1/(CustomerProfiles|TrustProducts)(?:/(BU\w+))?(?:/(EntityAssignments|Evaluations))?$",
                         path)
            if m:
                kind, bu, sub = m.groups()
                if not bu:
                    if method == "GET":
                        return 200, {"results": [b for b in self.bundles.values() if b["kind"] == kind]}
                    if not data.get("Email") or not data.get("PolicySid"):
                        return _err(400, 20001, "Email and PolicySid are required")
                    bu = self._new("BU")
                    self.bundles[bu] = {"sid": bu, "kind": kind, "status": "draft", "policy_sid": data["PolicySid"],
                                        "friendly_name": data.get("FriendlyName", ""), "email": data["Email"],
                                        "assigned": []}
                    return 201, self.bundles[bu]
                b = self.bundles[bu]
                if sub == "EntityAssignments":
                    b["assigned"].append(data.get("ObjectSid", ""))
                    return 201, {"sid": self._new("BV"), "object_sid": data.get("ObjectSid", "")}
                if sub == "Evaluations":
                    probs = self._evaluate(b)
                    return 201, {"sid": self._new("EL"), "status": "noncompliant" if probs else "compliant",
                                 "results": [{"friendly_name": "Business profile", "passed": not probs,
                                              "fields": [{"friendly_name": p, "passed": False,
                                                          "failure_reason": "missing or invalid"} for p in probs]}]}
                if method == "POST" and data.get("Status"):
                    if self._evaluate(b):
                        return _err(400, 22219, "The bundle isn't compliant yet")
                    b["status"] = "pending-review" if not self.auto else "twilio-approved"
                return 200, b
            if path == "/v1/EndUsers" and method == "POST":
                it = self._new("IT")
                self.end_users[it] = {"sid": it, "type": data.get("Type"),
                                      "attributes": _json.loads(data.get("Attributes") or "{}")}
                return 201, self.end_users[it]
            m = re.match(r"^/v1/EndUsers/(IT\w+)$", path)
            if m:
                eu = self.end_users[m.group(1)]
                if method == "POST" and data.get("Attributes"):
                    eu["attributes"] = _json.loads(data["Attributes"])
                return 200, eu
            if path == "/v1/SupportingDocuments" and method == "POST":
                rd = self._new("RD")
                self.trust_docs[rd] = {"sid": rd, "type": data.get("Type"),
                                       "attributes": _json.loads(data.get("Attributes") or "{}")}
                return 201, self.trust_docs[rd]
            return _err(404, 20404, "The requested resource was not found")
        # messaging.twilio.com — brand
        if path == "/v1/a2p/BrandRegistrations" and method == "POST":
            if acct["type"] == "Trial":
                return _err(400, 30476, "A2P registration is not available for trial accounts")
            cp, a2p = self.bundles.get(data.get("CustomerProfileBundleSid")), self.bundles.get(data.get("A2PProfileBundleSid"))
            if not cp or not a2p or cp["status"] == "draft" or a2p["status"] == "draft":
                return _err(400, 21650, "Both bundles must be submitted before registering a brand")
            bn = self._new("BN")
            self.brands[bn] = {"sid": bn, "status": "PENDING", "failure_reason": None, "brand_type": "STANDARD",
                               "customer_profile_bundle_sid": cp["sid"], "a2p_profile_bundle_sid": a2p["sid"],
                               "skip_automatic_sec_vet": data.get("SkipAutomaticSecVet")}
            return 201, self.brands[bn]
        m = re.match(r"^/v1/a2p/BrandRegistrations/(BN\w+)$", path)
        if m:
            b = self.brands[m.group(1)]
            if method == "POST":
                if b["status"] != "FAILED":
                    return _err(400, 21651, "Only a failed brand can be resubmitted")
                b.update(status="PENDING", failure_reason=None)
            elif self.auto and b["status"] in ("PENDING", "IN_REVIEW"):
                b["status"] = "IN_REVIEW" if b["status"] == "PENDING" else "APPROVED"
            return 200, b
        # messaging.twilio.com — Messaging Service and campaign
        if path == "/v1/Services" and method == "POST":
            mg = self._new("MG")
            self.services[mg] = {"sid": mg, "friendly_name": data.get("FriendlyName"), "numbers": [],
                                 "inbound_request_url": data.get("InboundRequestUrl"),
                                 "use_inbound_webhook_on_number": data.get("UseInboundWebhookOnNumber")}
            return 201, self.services[mg]
        m = re.match(r"^/v1/Services/(MG\w+)/PhoneNumbers$", path)
        if m and method == "POST":
            pn = data.get("PhoneNumberSid", "")
            if pn not in self.numbers:
                return _err(400, 21710, "The phone number SID is not valid")
            if any(pn in s["numbers"] for s in self.services.values()):
                return _err(409, 21710, "Phone Number is already in a Messaging Service")
            self.services[m.group(1)]["numbers"].append(pn)
            return 201, {"sid": pn, "service_sid": m.group(1)}
        m = re.match(r"^/v1/Services/(MG\w+)/Compliance/Usa2p/Usecases$", path)
        if m:
            return 200, {"us_app_to_person_usecases": [
                {"code": "LOW_VOLUME", "name": "Low Volume Mixed", "post_approval_required": False},
                {"code": "MIXED", "name": "Mixed", "post_approval_required": False},
                {"code": "CUSTOMER_CARE", "name": "Customer Care", "post_approval_required": False}]}
        m = re.match(r"^/v1/Services/(MG\w+)/Compliance/Usa2p(?:/(QE\w+))?$", path)
        if m:
            mg, qe = m.groups()
            self.services[mg]                                   # KeyError → 404
            if not qe:
                b = self.brands.get(data.get("BrandRegistrationSid", ""))
                if not b or b["status"] != "APPROVED":
                    return _err(400, 21712, "The brand isn't approved yet")
                if len(data.get("Description") or "") < 40 or len(data.get("MessageFlow") or "") < 40:
                    return _err(400, 21718, "Description and MessageFlow must be at least 40 characters")
                samples = data.get("MessageSamples") or []
                if not isinstance(samples, list) or len(samples) < 2:
                    return _err(400, 21719, "At least two message samples are required")
                if any(c["messaging_service_sid"] == mg for c in self.campaigns.values()):
                    return _err(400, 21720, "This Messaging Service already has a campaign")
                qe = self._new("QE")
                self.campaigns[qe] = {"sid": qe, "messaging_service_sid": mg, "campaign_status": "PENDING",
                                      "errors": [], "us_app_to_person_usecase": data.get("UsAppToPersonUsecase"),
                                      "description": data.get("Description"), "message_flow": data.get("MessageFlow"),
                                      "message_samples": samples, "has_embedded_links": data.get("HasEmbeddedLinks"),
                                      "has_embedded_phone": data.get("HasEmbeddedPhone")}
                return 201, self.campaigns[qe]
            c = self.campaigns[qe]
            if method == "DELETE":
                del self.campaigns[qe]
                return 204, {}
            if self.auto and c["campaign_status"] in ("PENDING", "IN_PROGRESS"):
                c["campaign_status"] = "IN_PROGRESS" if c["campaign_status"] == "PENDING" else "VERIFIED"
            return 200, c
        return _err(404, 20404, "The requested resource was not found")

    def _evaluate(self, b) -> list:
        """What the pretend Trust Hub says is missing from a bundle."""
        types = {self.end_users[s]["type"] for s in b["assigned"] if s in self.end_users}
        probs = []
        if b["kind"] == "CustomerProfiles":
            biz = next((self.end_users[s]["attributes"] for s in b["assigned"]
                        if s in self.end_users and self.end_users[s]["type"] == "customer_profile_business_information"),
                       None)
            if biz is None:
                probs.append("Business information")
            elif not biz.get("business_registration_number"):
                probs.append("Business registration number")
            if "authorized_representative_1" not in types:
                probs.append("Authorized representative")
            if not any(s in self.trust_docs for s in b["assigned"]):
                probs.append("Business address")
        else:
            if "us_a2p_messaging_profile_information" not in types:
                probs.append("A2P messaging profile information")
            if not any(s in self.bundles for s in b["assigned"]):
                probs.append("Customer profile")
        return probs

    def _available(self, kind, params):
        n = int(params.get("PageSize") or 5)
        if kind == "TollFree":
            return [{"phone_number": f"+1833555{1000 + i:04d}", "friendly_name": f"(833) 555-{1000 + i:04d}",
                     "locality": "", "region": ""} for i in range(n)]
        area = str(params.get("AreaCode") or "386")
        if area == "000":
            return []
        return [{"phone_number": f"+1{area}555{2000 + i:04d}", "friendly_name": f"({area}) 555-{2000 + i:04d}",
                 "locality": "New Smyrna Beach", "region": "FL"} for i in range(n)]

    def _buy(self, data, acct):
        num = data.get("PhoneNumber", "")
        if not re.match(r"^\+1\d{10}$", num):
            return _err(400, 21421, "PhoneNumber is invalid")
        if acct["type"] == "Trial" and self.numbers:
            return _err(400, 21404, "Trial accounts are allowed only one Twilio number")
        if any(r["phone_number"] == num for r in self.numbers.values()):
            return _err(400, 21422, "PhoneNumber is not available")
        pn = f"PN{next(self._seq):032d}"
        self.numbers[pn] = {"sid": pn, "phone_number": num, "friendly_name": data.get("FriendlyName", ""),
                            "voice_url": data.get("VoiceUrl", ""), "sms_url": data.get("SmsUrl", ""),
                            "status_callback": data.get("StatusCallback", ""),
                            "capabilities": {"voice": True, "sms": True}}
        return 201, self.numbers[pn]

    @staticmethod
    def _fields(data):
        return {"business_name": data.get("BusinessName"), "business_website": data.get("BusinessWebsite"),
                "notification_email": data.get("NotificationEmail"),
                "tollfree_phone_number_sid": data.get("TollfreePhoneNumberSid"),
                "business_registration_number": data.get("BusinessRegistrationNumber"),
                "business_type": data.get("BusinessType"),
                "privacy_policy_url": data.get("PrivacyPolicyUrl"),
                "terms_and_conditions_url": data.get("TermsAndConditionsUrl")}

    def _verify(self, data, acct):
        if acct["type"] == "Trial":
            return _err(400, 30476, "Toll-free verification is not available for trial accounts")
        pn = data.get("TollfreePhoneNumberSid", "")
        if pn not in self.numbers:
            return _err(400, 30470, "The toll-free phone number SID is not valid")
        if not data.get("PrivacyPolicyUrl") or not data.get("TermsAndConditionsUrl"):
            return _err(400, 30493, "Privacy Policy URL and Terms and Conditions URL are required")
        if data.get("BusinessType") != "SOLE_PROPRIETOR" and not data.get("BusinessRegistrationNumber"):
            return _err(400, 30494, "BusinessRegistrationNumber is required for this business type")
        if any(v["tollfree_phone_number_sid"] == pn for v in self.verifications.values()):
            return _err(400, 30480, "A verification already exists for this number")
        hh = f"HH{next(self._seq):032d}"
        self.verifications[hh] = {"sid": hh, "status": "PENDING_REVIEW", "rejection_reason": None,
                                  "error_code": None, "edit_allowed": False, "date_created": _now(),
                                  **self._fields(data)}
        return 201, self.verifications[hh]
