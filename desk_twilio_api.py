"""desk_twilio_api.py — the small Twilio REST client the Twilio setup wizard uses (2026-12-03, David).

Spec: "AI-Prowler Phone Service (Twilio ISV) - Design Spec.md" → "Own-Twilio AI wizard".

Only what the wizard needs: read the account and its balance, find and buy a number, point its webhooks (calls,
texts and the call status callback) at AI-Prowler, read whether the account may ring a country (call transfers),
submit and read a toll-free verification, upload a supporting document, create a spending alert and read Twilio's
error log (error 95250 = natural voice refused).

Every request goes through one `transport` function, so tests (and the wizard's practice mode) swap in the fake
Twilio in desk_twilio_fake.py and no real account is ever needed:

    transport(method, url, *, data=None, params=None, files=None, auth=(user, password)) -> (status, dict)

Nothing here prints or logs the auth token.
"""
from __future__ import annotations

import base64
import json
import mimetypes
import uuid
from pathlib import Path

API = "https://api.twilio.com/2010-04-01"
MESSAGING = "https://messaging.twilio.com/v1"
UPLOAD = "https://numbers-upload.twilio.com/v1"
MONITOR = "https://monitor.twilio.com/v1"
VOICE = "https://voice.twilio.com/v1"
TRUSTHUB = "https://trusthub.twilio.com/v1"

TIMEOUT = 30


class TwilioError(Exception):
    """Twilio said no. .status (HTTP), .code (Twilio error code), .message (Twilio's words)."""

    def __init__(self, status: int, message: str, code: int | str | None = None, more_info: str = ""):
        self.status, self.code, self.message, self.more_info = int(status or 0), code, message or "", more_info or ""
        super().__init__(f"Twilio error {code or status}: {self.message}")


def _encode_form(data: dict | None) -> bytes:
    """Form-encode; a list value repeats the key (Twilio's way of sending lists)."""
    import urllib.parse
    pairs = []
    for k, v in (data or {}).items():
        if v is None:
            continue
        for item in (v if isinstance(v, (list, tuple)) else [v]):
            pairs.append((k, "true" if item is True else "false" if item is False else str(item)))
    return urllib.parse.urlencode(pairs).encode()


def _multipart(data: dict | None, files: dict) -> tuple[bytes, str]:
    boundary = "----aiprowler" + uuid.uuid4().hex
    out = []
    for k, v in (data or {}).items():
        out.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    for k, (name, content, mime) in files.items():
        out.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{name}\"\r\n"
                   f"Content-Type: {mime}\r\n\r\n".encode() + content + b"\r\n")
    out.append(f"--{boundary}--\r\n".encode())
    return b"".join(out), f"multipart/form-data; boundary={boundary}"


def http_transport(method, url, *, data=None, params=None, files=None, auth=("", "")):  # pragma: no cover - network
    """The real thing: urllib, HTTP Basic auth. Returns (status, json dict)."""
    import urllib.error
    import urllib.parse
    import urllib.request
    if params:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
    headers = {"Authorization": "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode(),
               "Accept": "application/json"}
    body = None
    if files:
        body, ctype = _multipart(data, files)
        headers["Content-Type"] = ctype
    elif method != "GET":
        body = _encode_form(data)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            raw = r.read() or b"{}"
            return r.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


class TwilioClient:
    def __init__(self, account_sid: str, auth_token: str, transport=None):
        self.sid = (account_sid or "").strip()
        self._auth = (self.sid, auth_token or "")
        self._t = transport or http_transport

    def __repr__(self):                       # never show the token
        return f"TwilioClient({self.sid})"

    # ── plumbing
    def _call(self, method, url, *, data=None, params=None, files=None) -> dict:
        try:
            status, body = self._t(method, url, data=data, params=params, files=files, auth=self._auth)
        except TwilioError:
            raise
        except Exception as e:  # noqa: BLE001 - network trouble reads as a plain message
            raise TwilioError(0, f"couldn't reach Twilio ({type(e).__name__}: {e})") from None
        body = body if isinstance(body, dict) else {}
        if not 200 <= int(status) < 300:
            raise TwilioError(status, body.get("message") or body.get("detail") or f"HTTP {status}",
                              body.get("code"), body.get("more_info", ""))
        return body

    def _acct(self, path: str) -> str:
        return f"{API}/Accounts/{self.sid}{path}"

    # ── account
    def account(self) -> dict:
        """{'sid', 'friendly_name', 'status': active|suspended|closed, 'type': Trial|Full}"""
        return self._call("GET", self._acct(".json"))

    def balance(self) -> dict:
        return self._call("GET", self._acct("/Balance.json"))

    # ── numbers
    def available_numbers(self, kind: str = "toll_free", area_code: str = "", limit: int = 5) -> list:
        path = "/AvailablePhoneNumbers/US/" + ("TollFree.json" if kind == "toll_free" else "Local.json")
        params = {"PageSize": int(limit), "SmsEnabled": "true", "VoiceEnabled": "true"}
        if kind != "toll_free" and area_code:
            params["AreaCode"] = area_code
        return list(self._call("GET", self._acct(path), params=params).get("available_phone_numbers") or [])[:limit]

    def buy_number(self, phone_number: str, *, voice_url: str = "", sms_url: str = "", status_url: str = "",
                   name: str = "") -> dict:
        data = {"PhoneNumber": phone_number, "FriendlyName": name or "AI-Prowler"}
        if voice_url:
            data.update(VoiceUrl=voice_url, VoiceMethod="POST")
        if sms_url:
            data.update(SmsUrl=sms_url, SmsMethod="POST")
        if status_url:                       # the call status callback (Voice spec: missed / dropped calls logged)
            data.update(StatusCallback=status_url, StatusCallbackMethod="POST")
        return self._call("POST", self._acct("/IncomingPhoneNumbers.json"), data=data)

    def get_number(self, pn_sid: str) -> dict:
        return self._call("GET", self._acct(f"/IncomingPhoneNumbers/{pn_sid}.json"))

    def update_number(self, pn_sid: str, *, voice_url: str, sms_url: str, status_url: str = "") -> dict:
        data = {"VoiceUrl": voice_url, "VoiceMethod": "POST", "SmsUrl": sms_url, "SmsMethod": "POST"}
        if status_url:
            data.update(StatusCallback=status_url, StatusCallbackMethod="POST")
        return self._call("POST", self._acct(f"/IncomingPhoneNumbers/{pn_sid}.json"), data=data)

    # ── voice: may this account ring a country? (transfers to a cell phone — Voice spec, Server account setup)
    def dialing_permission(self, iso: str = "US") -> dict:
        """{'iso_code', 'low_risk_numbers_enabled', 'high_risk_special_numbers_enabled', …}"""
        return self._call("GET", f"{VOICE}/DialingPermissions/Countries/{iso.upper()}")

    def list_numbers(self) -> list:
        return list(self._call("GET", self._acct("/IncomingPhoneNumbers.json"),
                               params={"PageSize": 50}).get("incoming_phone_numbers") or [])

    # ── toll-free verification (texting approval)
    def submit_tollfree_verification(self, fields: dict) -> dict:
        return self._call("POST", f"{MESSAGING}/Tollfree/Verifications", data=fields)

    def update_tollfree_verification(self, hh_sid: str, fields: dict) -> dict:
        return self._call("POST", f"{MESSAGING}/Tollfree/Verifications/{hh_sid}", data=fields)

    def get_tollfree_verification(self, hh_sid: str) -> dict:
        return self._call("GET", f"{MESSAGING}/Tollfree/Verifications/{hh_sid}")

    # ── documents
    def upload_document(self, path: str | Path, *, friendly_name: str, doc_type: str = "business_registration",
                        filename: str = "") -> dict:
        p = Path(path)
        name = filename or p.name
        mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
        return self._call("POST", f"{UPLOAD}/SupportingDocuments",
                          data={"FriendlyName": friendly_name, "Type": doc_type, "MimeType": mime},
                          files={"File": (name, p.read_bytes(), mime)})

    # ── spending alert
    def create_usage_trigger(self, *, amount: float, callback_url: str, name: str) -> dict:
        return self._call("POST", self._acct("/Usage/Triggers.json"), data={
            "FriendlyName": name, "UsageCategory": "totalprice", "TriggerBy": "price",
            "TriggerValue": f"{float(amount):.2f}", "Recurring": "monthly", "CallbackUrl": callback_url,
            "CallbackMethod": "POST"})

    def list_usage_triggers(self) -> list:
        return list(self._call("GET", self._acct("/Usage/Triggers.json")).get("usage_triggers") or [])

    # ── local numbers: A2P 10DLC (2026-12-03). Trust Hub business profile → A2P bundle → brand → Messaging
    #    Service with the number → campaign. Twilio's ISV API guide, run on the customer's own account:
    #    https://www.twilio.com/docs/messaging/compliance/a2p-10dlc/onboarding-isv-api
    def list_customer_profiles(self) -> list:
        return list(self._call("GET", f"{TRUSTHUB}/CustomerProfiles", params={"PageSize": 50}).get("results") or [])

    def create_bundle(self, kind: str, *, policy_sid: str, name: str, email: str) -> dict:
        """kind: 'CustomerProfiles' (business profile) or 'TrustProducts' (the A2P messaging bundle)."""
        return self._call("POST", f"{TRUSTHUB}/{kind}", data={"FriendlyName": name, "Email": email,
                                                               "PolicySid": policy_sid})

    def create_end_user(self, type_: str, name: str, attributes: dict) -> dict:
        return self._call("POST", f"{TRUSTHUB}/EndUsers", data={"Type": type_, "FriendlyName": name,
                                                                 "Attributes": json.dumps(attributes)})

    def update_end_user(self, sid: str, attributes: dict) -> dict:
        return self._call("POST", f"{TRUSTHUB}/EndUsers/{sid}", data={"Attributes": json.dumps(attributes)})

    def create_address(self, *, name: str, street: str, city: str, region: str, postal: str) -> dict:
        return self._call("POST", self._acct("/Addresses.json"), data={
            "CustomerName": name, "FriendlyName": name, "Street": street, "City": city, "Region": region,
            "PostalCode": postal, "IsoCountry": "US"})

    def create_trust_document(self, type_: str, name: str, attributes: dict) -> dict:
        return self._call("POST", f"{TRUSTHUB}/SupportingDocuments", data={
            "Type": type_, "FriendlyName": name, "Attributes": json.dumps(attributes)})

    def assign(self, kind: str, bundle_sid: str, object_sid: str) -> dict:
        return self._call("POST", f"{TRUSTHUB}/{kind}/{bundle_sid}/EntityAssignments", data={"ObjectSid": object_sid})

    def evaluate(self, kind: str, bundle_sid: str, policy_sid: str) -> dict:
        return self._call("POST", f"{TRUSTHUB}/{kind}/{bundle_sid}/Evaluations", data={"PolicySid": policy_sid})

    def submit_bundle(self, kind: str, bundle_sid: str) -> dict:
        return self._call("POST", f"{TRUSTHUB}/{kind}/{bundle_sid}", data={"Status": "pending-review"})

    def create_brand(self, profile_sid: str, a2p_sid: str, *, skip_sec_vet: bool = True) -> dict:
        """Costs money (the brand registration fee)."""
        return self._call("POST", f"{MESSAGING}/a2p/BrandRegistrations", data={
            "CustomerProfileBundleSid": profile_sid, "A2PProfileBundleSid": a2p_sid,
            "SkipAutomaticSecVet": bool(skip_sec_vet)})

    def get_brand(self, bn_sid: str) -> dict:
        return self._call("GET", f"{MESSAGING}/a2p/BrandRegistrations/{bn_sid}")

    def resubmit_brand(self, bn_sid: str) -> dict:
        return self._call("POST", f"{MESSAGING}/a2p/BrandRegistrations/{bn_sid}")

    def create_messaging_service(self, name: str, inbound_url: str = "") -> dict:
        data = {"FriendlyName": name, "UseInboundWebhookOnNumber": True}   # the number's own webhook still answers
        if inbound_url:
            data.update(InboundRequestUrl=inbound_url, InboundMethod="POST")
        return self._call("POST", f"{MESSAGING}/Services", data=data)

    def add_number_to_service(self, mg_sid: str, pn_sid: str) -> dict:
        return self._call("POST", f"{MESSAGING}/Services/{mg_sid}/PhoneNumbers", data={"PhoneNumberSid": pn_sid})

    def campaign_usecases(self, mg_sid: str, bn_sid: str) -> list:
        return list(self._call("GET", f"{MESSAGING}/Services/{mg_sid}/Compliance/Usa2p/Usecases",
                               params={"BrandRegistrationSid": bn_sid}).get("us_app_to_person_usecases") or [])

    def create_campaign(self, mg_sid: str, fields: dict) -> dict:
        """Costs money (campaign vetting, then a monthly fee)."""
        return self._call("POST", f"{MESSAGING}/Services/{mg_sid}/Compliance/Usa2p", data=fields)

    def get_campaign(self, mg_sid: str, qe_sid: str) -> dict:
        return self._call("GET", f"{MESSAGING}/Services/{mg_sid}/Compliance/Usa2p/{qe_sid}")

    def delete_campaign(self, mg_sid: str, qe_sid: str) -> dict:
        return self._call("DELETE", f"{MESSAGING}/Services/{mg_sid}/Compliance/Usa2p/{qe_sid}")

    # ── Twilio's error log
    def alerts(self, since_iso: str = "") -> list:
        params = {"PageSize": 50}
        if since_iso:
            params["StartDate"] = since_iso
        return list(self._call("GET", f"{MONITOR}/Alerts", params=params).get("alerts") or [])
