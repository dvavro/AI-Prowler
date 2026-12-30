"""\"Do it for me\" (2026-12-26, David: "If the user chooses Tell Lexi, guide them with the needed data"): Lexi asks for what a new customer,
job, quote, invoice, trip or clock-in needs, one item at a time, shows it all on a card, and saves after Approve.

Plain rules, no AI, no key, no credits. session.py hands every answer here while a form is open; the saving itself goes through the same
approval card, role check and activity log as everything else Lexi changes (actions.OperateEngine.resume).
"""
from __future__ import annotations

import datetime as dt
import re

TTL = 900                    # a form nobody has touched for this long is over
MANY = 6                     # so many customers or jobs to pick from; more: a clearer name is asked for
_SKIP = {"skip", "skip it", "skip that", "none", "no", "nope", "no thanks", "nothing", "dont have it", "i dont have it", "dont know", "i dont know", "not now", "leave it empty",
         "leave it blank", "empty", "blank", "next", "n a", "na"}
_CANCEL = {"cancel", "cancel it", "cancel that", "stop", "stop it", "never mind", "nevermind", "forget it", "quit", "exit", "dont do it"}
_BACK = {"back", "go back", "previous", "undo", "undo that", "that was wrong", "wrong"}
_GO_ON = {"go on", "continue", "keep going", "resume", "carry on", "where were we"}


def F(key, ask, label, kind="text", need=False, header="", choices=(), default=""):
    return {"key": key, "ask": ask, "label": label, "kind": kind, "need": need, "header": header, "choices": list(choices), "default": default}


FORMS = {
    "customer": {"title": "New customer", "tool": "create_customer", "doing": "adding a customer", "fields": [
        F("name", "What's the customer's name?", "Name", "name", True),
        F("who", "Is that a company or a person?", "Company or person", "pick", True, choices=("Company", "Person")),
        F("phone", "What's their phone number?", "Phone", "phone", header="Phone"),
        F("email", "What's their email?", "Email", "email", header="Email"),
        F("street", "What's the street address?", "Street address", header="Street Address"),
        F("city", "Which city, state and ZIP?", "City", "city")]},
    "job": {"title": "New job", "tool": "create_job", "doing": "adding a job", "fields": [
        F("customer", "Which customer is it for?", "Customer", "customer", True),
        F("date", "Which day? For example tomorrow, Friday, or January 5.", "Day", "date", True, header="Service Date"),
        F("time", "What time does it start?", "Start time", "time", header="Start Time"),
        F("service", "What kind of work is it?", "Work", header="Service Type"),
        F("price", "What's the price, before tax?", "Price", "money", header="Quote Amount ($)")]},
    "quote": {"title": "New quote", "tool": "create_quote", "doing": "making a quote", "fields": [
        F("customer", "Which customer is it for?", "Customer", "customer", True),
        F("work", "What will you do for them?", "Work", need=True, header="Service Description"),
        F("price", "What's the price, before tax?", "Price before tax", "money", True, header="Subtotal ($)")]},
    "invoice": {"title": "New invoice", "tool": "create_invoice", "doing": "making an invoice", "fields": [
        F("job", "Which job is it for? Say the customer's name or the job number.", "Job", "job", True)]},
    "clock": {"title": "Clock", "tool": "log_time_entry", "doing": "clocking in or out", "fields": [
        F("way", "In or out?", "Clock", "pick", True, choices=("In", "Out")),
        F("job", "Which job? Say the customer's name or the job number.", "Job", "job", True)]},
    "trip": {"title": "Business trip", "tool": "add_mileage_trip", "doing": "logging a trip", "fields": [
        F("to", "Where did you go?", "To", need=True),
        F("purpose", "What was it for? The tax office wants a real reason, like supplies or an estimate.", "Reason", need=True),
        F("miles", "How many miles?", "Miles", "number", True),
        F("date", "Which day?", "Day", "past", default="today")]},
    # ---- the other apps (2026-12-26)
    "note": {"title": "Customer note", "tool": "crm_add_interaction", "doing": "writing a note", "fields": [
        F("customer", "Which customer is it about?", "Customer", "customer", True), F("text", "What should the note say?", "Note", need=True)]},
    "call": {"title": "Phone call", "tool": "crm_add_interaction", "doing": "logging a call", "fields": [
        F("customer", "Which customer was it?", "Customer", "customer", True), F("way", "Who called: they, or you?", "Who called", "pick", True, choices=("They", "You")),
        F("text", "What was it about?", "About", need=True)]},
    "followup": {"title": "Follow-up", "tool": "crm_schedule_followup", "doing": "setting a follow-up", "fields": [
        F("customer", "Which customer?", "Customer", "customer", True), F("date", "Which day? For example tomorrow, Friday, or January 5.", "Day", "date", True),
        F("kind", "What for?", "What for", "pick", True, choices=("Call back", "Check in", "Send quote", "Annual service")), F("text", "Anything to remember with it?", "Note")]},
    "request": {"title": "Service request", "tool": "crm_create_service_request", "doing": "opening a request", "fields": [
        F("customer", "Which customer is it from?", "Customer", "customer", True), F("text", "What is it about?", "About", need=True),
        F("priority", "How urgent is it?", "Urgency", "pick", True, choices=("Low", "Normal", "High", "Urgent"))]},
    "lead": {"title": "New lead", "tool": "crm_add_lead", "doing": "adding a lead", "fields": [
        F("name", "What's their name?", "Name", "called", True), F("phone", "What's their phone number? I need that or an email.", "Phone", "phone"),
        F("email", "What's their email?", "Email", "email"), F("text", "What do they want?", "Wants"), F("source", "How did they find you? For example website, referral or call.", "From")]},
    "ticket": {"title": "New ticket", "tool": "create_ticket", "doing": "filing a ticket", "fields": [
        F("text", "What's wrong, or what has to be done?", "Ticket", need=True), F("who", "Is it for a customer, or for your own team?", "For", "pick", True, choices=("Customer", "Team")),
        F("name", "What's the customer's name?", "Customer", "called", True, choices=()), F("phone", "Their phone number? I need that or an email.", "Phone", "phone"),
        F("email", "Their email?", "Email", "email"), F("priority", "How urgent is it?", "Urgency", "pick", True, choices=("Urgent", "High", "Normal", "Low")),
        F("date", "When should it be done?", "Due", "date")]},
    "estimate": {"title": "New project", "tool": "est_create_estimate", "doing": "starting an estimate", "fields": [
        F("text", "What should I call it? The customer or the building.", "Name", need=True), F("address", "What's the address? The sales tax goes by it.", "Address"),
        F("date", "When is it due?", "Due", "date")]},
    "learning": {"title": "New learning", "tool": "record_learning", "doing": "remembering something", "fields": [
        F("text", "What should AI-Prowler remember?", "Remember", need=True), F("title", "A short title for it?", "Title")]},
}
_PRIORITY = {"Urgent": "P1", "High": "P2", "Normal": "P3", "Low": "P4"}
_ALSO = {"Company": r"\bbusiness\b", "They": r"^(?:he|she|the customer|customer|them|him|her)\b", "You": r"^(?:me|i|we|us)\b", "Team": r"\b(?:me|us|myself|internal|own|staff)\b",
         "Urgent": r"\bvery urgent|emergency|right away|asap\b", "Normal": r"^(?:not urgent|not very|medium|regular)\b", "Call back": r"^call\b", "Send quote": r"\bquote\b", "Annual service": r"\b(?:yearly|annual)\b"}
_BUSINESS = re.compile(r"\b(?:llc|inc|corp|co|company|cafe|restaurant|hotel|inn|motel|church|school|bank|club|condo\w*|hoa|association|realty|properties|group|shop|store|"
                       r"services?|center|centre|salon|dental|clinic|office|apartments?|the|and|of)\b|&|\d", re.I)
_MONTHS = {m: i for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}
_DAYS = {d: i for i, d in enumerate("mon tue wed thu fri sat sun".split())}


# ---- reading one answer (pure) ------------------------------------------------------------------------------------
def plain(text) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]", " ", re.sub(r"[’']", "", str(text or "").lower()))).strip()


def read_phone(text):
    m = re.search(r"(?:\+?1[\s.-]*)?\(?(\d{3})\)?[\s.-]*(\d{3})[\s.-]*(\d{4})(?!\d)", str(text or ""))
    return "-".join(m.groups()) if m else None


def read_email(text):
    t = re.sub(r"\s+at\s+(?=\S+\s*(?:dot|\.))", "@", str(text or ""), flags=re.I)
    t = re.sub(r"\s+dot\s+", ".", t, flags=re.I)
    m = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", t)
    return m.group(0).rstrip(".") if m else None


def read_money(text):
    m = re.search(r"\d[\d,]*(?:\.\d{1,2})?", str(text or ""))
    return float(m.group(0).replace(",", "")) if m else None


def read_time(text):
    low = str(text or "").lower().replace(".", "")
    if re.search(r"\bnoon\b", low):
        return "12:00 PM"
    m = re.search(r"\b(\d{1,2})(?::(\d{2}))?\s*(am|pm|a|p|o'?clock)?(?![\d/])", low)
    if not m:
        return None
    h, mi, half = int(m[1]), int(m[2] or 0), (m[3] or "")[:1]
    if h > 23 or mi > 59 or (h > 12 and half in "ap" and half):
        return None
    if half == "p" or "afternoon" in low or "evening" in low:
        h = h % 12 + 12
    elif half == "a" or "morning" in low:
        h = h % 12
    elif 1 <= h <= 6:                                        # "at 2" is the afternoon, "at 8" the morning
        h += 12
    return f"{(h - 1) % 12 + 1}:{mi:02d} {'AM' if h < 12 else 'PM'}"


def read_date(text, today=None, past=False):
    today = today or dt.date.today()
    low = plain(text)
    if re.search(r"\bday after tomorrow\b", low):
        return today + dt.timedelta(2)
    for word, d in (("today", 0), ("tonight", 0), ("tomorrow", 1), ("yesterday", -1)):
        if re.search(rf"\b{word}\b", low):
            return today + dt.timedelta(d)
    m = re.search(r"\bin (\d{1,2}|a|one|two|three) (day|week)s?\b", low)
    if m:
        return today + dt.timedelta({"a": 1, "one": 1, "two": 2, "three": 3}.get(m[1]) or int(m[1])) * (7 if m[2] == "week" else 1)
    raw = str(text or "").lower()
    m = re.search(r"\b(\d{4})-(\d{1,2})-(\d{1,2})\b", raw)
    y = mo = d = None
    if m:
        y, mo, d = int(m[1]), int(m[2]), int(m[3])
    else:
        m = re.search(r"\b(\d{1,2})[/-](\d{1,2})(?:[/-](\d{2,4}))?\b", raw)
        if m:
            mo, d, y = int(m[1]), int(m[2]), int(m[3]) if m[3] else None
        else:
            m = re.search(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]* (\d{1,2})(?:st|nd|rd|th)?(?: (\d{4}))?\b", low) or \
                re.search(r"\b(\d{1,2})(?:st|nd|rd|th)?(?: of)? (jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*(?: (\d{4}))?\b", low)
            if m:
                a, b = m[1], m[2]
                mo, d = (_MONTHS[a], int(b)) if a in _MONTHS else (_MONTHS[b], int(a))
                y = int(m[3]) if m[3] else None
    if mo:
        try:
            if y:
                return dt.date(y + 2000 if y < 100 else y, mo, d)
            day = dt.date(today.year, mo, d)
            if past:
                return day if day <= today else dt.date(today.year - 1, mo, d)
            return day if day >= today else dt.date(today.year + 1, mo, d)
        except ValueError:
            return None
    m = re.search(r"\b(?:(next|last) )?(mon|tue|wed|thu|fri|sat|sun)[a-z]*\b", low)
    if m:
        away = (_DAYS[m[2]] - today.weekday()) % 7
        if past or m[1] == "last":
            return today - dt.timedelta((7 - away) % 7 or 7)
        # "next Friday" is the one of next week; "Friday" the first that comes
        if m[1] == "next":
            return today + dt.timedelta(7 - today.weekday() + _DAYS[m[2]])
        return today + dt.timedelta(away or 7)
    return None


def read_city(text) -> dict:
    t = re.sub(r"\s+", " ", str(text or "")).strip(" .,")
    out = {}
    m = re.search(r"\b(\d{5})(?:-\d{4})?$", t)
    if m:
        out["ZIP"], t = m.group(0), t[:m.start()].strip(" ,")
    m = re.search(r"(?:^|[ ,])([A-Z]{2}|florida|texas|georgia)$", t, re.I) if len(t) > 2 else None
    if m and (m[1].isupper() or "," in t or len(m[1]) > 2):
        out["State"] = {"florida": "FL", "texas": "TX", "georgia": "GA"}.get(m[1].lower(), m[1].upper())
        t = t[:m.start(1)].strip(" ,")
    if t:
        out["City"] = t
    return out


def said_date(iso) -> str:
    d = dt.date.fromisoformat(iso)
    return f"{d:%A, %B} {d.day}" + ("" if d.year == dt.date.today().year else f", {d.year}")


# ---- finding a customer or a job in the person's own lists ------------------------------------------------------------
def rows(raw) -> list:
    """read_job_spreadsheet's text as a list of {header: value}."""
    out = []
    for block in re.split(r"\n\s*\n|─{3,}", str(raw or "")):
        row = {}
        for line in block.splitlines():
            m = re.match(r"\s{2,}([^:]+?):\s(.*)$", line)
            if m:
                row[m[1].strip()] = m[2].strip()
        if row:
            out.append(row)
    return out


def _first(row, *names):
    return next((row[k] for n in names for k in row if k.startswith(n) and row[k]), "")


def customers(raw) -> list:
    out = []
    for r in rows(raw):
        cid = _first(r, "CustomerID")
        name = _first(r, "Company Name") or " ".join(x for x in (_first(r, "First Name"), _first(r, "Last Name")) if x)
        if cid and name and _first(r, "Status").lower() != "inactive":
            also = " ".join(x for x in (_first(r, "First Name"), _first(r, "Last Name")) if x)
            out.append({"id": cid, "name": name, "also": also, "where": _first(r, "City"),
                        "copy": {k: _first(r, k) for k in ("Street Address", "City", "State", "ZIP") if _first(r, k)}})
    return out


def jobs(raw) -> list:
    out = []
    for r in rows(raw):
        jid = _first(r, "JobID")
        if jid and _first(r, "Job Status").lower() != "cancelled":
            out.append({"id": jid, "name": _first(r, "Customer Name"), "also": jid, "where": _first(r, "Service Date"), "invoice": _first(r, "InvoiceID"),
                        "price": _first(r, "Quote Amount")})
    return out


def search(items, said) -> list:
    want = [w for w in plain(said).split() if w not in ("the", "for", "job", "customer", "at", "of", "its", "it", "is", "please", "number")]
    if not want:
        return []
    exact = [i for i in items if plain(said) in (plain(i["name"]), plain(i["id"]), plain(i["also"]))]
    if exact:
        return exact
    def has(i):
        words = plain(f"{i['name']} {i['also']} {i['id']}").split()
        return all(any(w.startswith(x) for w in words) for x in want)
    return [i for i in items if has(i)]


# ---- the form --------------------------------------------------------------------------------------------------------
class Form:
    def __init__(self, name, fetch, now):
        """fetch(sheet) -> the text of that list, for this person."""
        self.name, self.spec, self.fetch, self.touched = name, FORMS[name], fetch, now
        self.got, self.at, self.choices, self.paused, self.known = {}, 0, [], False, ""

    def over(self, now) -> bool:
        return now - self.touched > TTL

    @property
    def field(self):
        return self.spec["fields"][self.at] if self.at < len(self.spec["fields"]) else None

    def card(self, note="") -> dict:
        f = self.field
        return {"type": "howto_form", "title": self.spec["title"], "question": f["ask"] if f else "", "note": note, "have": self.have(),
                "choices": list(self.choices) or list(f["choices"] if f else []), "optional": bool(f and not f["need"]), "at": self.at + 1, "of": len(self.spec["fields"])}

    def have(self) -> list:
        return [[f["label"], self.got[f["key"]]["say"]] for f in self.spec["fields"] if self.got.get(f["key"])]

    def _keep(self, key, value, say=None, **more):
        self.got[key] = {"value": value, "say": str(say if say is not None else value), **more}

    def answer(self, text, now, today=None) -> dict:
        """{"text", "state"}: state is ask | done | cancelled | new_customer."""
        self.touched, low, f = now, plain(text), self.field
        if low in _CANCEL:
            return {"state": "cancelled", "text": "Okay, I stopped. Nothing was saved."}
        if low in _GO_ON:
            self.paused = False
            if f is None:
                return {"state": "done", "text": ""}
            return self._ask("Where we were:")
        if low in _BACK:
            self.choices, self.paused = [], False
            if self.at:
                self.at -= 1
                self.got.pop(self.field["key"], None)
            return self._ask("Okay, again:")
        if self.choices and low.startswith("add ") and low.endswith(" as a new customer"):
            return {"state": "new_customer", "text": "", "name": self.unknown}
        if low in _SKIP and not (f["kind"] == "pick"):
            if f["key"] == "email" and self.name in ("ticket", "lead") and not self.got.get("phone"):
                return self._ask("I need a phone number or an email, so somebody can answer them. What's their email? Or say back for the phone number.", bare=True)
            if f["need"]:
                return self._ask(f"I need that one. {f['ask']}", bare=True)
            self.at += 1
            return self._next()
        why = self._read(f, str(text or "").strip(), today)
        if why:
            return self._ask(why, bare=True)
        self.at += 1
        got = self._next()
        if f["kind"] == "name" and self.known:
            got["text"] = self.known + got["text"]
        return got

    def _ask(self, before="", bare=False):
        return {"state": "ask", "text": before if bare else f"{before} {self.field['ask']}".strip()}

    def _next(self):
        self.choices = []
        while self.field and (self.got.get(self.field["key"]) or self._not_needed(self.field["key"])):              # said already, with an earlier answer
            self.at += 1
        if self.field is None:
            return {"state": "done", "text": ""}
        return self._ask()

    def _not_needed(self, key) -> bool:
        """A ticket for the team has no customer. One way to reach a lead or a customer is enough."""
        if self.name == "ticket" and key in ("name", "phone", "email") and (self.got.get("who") or {}).get("value") == "Team":
            return True
        return self.name in ("ticket", "lead") and key == "email" and bool(self.got.get("phone"))

    def _read(self, f, text, today) -> str:
        """Keep the answer, or say what is wrong with it."""
        key, kind = f["key"], f["kind"]
        if kind == "name":
            text = self._more_than_a_name(text)
            text = re.sub(r"^(?:it s|it is|its|the name is|name is|his name is|her name is|their name is|it's|call them|a company called|a person called)\s+", "", text, flags=re.I).strip(" .,")
            if not re.search(r"[A-Za-z]", text) or len(text) > 80:
                return "I didn't get a name there. What's the customer's name?"
            if text == text.lower():
                text = " ".join(w[:1].upper() + w[1:] for w in text.split())
            self._keep(key, text)
            if not self.known:                                     # said once, so nobody is added twice by accident
                same = [c for c in customers(self.fetch("Customers")) if plain(text) in (plain(c["name"]), plain(c["also"]))]
                if same:
                    self.known = f"You already have {same[0]['name']} ({same[0]['id']}). Say cancel if that's who you mean. "
            if _BUSINESS.search(text) or len(text.split()) > 3:
                self._keep("who", "Company")
            return ""
        if kind == "called":
            text = self._more_than_a_name(text).strip(" .,")
            if not re.search(r"[A-Za-z]", text) or len(text) > 80:
                return f"I didn't get a name there. {f['ask']}"
            self._keep(key, " ".join(w[:1].upper() + w[1:] for w in text.split()) if text == text.lower() else text)
            return ""
        if kind == "pick":
            hit = [c for c in f["choices"] if re.search(rf"\b{c.lower()}\b", plain(text)) or (c in _ALSO and re.search(_ALSO[c], plain(text)))]
            if len(hit) != 1:
                return f"Please pick one: {' or '.join(f['choices'])}."
            self._keep(key, hit[0])
            return ""
        if kind == "phone":
            got = read_phone(text)
            if not got:
                return "I need all ten digits, for example 386-555-0101. Or say skip."
        elif kind == "email":
            got = read_email(text)
            if not got:
                return "That doesn't look like an email address. It's like name@example.com. Or say skip."
        elif kind in ("money", "number"):
            got = read_money(text)
            if got is None or got <= 0:
                return "I need a number, for example 150." + ("" if f["need"] else " Or say skip.")
            self._keep(key, got, f"${got:,.2f}" if kind == "money" else f"{got:g}")
            return ""
        elif kind == "time":
            got = read_time(text)
            if not got:
                return "What time is that? For example 9 AM. Or say skip."
        elif kind in ("date", "past"):
            day = read_date(text, today, past=kind == "past")
            if not day:
                return "I didn't get the day. Say it like tomorrow, Friday, or January 5."
            if kind == "date" and day < (today or dt.date.today()):
                return f"{day:%B} {day.day} is in the past. Which day do you mean?"
            self._keep(key, day.isoformat(), said_date(day.isoformat()))
            if kind == "date" and re.search(r"\d\s*(?::\d\d)?\s*(?:am|pm|a\.m|p\.m)|\bat \d", text, re.I):        # "Friday at 9 AM"
                t = read_time(re.sub(r"^.*?(?=\b\d{1,2}(?::\d\d)?\s*(?:am|pm|a\.m|p\.m)|\bat \d)", "", text, flags=re.I))
                if t:
                    self._keep("time", t)
            return ""
        elif kind == "city":
            got = read_city(text)
            self._keep(key, got, ", ".join(x for x in (got.get("City"), " ".join(v for v in (got.get("State"), got.get("ZIP")) if v)) if x) or text)
            return ""
        elif kind in ("customer", "job"):
            return self._find(f, text)
        else:
            got = text[:2000 if self.name == "learning" else 300]
            if len(plain(got)) < 2:
                return f["ask"]
        self._keep(key, got)
        return ""

    def _more_than_a_name(self, text) -> str:
        """"Jane Smith, 386-555-0101, jane@example.com": the rest is kept too."""
        mail, phone = read_email(text) if "@" in text else None, read_phone(text)
        if mail:
            self._keep("email", mail)
            text = text.replace(mail, " ")
        if phone:
            self._keep("phone", phone)
            text = re.sub(r"(?:\+?1[\s.-]*)?\(?\d{3}\)?[\s.-]*\d{3}[\s.-]*\d{4}", " ", text)
        if mail or phone:
            text = re.sub(r"\b(?:phone|number|email|and|is|at)\b(?=[\s,:]*(?:$|,))|[,;:]+(?=\s*(?:[,;:]|$))", " ", text, flags=re.I)
        return re.sub(r"\s+", " ", text).strip(" ,;:")

    def _find(self, f, text) -> str:
        job = f["kind"] == "job"
        raw = self.fetch("Jobs_Schedule" if job else "Customers")
        if str(raw).startswith(("❌", "ERROR")):
            return "I couldn't read the list just now. Please say it again, or say cancel."
        items = jobs(raw) if job else customers(raw)
        picked = re.search(r"\((JOB-[\w-]+|CUST-[\w-]+)\)\s*$", text)                                # a button of ours
        hits = [i for i in items if picked and i["id"] == picked[1]] or search(items, text)
        if job and self.name == "invoice":
            free = [i for i in hits if not i["invoice"]]
            if hits and not free:
                return f"{hits[0]['name']} ({hits[0]['id']}) has an invoice already: {hits[0]['invoice']}. Which other job?"
            hits = free
        self.choices, self.unknown = [], ""
        if not hits:
            if job:
                return f"I can't find a job for \"{text[:60]}\". Say the customer's name or a number like JOB-0012."
            self.unknown = text[:80]
            self.choices = [f"Add {text[:40]} as a new customer"]
            return f"I can't find a customer called \"{text[:60]}\". Try the name another way, or I can add them first."
        if len(hits) > MANY:
            return f"There are {len(hits)} that fit. Say a bit more of the name" + (", or the job number." if job else ".")
        if len(hits) > 1:
            self.choices = [f"{i['name']}{', ' + i['where'] if i['where'] else ''} ({i['id']})" for i in hits]
            return "Which one do you mean?"
        i = hits[0]
        self._keep(f["key"], i["id"], f"{i['name']} ({i['id']})", item=i)
        return ""

    # ---- all of it, for the card and the tool
    def summary(self) -> str:
        g = {k: v["say"] for k, v in self.got.items()}
        if self.name == "customer":
            rest = [g[k] for k in ("phone", "email", "street", "city") if g.get(k)]
            return f"Add {g['name']} as a new customer" + (f" ({g['who'].lower()})" if g.get("who") else "") + (": " + ", ".join(rest) if rest else "") + "."
        if self.name == "job":
            return f"Add a job for {g['customer']} on {g['date']}" + (f" at {g['time']}" if g.get("time") else "") + (f": {g['service']}" if g.get("service") else "") + \
                (f", {g['price']} before tax" if g.get("price") else "") + "."
        if self.name == "quote":
            return f"Make a quote for {g['customer']}: {g['work']}, {g['price']} before tax, good for 30 days."
        if self.name == "invoice":
            price = str(self.got["job"]["item"].get("price") or "").lstrip("$")
            return f"Make an invoice for {g['job']}" + (f", ${price} before tax" if price else ", with the job's own price") + ". It is not sent yet."
        if self.name == "clock":
            return f"Clock {g['way'].lower()} for {g['job']}, now."
        about = f" (\"{g['text'][:160]}\")" if g.get("text") else ""
        if self.name == "note":
            return f"Write a note for {g['customer']}: \"{g['text']}\"."
        if self.name == "call":
            return f"Log a call {'from' if g['way'] == 'They' else 'to'} {g['customer']}, about: {g['text']}."
        if self.name == "followup":
            return f"Set a follow-up with {g['customer']} on {g['date']}: {g['kind'].lower()}{about}."
        if self.name == "request":
            return f"Open a service request for {g['customer']}, {g['priority'].lower()} urgency: {g['text']}."
        if self.name == "lead":
            return f"Add {g['name']} as a new lead: " + ", ".join(g[k] for k in ("phone", "email") if g.get(k)) + (f", wants {g['text']}" if g.get("text") else "") + \
                (f", from {g['source']}" if g.get("source") else "") + "."
        if self.name == "ticket":
            who = f"for the customer {g['name']}, " + ", ".join(g[k] for k in ("phone", "email") if g.get(k)) if g["who"] == "Customer" else "for your own team"
            return f"File a ticket {who}: {g['text']}. Urgency: {g['priority'].lower()}" + (f", due {g['date']}" if g.get("date") else "") + "."
        if self.name == "estimate":
            return f"Start the project {g['text']}" + (f", at {g['address']}" if g.get("address") else "") + (f", due {g['date']}" if g.get("date") else "") + "."
        if self.name == "learning":
            return f"Remember this: \"{g['text']}\"" + (f", under the title \"{g['title']}\"" if g.get("title") else "") + "."
        return f"Log a business trip: {g['miles']} miles to {g['to']}" + (f" on {g['date']}" if g.get("date") else "") + f", for {g['purpose']}."

    def args(self, today=None) -> dict:
        today = today or dt.date.today()
        v = {k: x["value"] for k, x in self.got.items()}
        named = {f["header"]: v[f["key"]] for f in self.spec["fields"] if f["header"] and f["key"] in v}
        if self.name == "customer":
            if v.get("who") == "Person":
                first, _, last = v["name"].partition(" ")
                named.update({"First Name": first, "Last Name": last} if last else {"First Name": first})
            else:
                named["Company Name"] = v["name"]
            named.update(v.get("city") or {})
            return {"updates": {**named, "Status Active/Inactive": "Active"}}
        if self.name in ("job", "quote"):
            c = self.got["customer"]["item"]
            named.update({"CustomerID": c["id"], "Customer Name / Company": c["name"]})
            if self.name == "job":
                return {"updates": {**named, **c["copy"], "Job Status": "Scheduled"}}
            place = {"Address": c["copy"].get("Street Address"), "City": c["copy"].get("City")}
            return {"updates": {**named, **{k: x for k, x in place.items() if x}, "Quote Date": today.isoformat(),
                                "Valid Until": (today + dt.timedelta(30)).isoformat(), "Status (Open/Approved/Declined)": "Open"}}
        if self.name == "invoice":
            return {"job_identifier": v["job"]}
        if self.name == "clock":
            return {"job_identifier": v["job"], "action": "start" if v["way"] == "In" else "stop"}
        if self.name == "note":
            return {"customer_id": v["customer"], "channel": "note", "summary": v["text"]}
        if self.name == "call":
            return {"customer_id": v["customer"], "channel": "call", "direction": "in" if v["way"] == "They" else "out", "summary": v["text"]}
        if self.name == "followup":
            return {"customer_id": v["customer"], "due": v["date"], "kind": v["kind"].lower().replace(" ", "_"), "note": v.get("text", "")}
        if self.name == "request":
            return {"customer_id": v["customer"], "title": v["text"], "priority": v["priority"]}
        if self.name == "lead":
            return {"name": v["name"], **{b: v[a] for a, b in (("phone", "phone"), ("email", "email"), ("text", "interest"), ("source", "source")) if v.get(a)}}
        if self.name == "ticket":
            out = {"title": v["text"][:200], "priority": _PRIORITY[v["priority"]], "kind": "external" if v["who"] == "Customer" else "internal"}
            if len(v["text"]) > 200:
                out["description"] = v["text"]
            return {**out, **{b: v[a] for a, b in (("name", "contact_name"), ("phone", "contact_phone"), ("email", "contact_email"), ("date", "due")) if v.get(a)}}
        if self.name == "estimate":
            return {"title": v["text"], **{b: v[a] for a, b in (("address", "address"), ("date", "due_date")) if v.get(a)}}
        if self.name == "learning":
            return {"title": v.get("title") or " ".join(v["text"].split()[:9]).rstrip(".,;:")[:80], "content": v["text"]}
        return {"to_place": v["to"], "purpose": v["purpose"], "miles": f"{v['miles']:g}", "date": v.get("date") or today.isoformat(), "confirm": False}


def done_words(form_name, title, result) -> tuple:
    """(did it work?, what to say) from the tool's own answer."""
    text = str(result or "").strip()
    bad = text.startswith(("❌", "ERROR", "❓", "⚠")) or "reported an error" in text[:200]
    first = next((x.strip() for x in text.splitlines() if x.strip()), "")
    first = re.sub(r"^[^\w$]+", "", first)[:240]
    if bad:
        return False, f"That didn't work, and nothing was saved. {first}"
    m = re.search(r"NEW_\w+_ID=(\S+)", text)
    what = {"customer": "The customer is added", "job": "The job is added", "quote": "The quote is made", "invoice": "The invoice is made",
            "clock": "Done", "trip": "The trip is logged", "note": "The note is on their page", "call": "The call is logged", "followup": "The follow-up is set",
            "request": "The request is open", "lead": "The lead is added", "ticket": "The ticket is filed", "estimate": "The project is started",
            "learning": "I'll remember that"}[form_name]
    if form_name in ("note", "call", "learning"):
        return True, f"{what}."
    if form_name == "ticket":
        m = re.search(r"\b(T-\d+)\b", text)
        return True, f"{what}: {m[1]}." if m else f"{what}."
    if m and form_name != "clock":
        return True, f"{what}: {m[1]}."
    return True, f"{what}. {first}" if first else f"{what}."
