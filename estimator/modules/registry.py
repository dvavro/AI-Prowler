"""Module registry.

Each trade or service is a folder:

    estimator/modules/<category>/<module_id>/
        manifest.yaml          id, name, version, category, path, questions, lines, minimum charge
        pricing_defaults.csv   sample prices: price_key, description, kind, unit, cost (dollars)
        tests/golden.yaml      golden cases: answers and the expected total (checked by the test suite)

The registry discovers folders at startup and validates every manifest before it
can be used: required fields, the folder name matching the id, question types,
formulas (compiled by the sandboxed formula engine, using only known variables),
units, line kinds, and that every price key has a sample price. A bad module is
reported and skipped; it never stops the other modules from loading.
"""
from __future__ import annotations

import re

import csv
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path

import yaml

from estimator.core.formula_engine import FormulaError, compile_formula, formula_variables
from estimator.core.units.money import cents_from_decimal
from estimator.core.units.units import UnitError, normalize_unit
from estimator.pricing.stack import LINE_KINDS

MODULES_ROOT = Path(__file__).resolve().parent
CATEGORIES = ("construction", "service")
PATHS = ("quick_estimate", "plan_takeoff", "both")
QUESTION_TYPES = ("number", "integer", "boolean", "choice", "list")
# 2026-11-29 (David): a "list" question is a table the person fills in, one row per item (windows: location, width x
# height, qty, style, glass, frame). Its columns are one of these types; a choice column's options can carry extra
# numbers (vars) the formulas use, e.g. style casement -> is_door 0, install_hr 1.5.
COLUMN_TYPES = ("text", "number", "integer", "choice")
MAX_LIST_ROWS = 200
PICTURE_TYPES = (".svg", ".png", ".jpg", ".jpeg")   # a module's built-in drawings (pictures/ folder)
RESERVED_VARIABLES = frozenset()
# AI-Prowler job "Recurrence" values (db_write_ops._RECURRENCE_WORDS)
RECURRENCE_VALUES = ("One-time", "Weekly", "Biweekly", "Monthly", "Bimonthly", "Quarterly", "Semi-Annually", "Annually")


class ManifestError(ValueError):
    pass


@dataclass(frozen=True)
class Question:
    id: str
    label: str
    type: str
    unit: str | None = None
    required: bool = False
    default: object = None
    min: Decimal | None = None
    max: Decimal | None = None
    choices: tuple = ()               # ({"value", "label", "factor"}, ...)
    help: str = ""
    columns: tuple = ()               # list questions: (Question for each column, ...); choice vars in choices[i]["vars"]
    totals: tuple = ()                # list questions: ((variable name, formula summed over the rows), ...)
    more: bool | str = False          # rarely changed: shown under a collapsed "More options" (2026-12-04, UX review T5);
    #                                   a text names its own collapsed group instead, e.g. "Wiring takeoff (from plans)" (B3)
    show_if: tuple = ()               # ((question id, (values...)), ...): shown only when that choice is one of them (B3)

    def row_vars(self) -> set:
        """Names a per-row formula of a list question can use: its numeric and choice columns and the choices' vars."""
        out = set()
        for c in self.columns:
            if c.type == "text":
                continue
            out.add(c.id)
            for ch in c.choices:
                out.update((ch.get("vars") or {}).keys())
        return out

    def as_dict(self) -> dict:
        d = {"id": self.id, "label": self.label, "type": self.type, "required": self.required,
             "default": self.default, "help": self.help}
        if self.unit:
            d["unit"] = self.unit
        if self.more:
            d["more"] = self.more if isinstance(self.more, str) else True
        if self.show_if:
            d["show_if"] = {qid: list(vals) for qid, vals in self.show_if}
        if self.min is not None:
            d["min"] = str(self.min)
        if self.max is not None:
            d["max"] = str(self.max)
        if self.choices:
            d["choices"] = [{"value": c["value"], "label": c["label"],
                             **({"help": c["help"]} if c.get("help") else {}),
                             **({"builtin_picture": True} if c.get("picture") else {})} for c in self.choices]
        if self.type == "list":
            d["columns"] = [c.as_dict() for c in self.columns]
            if d["default"] is None:
                d["default"] = []
        return d


@dataclass(frozen=True)
class LineRule:
    id: str
    description: str
    kind: str
    unit: str
    quantity: str                     # formula
    price_key: str
    when: str | None = None           # formula; line included when it evaluates non-zero
    waste: str = "0"
    # What the CUSTOMER's quote shows (2026-11-15, Jamie): a size or condition factor multiplied into the quantity
    # showed "1.96 ea" for one SUV. `show` is a formula for the count to print (e.g. "vehicles") and `show_unit`
    # its word ("vehicle"). Pricing still uses `quantity`; only the quote and the job notes change.
    show: str | None = None
    show_unit: str | None = None
    # 2026-11-29: per_row names a list question - the rule makes one line for each row of that list, its formulas see
    # the row's columns, and its description can name them: "Window - {location}, {width} x {height} in, {style}".
    per_row: str | None = None
    # 2026-12-01 (David: "the list shows two quarter round windows - that's a bug"): a per_row rule with merge_into_row
    # makes no line of its own - its cost goes into the row's main line (the first non-merged line of the same row, same
    # quantity unit), whose description gets merge_text added ("made to order, quarter round shape premium included").
    # One line per window; the premium keeps its own Price Book item, and the line's calc says what was folded in.
    merge_into_row: bool = False
    merge_text: str | None = None


@dataclass(frozen=True)
class SamplePrice:
    price_key: str
    description: str
    kind: str
    unit: str
    cost_cents: int


@dataclass
class TradeModule:
    id: str
    name: str
    version: str
    category: str
    path: str
    description: str
    folder: Path
    questions: tuple[Question, ...] = ()
    lines: tuple[LineRule, ...] = ()
    minimum_charge_cents: int | None = None
    sample_prices: dict = field(default_factory=dict)
    keywords: tuple[str, ...] = ()    # words the Director's triage matches in a request
    required_any: tuple[str, ...] = ()  # the Director won't price until at least one of these is non-zero
    recurrence: dict | None = None    # {"question": id, "map": {choice value: AI-Prowler Recurrence},
                                      #  "per_month": {choice value: visits a month}, "once": (one-time line ids)}
    notes: tuple[str, ...] = ()       # reminders the Reviewer shows (e.g. hot-weather pour timing)
    scenarios: tuple[dict, ...] = ()  # good/better/best: ({"id", "label", "answers"}, ...)
    checks: tuple[dict, ...] = ()     # 2026-11-27: warnings shown with the price ({"when": formula, "say": text}, ...)
    price_pictures: dict = field(default_factory=dict)   # 2026-11-30: {price_key: built-in drawing file in pictures/}

    def question(self, qid: str) -> Question:
        for q in self.questions:
            if q.id == qid:
                return q
        raise KeyError(qid)

    def summary(self) -> dict:
        return {
            "id": self.id, "name": self.name, "version": self.version, "category": self.category,
            "path": self.path, "description": self.description,
            "question_count": len(self.questions), "line_rules": len(self.lines),
            "minimum_charge_cents": self.minimum_charge_cents, "keywords": list(self.keywords),
        }


def _req(d: dict, key: str, where: str):
    if key not in d or d[key] in (None, ""):
        raise ManifestError(f"{where}: missing required field '{key}'")
    return d[key]


def _dec(value, where: str) -> Decimal:
    if isinstance(value, float):
        value = repr(value)
    try:
        return Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise ManifestError(f"{where}: not a number: {value!r}") from exc


def _parse_list(raw: dict, qid: str, where: str) -> tuple[tuple, tuple]:
    """A list question's columns and totals."""
    raw_cols = raw.get("columns") or []
    if not isinstance(raw_cols, list) or not raw_cols:
        raise ManifestError(f"{where} '{qid}': a list question needs columns")
    cols = tuple(_parse_question(c, f"{where} '{qid}' column", column=True) for c in raw_cols)
    ids = [c.id for c in cols]
    if len(ids) != len(set(ids)):
        raise ManifestError(f"{where} '{qid}': duplicate column ids")
    probe = Question(id=qid, label=qid, type="list", columns=cols)
    row_vars = probe.row_vars()
    for c in cols:
        for ch in c.choices:
            clash = set((ch.get("vars") or {}).keys()) & set(ids)
            if clash:
                raise ManifestError(f"{where} '{qid}': choice vars {sorted(clash)} clash with column ids")
    raw_totals = raw.get("totals") or {}
    if not isinstance(raw_totals, dict):
        raise ManifestError(f"{where} '{qid}': totals must map a name to a formula over one row")
    totals = []
    for name, formula in raw_totals.items():
        name = str(name)
        if not name.isidentifier() or name.startswith("_"):
            raise ManifestError(f"{where} '{qid}': total '{name}' must be a simple name")
        try:
            compile_formula(str(formula))
            unknown = formula_variables(str(formula)) - row_vars
        except FormulaError as exc:
            raise ManifestError(f"{where} '{qid}' total '{name}': {exc}") from exc
        if unknown:
            raise ManifestError(f"{where} '{qid}' total '{name}': unknown variables {sorted(unknown)}")
        totals.append((name, str(formula)))
    return cols, tuple(totals)


def _parse_question(raw: dict, where: str, column: bool = False) -> Question:
    qid = _req(raw, "id", where)
    if not str(qid).isidentifier() or str(qid).startswith("_"):
        raise ManifestError(f"{where}: question id '{qid}' must be a simple name (letters, digits, _)")
    qtype = _req(raw, "type", f"{where} '{qid}'")
    allowed = COLUMN_TYPES if column else QUESTION_TYPES
    if qtype not in allowed:
        raise ManifestError(f"{where} '{qid}': type must be one of {allowed}")
    columns, totals = (), ()
    if qtype == "list":
        columns, totals = _parse_list(raw, qid, where)
        if raw.get("default") not in (None, []):
            raise ManifestError(f"{where} '{qid}': a list question's default must be empty")
    unit = raw.get("unit")
    if unit:
        try:
            unit = normalize_unit(unit)
        except UnitError as exc:
            raise ManifestError(f"{where} '{qid}': {exc}") from exc
    choices = ()
    if qtype == "choice":
        raw_choices = raw.get("choices") or []
        if len(raw_choices) < 2:
            raise ManifestError(f"{where} '{qid}': a choice question needs at least 2 choices")
        seen = set()
        built = []
        for c in raw_choices:
            v = str(_req(c, "value", f"{where} '{qid}' choice"))
            if v in seen:
                raise ManifestError(f"{where} '{qid}': duplicate choice '{v}'")
            seen.add(v)
            ch = {"value": v, "label": c.get("label", v),
                  "factor": _dec(_req(c, "factor", f"{where} '{qid}' choice '{v}'"), where)}
            raw_vars = c.get("vars")
            if raw_vars is not None:
                if not column or not isinstance(raw_vars, dict):
                    raise ManifestError(f"{where} '{qid}' choice '{v}': vars are for list columns, as name: number")
                for name in raw_vars:
                    if not str(name).isidentifier() or str(name).startswith("_"):
                        raise ManifestError(f"{where} '{qid}' choice '{v}': var '{name}' must be a simple name")
                ch["vars"] = {str(k): _dec(val, where) for k, val in raw_vars.items()}
            # 2026-11-30 (David): a choice can explain itself (help) and show a built-in drawing (picture, a file in the
            # module's pictures folder - checked in load_module, which knows the folder)
            if c.get("help"):
                ch["help"] = str(c["help"]).strip()
            if c.get("picture"):
                ch["picture"] = str(c["picture"]).strip()
            built.append(ch)
        # every choice gets every var (0 where a choice doesn't give it), so a row always has all of them
        names = {n for ch in built for n in (ch.get("vars") or {})}
        if names:
            for ch in built:
                ch["vars"] = {n: (ch.get("vars") or {}).get(n, Decimal(0)) for n in sorted(names)}
        choices = tuple(built)
        if raw.get("default") is not None and str(raw["default"]) not in seen:
            raise ManifestError(f"{where} '{qid}': default '{raw['default']}' is not one of the choices")
    lo = _dec(raw["min"], where) if raw.get("min") is not None else None
    hi = _dec(raw["max"], where) if raw.get("max") is not None else None
    if lo is not None and hi is not None and lo > hi:
        raise ManifestError(f"{where} '{qid}': min is greater than max")
    help_text = raw.get("help", "")
    if not help_text and any(c.get("help") for c in choices):      # one line per choice, for the hover pop-up
        help_text = "\n".join(f"{c['label']}: {c['help']}" for c in choices if c.get("help"))
    if raw.get("more") and raw.get("required"):
        raise ManifestError(f"{where} '{qid}': a required question can't be hidden under More options (more: true)")
    more = raw.get("more", False)
    if not isinstance(more, (bool, str)) or (isinstance(more, str) and not more.strip()):
        raise ManifestError(f"{where} '{qid}': more is true, or the name of its collapsed group")
    more = more.strip() if isinstance(more, str) else more
    show_if = raw.get("show_if") or {}
    if not isinstance(show_if, dict) or not all(isinstance(v, list) and v and all(isinstance(x, str) for x in v)
                                                for v in show_if.values()):
        raise ManifestError(f"{where} '{qid}': show_if is {{question: [choice values]}}")
    if show_if and raw.get("required"):
        raise ManifestError(f"{where} '{qid}': a required question can't be hidden by show_if")
    return Question(
        id=qid, label=raw.get("label", qid), type=qtype, unit=unit, required=bool(raw.get("required", False)),
        default=raw.get("default"), min=lo, max=hi, choices=choices, help=help_text,
        columns=columns, totals=totals, more=more,
        show_if=tuple((str(k), tuple(v)) for k, v in show_if.items()),
    )


def check_answer_value(q: Question, value, where: str) -> None:
    """Check a fixed answer written in a manifest (scenarios) against its question."""
    if q.type == "list":
        raise ManifestError(f"{where}: '{q.id}' is a list; scenarios can't set it")
    if q.type == "choice":
        if str(value) not in {c["value"] for c in q.choices}:
            raise ManifestError(f"{where}: '{value}' is not a choice of '{q.id}'")
    elif q.type == "boolean":
        if not isinstance(value, bool):
            raise ManifestError(f"{where}: '{q.id}' needs true or false")
    else:
        d = _dec(value, where)
        if (q.min is not None and d < q.min) or (q.max is not None and d > q.max):
            raise ManifestError(f"{where}: '{q.id}' value {value} is out of range")


def parse_scenarios(raw_list, questions: tuple, where: str) -> tuple[dict, ...]:
    if raw_list in (None, []):
        return ()
    if not isinstance(raw_list, list) or not 2 <= len(raw_list) <= 4:
        raise ManifestError(f"{where}: scenarios must be a list of 2 to 4 options")
    by_id = {q.id: q for q in questions}
    seen, out = set(), []
    for i, sc in enumerate(raw_list):
        sw = f"{where} scenario {i + 1}"
        if not isinstance(sc, dict):
            raise ManifestError(f"{sw}: must be a mapping")
        sid = str(_req(sc, "id", sw))
        if not sid.isidentifier() or sid in seen:
            raise ManifestError(f"{sw}: id '{sid}' must be a simple, unique name")
        seen.add(sid)
        answers = sc.get("answers") or {}
        if not isinstance(answers, dict) or not answers:
            raise ManifestError(f"{sw}: answers must name at least one question")
        for k, v in answers.items():
            if k not in by_id:
                raise ManifestError(f"{sw}: unknown question '{k}'")
            check_answer_value(by_id[k], v, sw)
        out.append({"id": sid, "label": str(sc.get("label") or sid), "answers": dict(answers)})
    return tuple(out)


def _load_sample_prices(path: Path) -> dict:
    prices = {}
    if not path.exists():
        return prices
    with path.open(newline="", encoding="utf-8") as f:
        for i, row in enumerate(csv.DictReader(f), start=2):
            where = f"{path.name} line {i}"
            key = _req(row, "price_key", where)
            if key in prices:
                raise ManifestError(f"{where}: duplicate price_key '{key}'")
            kind = _req(row, "kind", where)
            if kind not in LINE_KINDS:
                raise ManifestError(f"{where}: kind must be one of {LINE_KINDS}")
            try:
                unit = normalize_unit(_req(row, "unit", where))
                cost = cents_from_decimal(_req(row, "cost", where))
            except (UnitError, ValueError, TypeError) as exc:
                raise ManifestError(f"{where}: {exc}") from exc
            if cost < 0:
                raise ManifestError(f"{where}: cost cannot be negative")
            prices[key] = SamplePrice(key, row.get("description", ""), kind, unit, cost)
    return prices


def load_module(folder: Path) -> TradeModule:
    """Load and validate one module folder. Raises ManifestError with a clear message."""
    folder = Path(folder)
    mf = folder / "manifest.yaml"
    if not mf.exists():
        raise ManifestError(f"{folder.name}: manifest.yaml not found")
    try:
        raw = yaml.safe_load(mf.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ManifestError(f"{folder.name}: manifest.yaml is not valid YAML ({exc})") from exc
    if not isinstance(raw, dict):
        raise ManifestError(f"{folder.name}: manifest.yaml must be a mapping")
    where = f"{folder.name}/manifest.yaml"
    mid = _req(raw, "id", where)
    if mid != folder.name:
        raise ManifestError(f"{where}: id '{mid}' must match the folder name '{folder.name}'")
    category = _req(raw, "category", where)
    if category not in CATEGORIES:
        raise ManifestError(f"{where}: category must be one of {CATEGORIES}")
    path = raw.get("path", "quick_estimate")
    if path not in PATHS:
        raise ManifestError(f"{where}: path must be one of {PATHS}")

    questions = tuple(_parse_question(q, f"{where} question") for q in raw.get("questions") or [])
    qids = [q.id for q in questions]
    if len(qids) != len(set(qids)):
        raise ManifestError(f"{where}: duplicate question ids")
    by_id = {q.id: q for q in questions}
    for q in questions:                       # show_if names a choice question of this module and its real values
        for other, vals in q.show_if:
            o = by_id.get(other)
            if o is None or o.type != "choice":
                raise ManifestError(f"{where} question '{q.id}': show_if names '{other}', which isn't a choice question")
            bad = sorted(set(vals) - {str(c["value"]) for c in o.choices})
            if bad:
                raise ManifestError(f"{where} question '{q.id}': show_if values {bad} aren't choices of '{other}'")
    lists = {q.id: q for q in questions if q.type == "list"}
    # a list itself isn't a number; its totals are (e.g. openings_count = the rows' qty added up)
    known_vars = {q.id for q in questions if q.type != "list"}
    for lq in lists.values():
        for name, _ in lq.totals:
            if name in known_vars:
                raise ManifestError(f"{where}: total '{name}' of list '{lq.id}' clashes with another name")
            known_vars.add(name)

    samples = _load_sample_prices(folder / "pricing_defaults.csv")

    lines = []
    for lr in raw.get("lines") or []:
        lw = f"{where} line '{lr.get('id', '?')}'"
        lid = _req(lr, "id", lw)
        per_row = lr.get("per_row")
        rule_vars = known_vars
        if per_row is not None:
            if per_row not in lists:
                raise ManifestError(f"{lw}: per_row '{per_row}' is not a list question")
            rule_vars = known_vars | lists[per_row].row_vars()
            names = {c.id for c in lists[per_row].columns}
            for ph in re.findall(r"\{([^{}]*)\}", str(lr.get("description", ""))):
                if ph not in names:
                    raise ManifestError(f"{lw}: description names '{{{ph}}}', not a column of '{per_row}'")
        elif "{" in str(lr.get("description", "")):
            raise ManifestError(f"{lw}: only a per_row line's description can name columns in {{}}")
        kind = _req(lr, "kind", lw)
        if kind not in LINE_KINDS:
            raise ManifestError(f"{lw}: kind must be one of {LINE_KINDS}")
        try:
            unit = normalize_unit(_req(lr, "unit", lw))
        except UnitError as exc:
            raise ManifestError(f"{lw}: {exc}") from exc
        qty = str(_req(lr, "quantity", lw))
        when = lr.get("when")
        waste = str(lr.get("waste", "0"))
        show = lr.get("show")
        show_unit = lr.get("show_unit")
        if (show is None) != (show_unit is None):
            raise ManifestError(f"{lw}: give show and show_unit together")
        if show_unit is not None and not re.fullmatch(r"[a-z][a-z ]{0,23}", str(show_unit)):
            raise ManifestError(f"{lw}: show_unit must be a short lowercase word like 'vehicle'")
        for label, formula in (("quantity", qty), ("when", when), ("waste", waste), ("show", show)):
            if formula is None:
                continue
            try:
                compile_formula(str(formula))
                unknown = formula_variables(str(formula)) - rule_vars
            except FormulaError as exc:
                raise ManifestError(f"{lw} {label}: {exc}") from exc
            if unknown:
                raise ManifestError(f"{lw} {label}: unknown variables {sorted(unknown)}")
        key = _req(lr, "price_key", lw)
        if key not in samples:
            raise ManifestError(f"{lw}: price_key '{key}' has no sample price in pricing_defaults.csv")
        if samples[key].unit != unit:
            raise ManifestError(f"{lw}: unit '{unit}' doesn't match price '{key}' unit '{samples[key].unit}'")
        merge = bool(lr.get("merge_into_row", False))
        merge_text = lr.get("merge_text")
        if merge and per_row is None:
            raise ManifestError(f"{lw}: merge_into_row needs per_row (it folds into that row's line)")
        if merge_text is not None:
            if not merge:
                raise ManifestError(f"{lw}: merge_text goes with merge_into_row")
            for ph in re.findall(r"\{([^{}]*)\}", str(merge_text)):
                if ph not in names:
                    raise ManifestError(f"{lw}: merge_text names '{{{ph}}}', not a column of '{per_row}'")
        lines.append(LineRule(lid, lr.get("description", lid), kind, unit, qty, key,
                              str(when) if when is not None else None, waste,
                              str(show) if show is not None else None, show_unit, per_row,
                              merge, str(merge_text) if merge_text is not None else None))
    lids = [ln.id for ln in lines]
    if len(lids) != len(set(lids)):
        raise ManifestError(f"{where}: duplicate line ids")
    if path in ("quick_estimate", "both") and not lines:
        raise ManifestError(f"{where}: a quick-estimate module needs at least one line rule")

    minimum = raw.get("minimum_charge")
    min_cents = None
    if minimum is not None:
        try:
            min_cents = cents_from_decimal(str(minimum))
        except (ValueError, TypeError) as exc:
            raise ManifestError(f"{where}: minimum_charge: {exc}") from exc

    raw_kw = raw.get("keywords") or []
    if not isinstance(raw_kw, list) or not all(isinstance(k, str) and k.strip() for k in raw_kw):
        raise ManifestError(f"{where}: keywords must be a list of words or phrases")
    keywords = tuple(dict.fromkeys(k.strip().lower() for k in raw_kw))
    required_any = tuple(raw.get("required_any") or [])
    bad_any = [q for q in required_any if q not in qids]
    if bad_any:
        raise ManifestError(f"{where}: required_any names unknown questions {bad_any}")
    recurrence = raw.get("recurrence")
    if recurrence is not None:
        if not isinstance(recurrence, dict) or "question" not in recurrence or not isinstance(recurrence.get("map"), dict):
            raise ManifestError(f"{where}: recurrence needs a question and a map")
        rq = next((q for q in questions if q.id == recurrence["question"]), None)
        if rq is None or rq.type != "choice":
            raise ManifestError(f"{where}: recurrence question must be a choice question")
        values = {c["value"] for c in rq.choices}
        bad = [k for k in recurrence["map"] if str(k) not in values]
        if bad:
            raise ManifestError(f"{where}: recurrence map names unknown choices {bad}")
        badv = [v for v in recurrence["map"].values() if v not in RECURRENCE_VALUES]
        if badv:
            raise ManifestError(f"{where}: recurrence values must be one of {RECURRENCE_VALUES}")
        # 2026-11-22 (Jamie, David's decision B): a module whose price covers a whole month of visits says how many
        # visits a month each answer means (per_month) and which lines are one-time work (once), so Make it a job
        # can make the repeating job at the per-visit price and the one-time work a job of its own.
        per_month = recurrence.get("per_month") or {}
        if not isinstance(per_month, dict):
            raise ManifestError(f"{where}: recurrence per_month must map choices to visits a month")
        bad = [k for k in per_month if str(k) not in recurrence["map"]]
        if bad:
            raise ManifestError(f"{where}: recurrence per_month names choices that don't repeat {bad}")
        if any(isinstance(n, bool) or not isinstance(n, int) or n < 1 for n in per_month.values()):
            raise ManifestError(f"{where}: recurrence per_month visits must be whole numbers of 1 or more")
        once = recurrence.get("once") or []
        if not isinstance(once, list) or not all(isinstance(x, str) for x in once):
            raise ManifestError(f"{where}: recurrence once must be a list of line ids")
        bad = [x for x in once if x not in lids]
        if bad:
            raise ManifestError(f"{where}: recurrence once names unknown lines {bad}")
        recurrence = {"question": rq.id, "map": {str(k): v for k, v in recurrence["map"].items()},
                      "per_month": {str(k): int(v) for k, v in per_month.items()}, "once": tuple(once)}
    raw_notes = raw.get("notes") or []
    if not isinstance(raw_notes, list) or not all(isinstance(n, str) and n.strip() for n in raw_notes):
        raise ManifestError(f"{where}: notes must be a list of sentences")
    scenarios = parse_scenarios(raw.get("scenarios"), questions, f"{where}")
    # 2026-11-27 (Jamie): answers that price but probably aren't what the person meant (hedges "by the foot" with no
    # length charge the 42 ft minimum) - each check's warning shows with the price
    raw_checks = raw.get("checks") or []
    if not isinstance(raw_checks, list):
        raise ManifestError(f"{where}: checks must be a list of {{when, say}}")
    checks = []
    for i, c in enumerate(raw_checks, start=1):
        cw = f"{where} check {i}"
        if not isinstance(c, dict) or not str(c.get("when") or "").strip() or not str(c.get("say") or "").strip():
            raise ManifestError(f"{cw}: needs when (a formula) and say (the warning)")
        try:
            compile_formula(str(c["when"]))
            unknown = formula_variables(str(c["when"])) - known_vars
        except FormulaError as exc:
            raise ManifestError(f"{cw} when: {exc}") from exc
        if unknown:
            raise ManifestError(f"{cw} when: unknown variables {sorted(unknown)}")
        checks.append({"when": str(c["when"]), "say": str(c["say"]).strip()})

    # 2026-11-30 (David): built-in drawings - a choice's picture and price_pictures {price_key: file} are files in the
    # module's pictures folder (SVG, PNG or JPG); the company's own uploaded picture replaces them (estimator.pricing.pictures)
    def _picture_file(name, pw):
        name = str(name)
        if "/" in name or "\\" in name or name.startswith(".") or Path(name).suffix.lower() not in PICTURE_TYPES:
            raise ManifestError(f"{pw}: picture '{name}' must be a file name ending {', '.join(PICTURE_TYPES)}")
        if not (folder / "pictures" / name).is_file():
            raise ManifestError(f"{pw}: picture '{name}' isn't in the module's pictures folder")
        return name
    for q in questions:
        for holder in (q, *q.columns):
            for ch in holder.choices:
                if ch.get("picture"):
                    _picture_file(ch["picture"], f"{where} '{holder.id}' choice '{ch['value']}'")
    raw_pp = raw.get("price_pictures") or {}
    if not isinstance(raw_pp, dict):
        raise ManifestError(f"{where}: price_pictures must map a price key to a picture file")
    price_pictures = {}
    for key, name in raw_pp.items():
        if key not in samples:
            raise ManifestError(f"{where}: price_pictures names '{key}', which has no sample price")
        price_pictures[str(key)] = _picture_file(name, f"{where} price_pictures '{key}'")

    return TradeModule(
        id=mid, name=raw.get("name", mid), version=str(raw.get("version", "0.0.0")), category=category,
        path=path, description=raw.get("description", ""), folder=folder, questions=questions,
        lines=tuple(lines), minimum_charge_cents=min_cents, sample_prices=samples, keywords=keywords,
        required_any=required_any, recurrence=recurrence, notes=tuple(n.strip() for n in raw_notes),
        scenarios=scenarios, checks=tuple(checks), price_pictures=price_pictures,
    )


class ModuleRegistry:
    def __init__(self, roots: list[Path] | None = None):
        self.roots = [Path(r) for r in (roots or [MODULES_ROOT])]
        self.modules: dict[str, TradeModule] = {}
        self.errors: dict[str, str] = {}

    def load(self) -> "ModuleRegistry":
        self.modules.clear()
        self.errors.clear()
        for root in self.roots:
            for category in CATEGORIES:
                cat_dir = root / ("services" if category == "service" else category)
                if not cat_dir.is_dir():
                    continue
                for folder in sorted(p for p in cat_dir.iterdir() if p.is_dir() and not p.name.startswith(("_", "."))):
                    try:
                        mod = load_module(folder)
                    except ManifestError as exc:
                        self.errors[folder.name] = str(exc)
                        continue
                    if mod.category != category:
                        self.errors[folder.name] = f"category '{mod.category}' but folder is under '{cat_dir.name}'"
                        continue
                    if mod.id in self.modules:
                        self.errors[folder.name] = f"duplicate module id '{mod.id}'"
                        continue
                    self.modules[mod.id] = mod
        return self

    def get(self, module_id: str) -> TradeModule:
        if module_id not in self.modules:
            from estimator.errors import NotFound
            raise NotFound(f"no module named '{module_id}'", module_id=module_id,
                           available=sorted(self.modules))
        return self.modules[module_id]

    def list(self) -> list[TradeModule]:
        return [self.modules[k] for k in sorted(self.modules)]


_REGISTRY: ModuleRegistry | None = None


def get_registry(reload: bool = False) -> ModuleRegistry:
    global _REGISTRY
    if _REGISTRY is None or reload:
        _REGISTRY = ModuleRegistry().load()
    return _REGISTRY
