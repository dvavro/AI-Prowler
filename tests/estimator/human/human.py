"""Shared steps for the human-style Estimator tests (Set A).

Spec: "AI-Prowler Estimator - Human-Style Test Plan (Playwright) - Design Spec.md" (§3 sandbox, §4 pattern, §5.4 UX review).

A test drives the app the way a person does - through a Walk - and every click, keystroke, screen, wait, message and
Director next step is counted on the way. The counts never fail a test (§5.4): they become UX findings, written at the
end of the run to test_logs\\human\\<run>\\UX findings.md for Claude to turn into recommendations (spec §12).

All locators live here (spec §9: a label change is fixed in one place).
"""
import datetime
import os
import re
import time
from collections import Counter, defaultdict
from pathlib import Path

HUMAN = os.environ.get("ESTIMATOR_BROWSER_HUMAN") == "1"      # --watch: key-by-key typing, slowed down
ROOT = Path(__file__).resolve().parents[3]
REAL_PORT = 8770

# Targets from "new job" to "quote ready" (spec §5.4).
TARGETS = {"service": {"screens": 3, "clicks": 15}, "trade": {"screens": 5, "clicks": 30}}
SLOW_SECONDS = 3.0

# Words a user should never see (spec §5.4 Wording): internal names, field ids, HTTP words.
SNAKE = re.compile(r"(?<![\w@./-])[a-z][a-z0-9]*(?:_[a-z0-9]+)+(?![\w@/-])")
INTERNAL_WORDS = ("module_id", "estimate_id", "price_key", "rev=", "undefined", "NaN", "[object Object]", "Traceback")
HTTP_WORDS = re.compile(r"\b(HTTP|4\d\d|5\d\d|Bad Request|Forbidden|Not Found|Internal Server Error)\b")
# Tool-call syntax meant for the AI (est_director_next arguments), e.g. "scenarios=true", "customer={email: ...}".
TOOL_SYNTAX = re.compile(r"\b[a-z][a-z_]*=(?:true|false|\{[^}]*\}|\d+|[a-z_]+)")


# ------------------------------------------------------------------ the sandbox guard (spec §3)
class SandboxError(RuntimeError):
    pass


def _norm(p):
    return os.path.normcase(os.path.abspath(str(p)))


def check_sandbox(base_url=None, data_dir=None, home=None):
    """Refuse to run against the real install: no data folder, a data folder inside %USERPROFILE%\\AI-Prowler, or the
    real web app's port 8770. Raises SandboxError naming what's wrong."""
    data_dir = data_dir if data_dir is not None else os.environ.get("ESTIMATOR_DATA_DIR")
    if not data_dir:
        raise SandboxError("ESTIMATOR_DATA_DIR isn't set, so the tests would use the real Estimator data. "
                           "Run them with run_tests_estimator.bat human.")
    real = _norm(Path(home or os.path.expanduser("~")) / "AI-Prowler")
    d = _norm(data_dir)
    if d == real or d.startswith(real + os.sep):
        raise SandboxError(f"The test data folder {data_dir} is inside the real AI-Prowler install ({real}). "
                           "The human tests only run on a throwaway folder.")
    if base_url is not None:
        m = re.match(r"https?://[^/:]+:(\d+)", base_url)
        if not m:
            raise SandboxError(f"The test web address {base_url} has no port, so it may be the real app.")
        if int(m.group(1)) == REAL_PORT:
            raise SandboxError(f"The test web address {base_url} is the real Estimator (port {REAL_PORT}). "
                               "The human tests start their own copy on a free port.")


def dollars(cents):
    """The total as the app shows it (money() in app.js, en-US)."""
    sign = "-" if cents < 0 else ""
    return sign + "${:,.2f}".format(abs(cents) / 100)


# ------------------------------------------------------------------ the run: every walk, then the report
class Run:
    def __init__(self):
        self.walks = []
        self.stamp = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
        self._dir = None

    @property
    def dir(self):
        if self._dir is None:
            base = os.environ.get("ESTIMATOR_HUMAN_LOG_DIR")
            self._dir = Path(base) if base else ROOT / "test_logs" / "human" / self.stamp
            self._dir.mkdir(parents=True, exist_ok=True)
        return self._dir

    # --- the report (spec §5.4: "The output: UX findings.md")
    def modules(self):
        by = defaultdict(list)
        for w in self.walks:
            by[(w.kind, w.module_name, w.module_id)].append(w)
        return dict(sorted(by.items(), key=lambda kv: (kv[0][0] != "service", kv[0][1])))

    def module_findings(self, walks):
        out = []
        for w in walks:
            out.extend(w.findings)
        # Questions shown vs needed (spec §5.4): questions no golden case changed from its default
        shown, answered = {}, set()
        for w in walks:
            shown.update(w.questions_shown)
            answered |= set(w.questions_answered)
        unused = [lbl for qid, lbl in shown.items() if qid not in answered]
        if shown and len(unused) > len(shown) / 2:
            w = walks[0]
            out.append(Finding(w.module_id, "Quick estimate, the questions",
                               f"answered {len(shown) - len(unused)} of {len(shown)} questions shown; never needed by "
                               f"any case: {', '.join(unused)}",
                               f"questions used {len(shown) - len(unused)}/{len(shown)}",
                               "Show the questions most jobs need first and put the rest under \"More options\" "
                               "(collapsed), so a simple job is a short form.", "Fewer questions", "P3"))
        # the same finding from several cases is one finding, with a count
        merged, order = {}, []
        for f in out:
            k = (f.where, f.recommendation)
            if k in merged:
                merged[k].count += 1
            else:
                merged[k] = f
                order.append(k)
        return sorted((merged[k] for k in order), key=lambda f: f.priority)

    def summary_rows(self):
        rows = []
        for (kind, name, mid), walks in self.modules().items():
            full = [w for w in walks if w.goal_reached]
            clicks = max((w.clicks_to_goal for w in full), default=None)
            screens = max((w.screens_to_goal for w in full), default=None)
            # only steps the test went on from (the last step of a walk has nothing after it)
            steps = [s for w in walks for s in w.director_steps if s["next"] or not s["guided"]]
            good = sum(1 for s in steps if s["guided"] and s["matches"])
            cov = f"{round(100 * good / len(steps))}% ({good}/{len(steps)})" if steps else "—"
            pr = Counter(f.priority for f in self.module_findings(walks))
            rows.append((name, kind, len(walks), clicks, screens, cov, pr["P1"], pr["P2"], pr["P3"]))
        return rows

    def write(self):
        lines = ["# UX findings - human-style Estimator tests", "",
                 f"Run {self.stamp}. Spec: *AI-Prowler Estimator - Human-Style Test Plan* §5.4. Findings never fail a "
                 "test; Claude turns them into recommendations in the spec's §12 for David to approve.", "",
                 "Targets to \"quote ready\": service ≤ 3 screens, ≤ 15 clicks; trade without plans ≤ 5 screens, "
                 "≤ 30 clicks. Director coverage = steps where the Director showed a next step that matched what the "
                 "test did next.", "",
                 "| Module | Kind | Cases | Clicks | Screens | Director coverage | P1 | P2 | P3 |",
                 "|---|---|---|---|---|---|---|---|---|"]
        for r in self.summary_rows():
            lines.append("| " + " | ".join("—" if v is None else str(v) for v in r) + " |")
        for (kind, name, mid), walks in self.modules().items():
            lines += ["", f"## {name} ({kind}, `{mid}`)", ""]
            full = [w for w in walks if w.goal_reached]
            if full:
                w = full[0]
                lines.append(f"Path walked ({w.case_name}): " + " → ".join(w.trail))
                lines.append("")
                lines.append("Director, step by step:")
                for s in w.director_steps:
                    mark = ("✗ none" if not s["guided"] else "✓" if s["matches"] else
                            "(last step)" if not s["next"] else "≠ didn't match")
                    lines.append(f"- {s['step']}: {mark} — \"{s['said'] or ''}\" (the test did next: {s['next']})")
                lines.append("")
            fs = self.module_findings(walks)
            if not fs:
                lines.append("No findings.")
                continue
            lines += ["| # | Priority | Where | What the test had to do | Measure | Recommendation | Kind | Seen |",
                      "|---|---|---|---|---|---|---|---|"]
            for n, f in enumerate(fs, 1):
                lines.append(f"| {n} | {f.priority} | {f.where} | {f.did} | {f.measure} | {f.recommendation} | "
                             f"{f.kind} | {f.count}× |")
        path = self.dir / "UX findings.md"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path


RUN = Run()


class Finding:
    def __init__(self, module_id, where, did, measure, recommendation, kind, priority):
        self.module_id, self.where, self.did, self.measure = module_id, where, did, measure
        self.recommendation, self.kind, self.priority, self.count = recommendation, kind, priority, 1


# ------------------------------------------------------------------ one walk through the app
class Walk:
    """One person's path through the app for one module and case. Use its steps, not page.click, so it's counted."""

    def __init__(self, page, module_id, module_name, kind, case_name=""):
        self.page = page
        self.module_id, self.module_name, self.kind, self.case_name = module_id, module_name, kind, case_name
        self.clicks = self.keys = 0
        self.routes, self.trail = [], []
        self.director_steps, self.findings, self.messages, self.waits = [], [], [], []
        self.questions_shown, self.questions_answered = {}, []
        self.goal_reached = False
        self.saw_options = False        # the good / better / best button showed at some step
        self.clicks_to_goal = self.screens_to_goal = None
        self._seen_words = set()
        self._pending = None            # the Director step waiting to learn what the test did next
        RUN.walks.append(self)

    # --- bookkeeping
    def _route(self):
        url = self.page.url
        h = url.split("#", 1)[1] if "#" in url else "/"
        return h.split("?", 1)[0] or "/"

    def _screen(self):
        r = self._route()
        if not self.routes or self.routes[-1] != r:
            self.routes.append(r)

    def find(self, where, did, measure, recommendation, kind, priority):
        self.findings.append(Finding(self.module_id, where, did, measure, recommendation, kind, priority))

    def _did(self, what):
        """Tell the pending Director step what the test actually did next."""
        if self._pending is not None:
            s, words = self._pending
            s["next"] = what
            s["matches"] = bool(s["said"]) and any(w in s["said"].lower() for w in words)
            if s["guided"] and not s["matches"]:
                self.find(s["where"], f"the Director said \"{s['said']}\" but the next step was: {what}",
                          "Director next step didn't match",
                          f"Make the Director's next step after \"{s['step']}\" name what to do: {what}.",
                          "Director text", "P2")
            self._pending = None
        self.trail.append(what)

    def _scan(self, where):
        """Wording and messages on the screen now (spec §5.4)."""
        try:
            text = self.page.inner_text("#main")
        except Exception:  # noqa: BLE001 - mid-navigation
            return
        found = sorted({m.group(0) for m in SNAKE.finditer(text)} | {w for w in INTERNAL_WORDS if w in text} |
                       {m.group(0) for m in TOOL_SYNTAX.finditer(text)})
        new = [w for w in found if w not in self._seen_words]
        if new:
            self._seen_words.update(new)
            self.find(where, f"saw internal names on the screen: {', '.join(new)}", "wording",
                      "Show these as plain words (the label or description) instead of the internal name.",
                      "Wording", "P3")
        for e in self.page.locator("#main .error:visible").all_inner_texts():
            e = e.strip()
            if not e or e in self.messages:
                continue
            self.messages.append(e)
            bad = HTTP_WORDS.search(e) or SNAKE.search(e)
            long = len(re.findall(r"[.!?](\s|$)", e)) > 2
            if bad or long:
                self.find(where, f"saw the message \"{e[:160]}\"", "message " + ("jargon" if bad else "too long"),
                          "Say what went wrong and what to do about it in one or two plain sentences.", "Wording", "P2")

    def _dead_end(self, where):
        n = self.page.locator("#main .primary:visible, #main button.primary:visible, #main a.primary:visible").count()
        if not n:
            self.find(where, "the screen had no main button to move the job on", "dead end",
                      "Give this screen one clear next-step button (the Director's next step).", "Director action",
                      "P1")

    # --- the steps a person takes
    def goto(self, hash_path, wait_for, what="open the screen"):
        self.page.goto(self.page.base + hash_path)
        self.page.wait_for_selector(wait_for)
        self._close_tour()
        self._did(what)
        self._screen()
        self._scan(what)

    def _close_tour(self):
        self.page.wait_for_timeout(300)
        if self.page.locator("#tour-pop:visible").count():
            self.page.click("#tour-x")
            self.page.wait_for_selector("#tour-pop", state="hidden")

    def click(self, selector, wait_for=None, what=None, where=None):
        what = what or selector
        self._did(what)
        t = time.monotonic()
        self.page.click(selector)
        self.clicks += 1
        if wait_for:
            self.page.wait_for_selector(wait_for, timeout=20000)
        took = time.monotonic() - t
        self.waits.append((what, took))
        if took > SLOW_SECONDS:
            self.find(where or what, f"waited {took:.1f} s after: {what}", f"wait {took:.1f} s > {SLOW_SECONDS:.0f} s",
                      "Show a progress message right away, or make the step faster.", "Layout", "P2")
        self._screen()
        self._scan(where or what)

    def type(self, selector, value):
        loc = self.page.locator(selector)
        loc.click()
        self.clicks += 1
        text = str(value)
        if HUMAN:
            loc.fill("")
            loc.press_sequentially(text, delay=60)
        else:
            loc.fill(text)
        self.keys += len(text)

    def choose(self, selector, label):
        self.page.select_option(selector, label=label)
        self.clicks += 2                                   # open the list, pick the line

    def tick(self, selector, on=True):
        box = self.page.locator(selector)
        if box.is_checked() != bool(on):
            box.click()
            self.clicks += 1

    def director(self, step, selector, next_words, where=None):
        """Read the Director's next step after `step` (spec §5.4 "Director next step"). `next_words`: words that
        would tell the user the step the test is about to do. A missing next step is a P1 finding."""
        where = where or step
        said = ""
        loc = self.page.locator(selector)
        if loc.count() and loc.first.is_visible():
            said = " ".join(loc.first.inner_text().split())
        s = {"step": step, "where": where, "said": said, "guided": bool(said), "matches": False, "next": ""}
        self.director_steps.append(s)
        if not said:
            self.find(where, f"after \"{step}\" no next step was shown", "no Director next step",
                      f"After \"{step}\", have the Director say what to do next.", "Director text", "P1")
        else:
            tool = sorted({m.group(0) for m in TOOL_SYNTAX.finditer(said)})
            if tool:
                self.find(where, f"the Director's next step shows the AI's tool commands: {', '.join(tool)}",
                          "Director text written for the AI",
                          "Write the on-screen next step for a person (\"tick Use the sample prices, then Approve\"); "
                          "keep the tool arguments for the AI only.", "Director text", "P2")
            sentences = len(re.findall(r"[.!?](?:\s|$)", said))
            if sentences > 3:
                self.find(where, f"the Director's next step is {sentences} sentences long", "Director text too long",
                          "Lead with the one thing to do next; move the rest to a \"Why?\" line or a notice.",
                          "Director text", "P3")
        self._pending = (s, [w.lower() for w in next_words])
        self._dead_end(where)
        return said

    # --- Quick estimate (services and trades without plans)
    def open_quick(self):
        self.goto("#/quick", "#quick-module", "open ⚡ Quick estimate")

    def pick_module(self):
        self._did(f"pick {self.module_name}")
        self.choose("#quick-module", self.module_name)
        self.page.wait_for_selector("#quick-price")
        self._screen()
        self._scan("Quick estimate, after picking " + self.module_name)

    def answer_questions(self, questions, answers):
        """Type each answer the way a person would: a number in its box, a choice by its label, a yes/no ticked."""
        by_id = {q["id"]: q for q in questions}
        for q in questions:
            if not q.get("more") and not q.get("show_if"):     # collapsed (T5/B3) or shown only for some choices (B3)
                self.questions_shown[q["id"]] = q.get("label", q["id"])
        self._did("answer the questions")
        # a question shown only for some choices (B3 show_if) is answered after the choice that shows it, like a person
        order = sorted(answers.items(), key=lambda kv: bool((by_id.get(kv[0]) or {}).get("show_if")))
        for qid, value in order:
            q = by_id.get(qid)
            assert q is not None, f"{self.module_id}: the golden case answers '{qid}', which isn't on the form"
            sel = "#q-" + qid
            if q.get("more"):                                     # T5/B3: open its collapsed group like a person
                box = self.page.locator(f"details.more-options:has({sel})")
                if box.count() and box.get_attribute("open") is None:
                    box.locator("summary").click()
                    self.clicks += 1
            if q["type"] == "boolean":
                self.tick(sel, bool(value))
            elif q["type"] == "choice":
                label = next((c["label"] for c in q.get("choices", []) if str(c["value"]) == str(value)), None)
                assert label, f"{self.module_id}: '{value}' isn't one of the choices for '{qid}'"
                self.choose(sel, label)
            elif q["type"] == "list":
                self.fill_list(q, value or [])
            else:
                self.type(sel, value)
            if value != q.get("default"):
                self.questions_answered.append(qid)

    def fill_list(self, q, rows):
        """A list question (windows, shutters, blinds): one table row per item, ＋ Add row for each extra one, each cell
        typed or picked by its label; rows the form already had beyond these are removed with ✕."""
        box = self.page.locator(f'[data-list="{q["id"]}"]')
        cols = {c["id"]: c for c in q.get("columns") or []}
        for n, row in enumerate(rows):
            if n >= box.locator("tr[data-row]").count():
                box.locator(f'[data-list-add="{q["id"]}"]').click()
                self.clicks += 1
            tr = box.locator("tr[data-row]").nth(n)
            for cid, v in row.items():
                c = cols.get(cid)
                assert c is not None, f"{self.module_id}: the list '{q['id']}' has no column '{cid}'"
                cell = tr.locator(f'[data-col="{cid}"]')
                if c.get("type") == "choice":
                    label = next((x["label"] for x in c.get("choices", []) if str(x["value"]) == str(v)), None)
                    assert label, f"{self.module_id}: '{v}' isn't a choice for column '{cid}'"
                    cell.select_option(label=label)
                    self.clicks += 2
                else:
                    cell.click()
                    cell.fill(str(v))
                    self.clicks += 1
                    self.keys += len(str(v))
        while box.locator("tr[data-row]").count() > max(len(rows), 1):
            box.locator("tr[data-row]").last.locator("button").click()
            self.clicks += 1

    def follow_director(self, goal_selector="#job-outcome", limit=8):
        """On the job page, do what the Director's next step asks - sign off the review, approve, send - until the
        quote is sent. Each step's text is checked the same way as the other Director steps."""
        for _ in range(limit):
            if self.page.locator("#job-options-price").count():
                self.saw_options = True
            if self.page.locator(goal_selector).count():
                return True
            if self.page.locator("#job-review-approve:enabled").count():          # T1: one step for an owner
                self.director("open the job (review)", "#job-say", ["sign off and approve"], "Job page, review")
                if self.page.locator("#job-samples").count():
                    self.tick("#job-samples", True)
                self.click("#job-review-approve", "#job-next", "press ✓ Sign off and approve", "Job page, review")
            elif self.page.locator("#job-review:enabled").count():
                self.director("open the job (review)", "#job-say", ["sign off", "review", "check"], "Job page, review")
                self.click("#job-review", "#job-next", "press Sign off the review", "Job page, review")
            elif self.page.locator("#job-approve:enabled").count():
                self.director("open the job (approve)", "#job-say", ["approve"], "Job page, before approving")
                self.approve()
            elif self.page.locator("#job-send").count():
                self.director("✓ Approve", "#job-say", ["send"], "Job page, approved")
                self.send()
            else:
                return False
            # the app's own "done" signal: the step's "Working…" message is gone (the job page redraws when it's done)
            self.page.wait_for_function("() => { const m = document.getElementById('job-message');"
                                        " return !m || !m.textContent.includes('Working'); }", timeout=20000)
            err = self.page.locator("#job-message .error")
            assert not err.count(), err.first.inner_text()
        return self.page.locator(goal_selector).count() > 0

    def price_it(self):
        self.click("#quick-price", "#quick-total, #quick-result .error", "press Price it", "Quick estimate, Price it")
        err = self.page.locator("#quick-result .error")
        assert not err.count(), "Price it failed: " + err.first.inner_text()
        return self.page.inner_text("#quick-total .big-money").strip()

    def screen_text(self, selector):
        return self.page.inner_text(selector)

    # --- the Director's job page (approve, send)
    def approve(self):
        """Tick what the approval needs (the checklist, sample prices) and press ✓ Approve."""
        self._did("approve the quote")
        for box in ("#job-checklist", "#job-samples"):
            if self.page.locator(box).count():
                self.tick(box, True)
        self.click("#job-approve", "#job-send, #job-message .error", "press ✓ Approve", "Job page, approve")

    def send(self, to="customer@example.com"):
        self._did("send the quote")
        self.type("#job-send-to", to)
        self.click("#job-send", "#job-confirm", "press 📨 Send the quote…", "Job page, send")
        self.click("#job-confirm", "#job-outcome, #job-message .error", "press Yes (send)", "Job page, send")

    def approve_and_send(self, to="customer@example.com"):
        """On the priced quick estimate (U4): the customer's email, the ticks the approval needs, ✓ Approve and send,
        then Yes to the send question."""
        self._did("approve and send the quote")
        self.type("#quick-send-to", to)
        for box in ("#quick-checklist", "#quick-samples"):
            if self.page.locator(box).count():
                self.tick(box, True)
        self.click("#quick-approve-send", "#job-confirm, #job-message .error", "press ✓ Approve and send",
                   "Quick estimate, approve and send")
        if self.page.locator("#job-confirm").count():
            self.click("#job-confirm", "#quick-sent, #job-message .error", "press Yes (send)",
                       "Quick estimate, approve and send")

    def reached(self, goal="quote ready"):
        """The walk got to its goal: record clicks and screens and compare with the targets."""
        self.goal_reached = True
        self.clicks_to_goal, self.screens_to_goal = self.clicks, len(self.routes)
        t = TARGETS.get(self.kind)
        if t:
            if self.screens_to_goal > t["screens"]:
                self.find(goal, f"went through {' → '.join(self.routes)}",
                          f"screens {self.screens_to_goal} vs target {t['screens']}",
                          "Let the user finish this from fewer screens (the Director's buttons on the same page).",
                          "Director action", "P2")
            if self.clicks_to_goal > t["clicks"]:
                self.find(goal, f"{self.clicks_to_goal} clicks and {self.keys} keystrokes",
                          f"clicks {self.clicks_to_goal} vs target {t['clicks']}",
                          "Cut the clicks: better defaults or fewer things to tick.", "Defaults", "P2")
        self._did(goal)
        self.screenshot()

    def screenshot(self, name=None):
        safe = re.sub(r"[^A-Za-z0-9 ._-]+", "", f"{self.module_id} {name or self.case_name}")[:90].strip()
        try:
            self.page.screenshot(path=str(RUN.dir / (safe + ".png")), full_page=True)
        except Exception:  # noqa: BLE001 - evidence only
            pass
