"""Lexi without an AI key: a new install has no Claude account and no Agent API Key (2026-12-27: "this is the first thing that must be setup
if the user wants help by using Lexi"). What she can do without one, why one is needed, where to get it, where it goes, and what a refusal by
the AI company means - in plain words, without any AI. Nothing here ever asks for the key itself."""
import re

NAMES = {"claude": "Claude", "grok": "Grok", "muse": "Muse", "open": "The AI on this PC"}
RUNNERS = {"claude": "claude_api", "grok": "grok_api", "muse": "muse_api", "open": "open_api"}      # open: open_model.py, no key
KEY_LINK = {"label": "Get a Claude key", "url": "https://platform.claude.com/settings/keys"}
BILLING = {"claude": {"label": "Add credit at Claude", "url": "https://platform.claude.com/settings/billing"},
           "grok": {"label": "Open the Grok console", "url": "https://console.x.ai"}, "muse": {"label": "Open the Muse console", "url": "https://dev.meta.ai"}}
WHERE = "in the AI-Prowler window, on the Small Business tab, in the Agent API Key box at the top"
STEPS = ("1. Open platform.claude.com and sign in, or make an account there. It's a separate account from the Claude chat app, and a Claude "
         "subscription isn't needed.\n2. On its Billing page, add a little credit.\n3. On its API keys page, press Create key and copy the key. "
         f"Choose a long expiry: when a key runs out, I stop until there's a new one.\n4. Paste it {WHERE}, in the Claude row, and press Save. "
         "A Grok or Muse key works too.")
FREE = ("Without a key I can already walk you through the setup, show you with my cursor how to do things, take you to any page, and tell you what's pending.")
FREE_IN_APPS = FREE.replace("walk you through the setup, ", "")          # the setup is never brought up in an app (2026-12-29)
COST = "The AI company charges you only for what you use, usually a few cents or less for a question, and AI-Prowler has its own monthly limit that you can set."
GET, SHOW, SETUP, CONNECT = "Set up my AI key", "Show me where the key goes", "Help me set up", "How do I connect Claude?"


def which(cfg=None) -> str:
    """The AI she answers with: the one chosen for AI-Prowler when it has a key, else any that has one, else ''. (Someone who saved only a Grok
    key was told that there is no key: only the chosen one was looked at.)"""
    try:
        import desk_agent_providers as prov
        import task_queue_automation as tqa
        if prov.local_on():
            return "open"
        chosen = (cfg if cfg is not None else tqa.load_config()).get("provider") or "claude"
    except Exception:  # noqa: BLE001
        return ""
    for name in dict.fromkeys((chosen, *NAMES)):
        try:
            if name in RUNNERS and prov.has_agent_key(RUNNERS[name]):
                return name
        except Exception:  # noqa: BLE001
            continue
    return ""


_KEY = r"(?:ai |agent |claude |anthropic |grok |muse )*(?:api |ai |agent )key"
_ASKS = [(kind, re.compile(p)) for kind, p in (
    ("show", r"^(?:can you |could you )?(?:show me )?where (?:does |do i put |should i put )?(?:the|my|that|this) (?:" + _KEY + r"|key)(?: goes?| to go| belongs?)?$"),
    ("without", r"\bwithout (?:an? |the |any |my )?(?:" + _KEY + r"|key|ai|account|claude(?: account)?|subscription)\b"),
    ("cost", r"^(?:how much (?:do|does|will|would) (?:you|lexi|ai prowler|this|it|an? " + _KEY + r") (?:cost|charge)(?: me)?(?: to (?:use|run|have) (?:you|lexi|it|this|ai prowler))?$|what (?:do|does) (?:you|lexi|ai prowler|this|it|an? "
             + _KEY + r") cost|how much (?:is|are) (?:you|lexi|ai prowler|an? " + _KEY + r")\b|(?:are you|is lexi|is ai prowler|is this|is it) (?:for )?free|"
             r"do i (?:have|need) to pay)"),
    ("what", r"^(?:what(?: is|s|'s)|explain|why do (?:i|you) need|do (?:i|you) need|what do (?:i|you) need) (?:an? |the |my )?" + _KEY + r"\b"),
    ("get", r"\b(?:get|need|have|buy|create|make|find|obtain|set ?up|setup|add|enter|put|save|paste|connect|use|activate|enable|where|no|missing)\b.{0,30}\b" + _KEY + r"s?\b"),
    ("get", r"^(?:" + _KEY + r"|(?:turn|switch) (?:you|lexi|yourself|your ai|the ai) on|(?:how do i |can i |i want to )?(?:activate|enable|turn on|switch on|unlock) "
            r"(?:you|lexi|your ai|the ai|your brain))$"),
    ("account", r"\b(?:need|have|create|make|get|open|set ?up|setup|sign up for|without|register)\b.{0,16}\b(?:claude|anthropic|grok|muse|ai|chatgpt) (?:pro |max |chat )?"
                r"(?:account|subscription|plan|login)\b"),
    ("account", r"^(?:please )?(?:connect|link|add|set ?up|use) (?:to |my )?(?:claude|grok|muse)(?: (?:for me|now|please))?$"),
    ("why", r"^why (?:can'?t|can ?not|won'?t|don'?t|do not|aren'?t|are) you\b.{0,12}\b(?:answer|help|talk|understand|do|work|working|reply|respond|think)\b"),
    ("about", r"^(?:what(?: is|s|'s)|tell me about|explain) (?:this )?ai prowler(?: for| about| do)?$|^what does ai prowler do$|^what(?: is|s|'s) this (?:program|app|software)(?: for)?$"),
)]


def asks(text) -> str:
    low = re.sub(r"[^a-z0-9' ]", " ", str(text or "").lower().replace("’", "'").replace("ai-prowler", "ai prowler"))
    low = re.sub(r"\s+", " ", re.sub(r"^\s*(?:hi |hey |hello |ok |okay |so |lexi |please |and |but )+", "", low.strip() + " ")).strip()
    if not low or len(low) > 160:
        return ""
    return next((kind for kind, p in _ASKS if p.search(low)), "")


def card(title, options, links=(KEY_LINK,)) -> dict:
    return {"type": "howto_choice", "title": title, "id": "win_key", "links": list(links), "options": [{"id": "say", "label": o} for o in options]}


def answer(kind, setup_open=True) -> dict:
    """{text, spoken, card} for the owner of an AI-Prowler with no key yet."""
    more = [SETUP] if setup_open else []
    FREE = globals()["FREE"] if setup_open else FREE_IN_APPS
    if kind == "about":
        text = ("AI-Prowler keeps your own files, customers, jobs, estimates and tickets on this PC, and lets an AI work with them for you. I'm Lexi: I help you "
                f"{'set it up and ' if setup_open else ''}run it. {FREE} To ask me anything in your own words, I need an AI key.")
        return _out(text, text, card("Where shall we start?", [*more, GET]))
    if kind == "cost":
        text = f"I cost nothing extra. {FREE} What needs an AI is paid to the AI company: {COST[0].lower() + COST[1:]}"
        return _out(text, text, card("Your AI key", [GET, *more]))
    if kind == "without":
        return _out(f"{FREE} What I can't do without a key is answer free questions or do work you ask for in your own words.", None, card("Your choice", [*more, GET]))
    if kind == "what":
        text = ("An AI key, also called an API key, is a long code from an AI company that lets AI-Prowler use its AI. With one saved, you can ask me anything in your own "
                f"words and I can do the work for you. {COST} {FREE}")
        return _out(text, text, card("Your AI key", [GET, SHOW, *more]))
    if kind == "account":
        text = ("There are two different things, and you can have either or both. To talk with me in your own words, I need an AI key, which comes from an account at "
                "platform.claude.com. No Claude subscription is needed for that. To use AI-Prowler from Claude's own chat instead, a free Claude account and the free Claude "
                "Desktop program on this PC are enough.")
        return _out(text, text, card("Which one?", [GET, CONNECT]))
    if kind == "why":
        return needed(setup_open)
    return _out(f"Here's how to get an AI key and save it, in about five minutes.\n{STEPS}\nNever tell me the key: type it only in that box. I'll notice when it's saved. {COST}",
                "Here's how, in about five minutes. The steps are in my window: get a key at Claude, then paste it on the Small Business tab. I'll notice when it's saved.",
                card("Your AI key", [SHOW, *more]))


def switched_off() -> bool:
    """A key is saved but none is in use (its Use box isn't ticked)."""
    try:
        import desk_agent_providers as prov
        return not which() and any(prov.agent_key_off(r) for r in RUNNERS.values())
    except Exception:  # noqa: BLE001
        return False


def needed(setup_open=True) -> dict:
    """Something that only the AI can answer, and there is no key."""
    if switched_off():
        return _out(f"That needs an AI. A key is saved, but it isn't in use. Tick Use beside it {WHERE}, then ask me again.",
                    "That needs an A.I. A key is saved, but it isn't in use. Tick Use beside it, on the Small Business tab.", card("Your AI key", [SHOW]))
    return _out(f"That needs an AI, and no AI key is saved yet, so I can't do it. {FREE if setup_open else FREE_IN_APPS} With a key you can ask me anything in your own words. It takes about five minutes to set up.",
                "That needs an A.I. key, and there isn't one saved yet. Shall I show you how to get one?", card("Set up my AI?", [GET, *([SETUP] if setup_open else [])]))


NOT_OWNER = ("That needs an AI, and the owner hasn't saved an AI key in AI-Prowler yet. Until then I can show you how to do things, take you to any page, "
             "and tell you what's pending.")


def saved(name, setup_open=True) -> dict:
    text = f"Your {NAMES.get(name, 'AI')} key is saved. Now you can ask me anything in your own words. Try: what can you do for my business?"
    return _out(text, text, card("Ready", [SETUP] if setup_open else [], links=()) if setup_open else None)


def local_words() -> str:
    import desk_agent_providers as prov
    return "I'm running on an AI on this PC. " + prov.keys_note()[0]


def _out(text, spoken, c) -> dict:
    return {"text": text, "spoken": spoken or text, "card": c, "deterministic": True}


def trouble(error, name="claude", owner=True) -> dict | None:
    """What the AI company's refusal means for the owner, or None when it's just out of reach. Never repeats what it sent back."""
    e, who = str(error or "").lower(), NAMES.get(name, "the AI company")
    link = BILLING.get(name)
    if name == "open":
        if re.search(r"\bapi key\b.{0,40}\bpictures?\b", e):
            say = "I can't look at pictures with the AI on this PC. That needs an API key as well, saved and in use."
        elif "too long" in e or "too much" in e:
            say = "That was too much at once for the AI on this PC. Ask me about one part of it."
        elif "is starting" in e:
            return _out("The AI on this PC is starting. Ask me again in a few minutes. Nothing was changed.", None, None)
        elif "answering" in e:
            say = "The AI on this PC isn't answering. The program that runs it may be closed."
        else:
            return None
        return _out(say + (" You can start it, or switch it off, " + WHERE + "." if owner and "answering" in e else "") + " Nothing was changed.", None, None)
    if re.search(r"credit balance|insufficient|billing|payment|\b402\b|out of credit|no credits|spend(?:ing)? limit", e):
        say, link = f"Your key works, but there's no credit left at {who}. Add some on its billing page, then ask me again.", link
    elif re.search(r"\b401\b|authentication|invalid.{0,12}key|incorrect api key|expired", e):
        say = f"{who} doesn't accept the saved key. It may be mistyped, deleted or expired. Make a new one and paste it {WHERE}."
        link = KEY_LINK if name == "claude" else link
    elif re.search(r"\b403\b|permission", e):
        say = f"{who} says this key isn't allowed to do that. Check it on the key page there, or make a new one."
        link = KEY_LINK if name == "claude" else link
    elif re.search(r"\b429\b|rate.?limit|\b529\b|overloaded", e):
        return _out(f"{who} is busy or your account's limit per minute is reached. Please ask me again in a minute.", None, None)
    else:
        return None
    if not owner:
        return _out("The AI key for this AI-Prowler isn't working just now. Please tell the owner.", None, None)
    return _out(say + " Nothing was changed.", None, card("Your AI key", [SHOW], links=[link] if link else ()))
