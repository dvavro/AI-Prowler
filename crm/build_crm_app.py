"""Build the CRM app page (crm\\index.html):  python build_crm_app.py [--check]

The CRM is its own app at /crm/ (2026-12-18, David: "I want the CRM app to be a separate app"). Its page is built
only from files in this folder - nothing is taken from the Jobs app any more:
  - crm_app_shell.html       the page: sign-in, update banner, the screens' container
  - crm_base.css             the base look (cards, buttons, sheets) - a copy of what it once shared with the Jobs app
  - crm_version_badge.html   the version badge (pointed at /crm/)
  - crm_screens.html         the CRM screens (Home, Today, Customers, Sales, Public bids, ...) - EDIT THE CRM HERE
The app icons are icon-192.png / icon-512.png in this folder.

--check  builds in memory and exits 1 if crm\\index.html is missing or out of date.
Run this script after any change to those files; never edit crm\\index.html by hand.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SHELL = os.path.join(HERE, "crm_app_shell.html")
CSS = os.path.join(HERE, "crm_base.css")
BADGE = os.path.join(HERE, "crm_version_badge.html")
SCREENS = os.path.join(HERE, "crm_screens.html")
OUT = os.path.join(HERE, "index.html")
LOGO = "/crm/icon-192.png"

CRM_START = "<!-- ── CRM (2026-12-05)"
CRM_END = "<!-- ── end CRM ── -->"


class BuildError(Exception):
    pass


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def pieces():
    """The CRM's own pieces, as a dict."""
    screens = _read(SCREENS)
    if not (screens.startswith(CRM_START) and screens.rstrip().endswith(CRM_END)):
        raise BuildError("crm_screens.html must start with the CRM marker and end with the end-CRM marker.")
    badge = _read(BADGE)
    if "'/crm/'" not in badge:
        raise BuildError("crm_version_badge.html must set APP_ROOT = '/crm/'.")
    return {"css": _read(CSS), "logo": LOGO, "badge": badge, "block": screens}


def build():
    """The finished page as text."""
    shell = _read(SHELL)
    p = pieces()
    for key in ("/*@@CRM_BASE_CSS@@*/", "@@LOGO@@", "<!--@@VERSION_BADGE@@-->", "<!--@@CRM_BLOCK@@-->"):
        if key not in shell:
            raise BuildError(f"The shell is missing {key}.")
    return (shell.replace("/*@@CRM_BASE_CSS@@*/", p["css"])
                 .replace("@@LOGO@@", p["logo"])
                 .replace("<!--@@VERSION_BADGE@@-->", p["badge"])
                 .replace("<!--@@CRM_BLOCK@@-->", p["block"]))


def main(argv):
    page = build()
    if "--check" in argv:
        try:
            same = _read(OUT) == page
        except OSError:
            same = False
        print("crm\\index.html is up to date." if same
              else "crm\\index.html is OUT OF DATE - run build_crm_app.py")
        return 0 if same else 1
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(page)
    print(f"Wrote crm\\index.html ({len(page):,} characters).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
