"""Build the CRM app page (crm\\index.html):  python build_crm_app.py [--check]

The CRM app at /crm/ is the shell in crm_app_shell.html filled in with four
pieces taken from the Jobs app page (jobs\\index.html), so both apps look the
same and run the very same CRM screens code:
  - the Jobs app's main <style> block (same look and feel)
  - the version badge (pointed at /crm/)
  - the CRM screens block (between the "CRM (2026-12-05)" and "end CRM" markers)
It also copies the app icons from jobs\\ when they are missing here.

--check  builds in memory and exits 1 if crm\\index.html is missing or out of
date (for example after a change to the CRM screens in jobs\\index.html).
Run this script again after any change to the CRM screens.
"""
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)
JOBS = os.path.join(APP, "jobs")
SHELL = os.path.join(HERE, "crm_app_shell.html")
OUT = os.path.join(HERE, "index.html")
ICONS = ("icon-192.png", "icon-512.png")

CRM_START = "<!-- ── CRM (2026-12-05)"
CRM_END = "<!-- ── end CRM ── -->"


class BuildError(Exception):
    pass


def _jobs_page():
    with open(os.path.join(JOBS, "index.html"), encoding="utf-8") as f:
        return f.read()


def pieces(jobs):
    """The four pieces from the Jobs page, as a dict."""
    head_end = jobs.find("</head>")
    m = re.search(r"<style>\n?(.*?)</style>", jobs[:head_end], re.S)
    if not m:
        raise BuildError("Could not find the Jobs app's styles.")
    css = m.group(1)

    # The logo is the app icon file (the Jobs page carries it as a large inline
    # picture; a file keeps this page small and the browser caches it).
    logo = "/crm/icon-192.png"

    vs = jobs.find('<style id="apPwaVerCss">')
    vj = jobs.find('<script id="apPwaVerJs">')
    ve = jobs.find("</script>", vj)
    if vs < 0 or vj < 0 or ve < 0:
        raise BuildError("Could not find the version badge in the Jobs page.")
    badge = jobs[vs:ve + len("</script>")]
    badge = badge.replace("var APP_ROOT = '/jobs/';", "var APP_ROOT = '/crm/';")
    badge = badge.replace('data-app="Jobs"', 'data-app="CRM"')
    if "'/crm/'" not in badge:
        raise BuildError("The version badge no longer has APP_ROOT = '/jobs/'.")

    cs = jobs.find(CRM_START)
    ce = jobs.find(CRM_END)
    if cs < 0 or ce < cs:
        raise BuildError("Could not find the CRM screens block in the Jobs page.")
    block = jobs[cs:ce + len(CRM_END)]
    return {"css": css, "logo": logo, "badge": badge, "block": block}


def build():
    """The finished page as text."""
    with open(SHELL, encoding="utf-8") as f:
        shell = f.read()
    p = pieces(_jobs_page())
    for key in ("/*@@JOBS_CSS@@*/", "@@LOGO@@", "<!--@@VERSION_BADGE@@-->", "<!--@@CRM_BLOCK@@-->"):
        if key not in shell:
            raise BuildError(f"The shell is missing {key}.")
    page = (shell.replace("/*@@JOBS_CSS@@*/", p["css"])
                 .replace("@@LOGO@@", p["logo"])
                 .replace("<!--@@VERSION_BADGE@@-->", p["badge"])
                 .replace("<!--@@CRM_BLOCK@@-->", p["block"]))
    return page


def copy_icons():
    copied = []
    for name in ICONS:
        dst = os.path.join(HERE, name)
        src = os.path.join(JOBS, name)
        if not os.path.isfile(dst) and os.path.isfile(src):
            shutil.copy2(src, dst)
            copied.append(name)
    return copied


def main(argv):
    page = build()
    if "--check" in argv:
        try:
            with open(OUT, encoding="utf-8") as f:
                same = f.read() == page
        except OSError:
            same = False
        print("crm\\index.html is up to date." if same
              else "crm\\index.html is OUT OF DATE - run build_crm_app.py")
        return 0 if same else 1
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(page)
    copied = copy_icons()
    print(f"Wrote crm\\index.html ({len(page):,} characters).")
    if copied:
        print("Copied icons from jobs:", ", ".join(copied))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
