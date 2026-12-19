"""The customer page shows the AI assistant's answer as tidy HTML (2026-12-16, David: a sales answer showed raw
**bold** and "- " bullets run together). Runs the page's own esc() and answerHtml() in Node."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

HTML = (Path(__file__).resolve().parents[2] / "desk" / "support.html").read_text(encoding="utf-8")


def _fn(name):
    m = re.search(rf"function {name}\(.*?\n}}\n", HTML, re.S)
    assert m, name
    return m.group(0)


def _render(text):
    if not shutil.which("node"):
        pytest.skip("node isn't installed")
    js = _fn("esc") + _fn("answerHtml") + f"process.stdout.write(answerHtml({json.dumps(text)}));"
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_bold_bullets_paragraphs_and_links():
    out = _render("AI-Prowler helps:\n- **Jobs** and scheduling\n- HR tools\n\n**Next step:** see "
                  "https://www.ai-prowler.com.\n1. Download\n2. Add a folder")
    assert '<p class="ans">AI-Prowler helps:</p>' in out
    assert '<ul class="ans"><li><b>Jobs</b> and scheduling</li><li>HR tools</li></ul>' in out
    assert '<a href="https://www.ai-prowler.com" target="_blank" rel="noopener">https://www.ai-prowler.com</a>.' in out
    assert '<ol class="ans"><li>Download</li><li>Add a folder</li></ol>' in out
    assert "**" not in out


def test_nothing_from_the_answer_becomes_html_of_its_own():
    out = _render('<script>alert(1)</script> **<img src=x onerror=alert(1)>**\n'
                  '- javascript:alert(1)\nhttps://x.com/"onmouseover="alert(1)')
    assert "<script" not in out and "<img" not in out and 'href="javascript' not in out
    assert "&lt;script&gt;" in out
    assert '"onmouseover="' not in out                          # quotes stay escaped inside the link


def test_every_chat_on_the_page_uses_it():
    assert HTML.count("${answerHtml(x.a)}") == 3 and "${esc(x.a)}" not in HTML
