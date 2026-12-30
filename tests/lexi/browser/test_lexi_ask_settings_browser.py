"""Lexi settings: Ask Lexi phone keys (2026-12-21).

Create a key (shown once, with the address and the Android script), see it listed,
revoke it. The generated Android HTTP Shortcuts script is then run in Node with fake
sendHttpRequest / prompt / speak to prove it asks, confirms, and reads the answer.
"""
import json
import shutil
import subprocess

import pytest

from test_lexi_browser import _open_panel, _wait

_FAKE_HTTP_SHORTCUTS = r"""
const replies = [
  {say: "Ready to send the invoice to Ana. To go ahead, say send it.", next: "confirm"},
  {say: "Sent.", next: "done"}];
const log = {sent: [], spoken: [], dialogs: [], prompts: 0};
global.sendHttpRequest = (url, o) => {
  log.sent.push({url, auth: o.headers.Authorization, body: JSON.parse(o.body)});
  return {status: "success", response: {body: JSON.stringify(replies.shift()), statusCode: 200}};
};
const answers = ["send Ana her invoice", "send it"];
global.prompt = (m) => { log.prompts++; return answers.shift() || null; };
global.speak = (t) => log.spoken.push(t);
global.showDialog = (t) => log.dialogs.push(t);
eval(require("fs").readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(log));
"""


SIRI_LINK = "https://www.icloud.com/shortcuts/0123456789abcdef0123456789abcdef"


def test_owner_link_then_iphone_one_tap_siri_setup(page):
    """David, 2026-12-21: one tap on the iPhone makes a key, copies a setup code
    (LEXI1|address|key) and links to the shared master "Ask Lexi" shortcut."""
    page.add_init_script("window.__lexiForceIOS = true;")
    try:
        page.context.grant_permissions(["clipboard-read", "clipboard-write"])
    except Exception:
        pass
    _open_panel(page)
    page.evaluate("() => openOver('settingsCard')")          # behind the menu
    page.click("#askLexiBox summary")
    _wait(page, "() => !document.getElementById('siriOwner').classList.contains('hidden')")
    # no link yet: no one-tap button, only the owner's link box
    assert page.evaluate("() => document.getElementById('siriQuick').classList.contains('hidden')")
    page.fill("#siriLinkInput", "https://evil.example/shortcuts/x")
    page.click("#siriLinkSave")
    _wait(page, "() => document.getElementById('siriLinkMsg').textContent.includes('iCloud')")
    page.problems[:] = [p for p in page.problems if "status of 400" not in p]
    page.fill("#siriLinkInput", SIRI_LINK)
    page.click("#siriLinkSave")
    _wait(page, "() => !document.getElementById('siriQuick').classList.contains('hidden')")
    assert "Saved" in page.inner_text("#siriLinkMsg")

    page.click("#siriAddBtn")
    _wait(page, "() => !document.getElementById('siriStep2').classList.contains('hidden')")
    code = page.input_value("#siriCode")
    head, url, key = code.split("|")
    assert head == "LEXI1" and url.endswith("/lexi-api/ask") and key.startswith("lxa_")
    assert page.get_attribute("#siriOpen", "href") == SIRI_LINK
    _wait(page, "() => document.getElementById('askKeyList').innerText.includes('iPhone Siri')")
    try:                                    # copied inside the tap (when the browser allows)
        clip = page.evaluate("() => navigator.clipboard.readText()")
        assert clip == code
    except Exception:
        assert "Copy again" in page.inner_text("#siriMsg")


def test_siri_one_tap_hidden_off_iphone(page):
    _open_panel(page)
    page.evaluate("() => openOver('settingsCard')")          # behind the menu
    page.click("#askLexiBox summary")
    _wait(page, "() => !document.getElementById('siriOwner').classList.contains('hidden')")
    page.fill("#siriLinkInput", SIRI_LINK)
    page.click("#siriLinkSave")
    _wait(page, "() => document.getElementById('siriLinkMsg').textContent.includes('Saved')")
    # a PC browser can't add Siri shortcuts: the button stays hidden there
    assert page.evaluate("() => document.getElementById('siriQuick').classList.contains('hidden')")


def test_create_list_revoke_key_and_android_script(page, tmp_path):
    _open_panel(page)
    page.evaluate("() => openOver('settingsCard')")          # behind the menu
    page.click("#askLexiBox summary")
    page.fill("#askKeyLabel", "Car phone")
    page.click("#askKeyCreate")
    _wait(page, "() => !document.getElementById('askKeyNew').classList.contains('hidden')")
    key = page.input_value("#askKey")
    url = page.input_value("#askUrl")
    assert key.startswith("lxa_") and url.endswith("/lexi-api/ask")
    assert "only works on this PC" in page.inner_text("#askKeyMsg")   # test server is 127.0.0.1
    script = page.input_value("#askAndroidScript")
    assert key in script and url in script
    _wait(page, "() => document.getElementById('askKeyList').innerText.includes('Car phone')")

    # the generated Android script really asks, confirms, and reads the answer
    node = shutil.which("node")
    if node:
        sp = tmp_path / "ask_lexi_android.js"
        sp.write_text(script, encoding="utf-8")
        hp = tmp_path / "harness.js"
        hp.write_text(_FAKE_HTTP_SHORTCUTS, encoding="utf-8")
        r = subprocess.run([node, str(hp), str(sp)], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        log = json.loads(r.stdout.strip().splitlines()[-1])
        assert [s["body"]["text"] for s in log["sent"]] == ["send Ana her invoice", "send it"]
        assert all(s["auth"] == "Bearer " + key and s["url"] == url for s in log["sent"])
        assert log["spoken"][-1] == "Sent." and log["dialogs"] == ["Sent."]

    # (the key reaching /lexi-api/ask through the real router is covered by
    # tests/lexi/test_lexi_ask.py and the live check; this sandbox has no router)
    page.on("dialog", lambda d: d.accept())
    page.click("#askKeyList button")
    _wait(page, "() => !document.getElementById('askKeyList').innerText.includes('Car phone')")
    assert "revoked" in page.inner_text("#askKeyMsg").lower()
    # the key is never kept in the page's storage
    stored = page.evaluate("() => JSON.stringify(localStorage) + JSON.stringify(sessionStorage)")
    assert key not in stored
