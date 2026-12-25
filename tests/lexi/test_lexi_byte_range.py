"""iPhone silent (David, 2026-12-21): iPhone Safari will not play Lexi's
greeting/briefing clips unless /lexi/media/*.mp4 answers HTTP Range requests
with 206 Partial Content. Desktop browsers play a whole-file 200, which is why
she spoke on the PC and never on the phone."""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import panel as web  # noqa: E402

CLIP = "/lexi/media/lexi-greeting.mp4"
FULL = (Path(web.WEB_ROOT) / "media" / "lexi-greeting.mp4").read_bytes()


def _get(path, range_header=None, method="GET"):
    sent = []
    headers = [[b"range", range_header.encode()]] if range_header else []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        sent.append(msg)

    asyncio.run(web.asgi({"type": "http", "path": path, "method": method,
                          "headers": headers, "query_string": b""},
                         receive, send, None))
    h = {k.decode().lower(): v.decode() for k, v in sent[0]["headers"]}
    return sent[0]["status"], h, sent[1]["body"]


def test_first_bytes_request_gets_206():
    status, h, body = _get(CLIP, "bytes=0-1")          # what Safari asks first
    assert status == 206
    assert body == FULL[:2]
    assert h["content-range"] == f"bytes 0-1/{len(FULL)}"
    assert h["content-length"] == "2" and h["accept-ranges"] == "bytes"
    assert h["content-type"] == "video/mp4"


def test_open_ended_and_suffix_ranges():
    status, h, body = _get(CLIP, "bytes=1000-")
    assert status == 206 and body == FULL[1000:]
    assert h["content-range"] == f"bytes 1000-{len(FULL) - 1}/{len(FULL)}"
    status, h, body = _get(CLIP, "bytes=-500")
    assert status == 206 and body == FULL[-500:]
    status, h, body = _get(CLIP, f"bytes=10-{len(FULL) + 99}")   # end past the file: clipped
    assert status == 206 and body == FULL[10:]


def test_out_of_range_is_416():
    status, h, body = _get(CLIP, f"bytes={len(FULL)}-")
    assert status == 416 and body == b""
    assert h["content-range"] == f"bytes */{len(FULL)}"


def test_no_range_is_whole_file_and_says_ranges_work():
    status, h, body = _get(CLIP)
    assert status == 200 and body == FULL and h["accept-ranges"] == "bytes"
    status, h, body = _get(CLIP, "bytes=0-1,5-9")       # multi-part: whole file
    assert status == 200 and body == FULL


def test_head_sends_no_body():
    status, h, body = _get(CLIP, "bytes=0-1", method="HEAD")
    assert status == 206 and body == b"" and h["content-length"] == "2"


def test_pages_and_scripts_are_untouched():
    status, h, body = _get("/lexi/stage.js", "bytes=0-1")
    assert status == 200 and "content-range" not in h and len(body) > 1000
    status, h, body = _get("/lexi/", "bytes=0-1")
    assert status == 200 and b"<html" in body.lower()
