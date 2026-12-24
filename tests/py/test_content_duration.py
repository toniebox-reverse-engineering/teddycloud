"""
ContentDuration: the length of what the box plays, from the TAF of the placed tag. 0 when the box plays
something else (#409).

    make test_py TESTS=content_duration
"""

import http.client
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import rtnl  # noqa: E402
from sim.box import Box, SseListener  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")

# content directory 0A0B0C24/500304E0; the box sends the two 4-byte halves swapped
BOX_UID = 0x240C0B0AE0040350
CONTENT = Path(SANDBOX or ".") / "data" / "content" / "default" / "0A0B0C24" / "500304E0"
LIBRARY = Path(SANDBOX or ".") / "data" / "library"
SECONDS = 95


def web(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=60)
    try:
        conn.request(method, path, body, headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read().decode(errors="replace")
    finally:
        conn.close()


@pytest.fixture(scope="module")
def audio_id():
    """Puts a TAF on the tag and returns its audio id."""
    wav = LIBRARY / "duration.wav"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", f"sine=frequency=440:sample_rate=48000:duration={SECONDS}",
                    "-ac", "2", str(wav)], check=True)
    status, text = web("POST", "/api/fileEncode?special=library", "source=duration.wav&target=duration.taf",
                       {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200, text
    CONTENT.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(LIBRARY / "duration.taf", CONTENT)
    files = json.loads(web("GET", "/api/fileIndexV2?special=library&path=%2F")[1])["files"]
    return next(f["tafHeader"]["audioId"] for f in files if f["name"] == "duration.taf")


def test_duration_of_the_content(audio_id):
    box = Box("deadbeef0409", SANDBOX, BASE.hostname, HTTPS_API_PORT)
    sse = SseListener(BASE.hostname, BASE.port)
    try:
        time.sleep(0.3)  # let the server register the subscription
        # the audio on the tag, then something else
        for sequence, value in ((1, audio_id), (3, audio_id ^ 1)):
            box.rtnl(rtnl.frame(rtnl.tag_placed(BOX_UID, sequence=sequence)), rtnl.frame(rtnl.audio_id(value, sequence=sequence + 1)))
        known, unknown = (int(d) for d in sse.wait_for("ContentDuration", count=2, timeout=10))
        # the encoder drops the last part of the audio, up to a block of 4 KB
        assert SECONDS - 2 <= known <= SECONDS
        assert unknown == 0
    finally:
        sse.close()
        box.close()
