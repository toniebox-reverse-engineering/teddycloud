"""
A short stream source or playlist is encoded within milliseconds. The request must still be answered,
not wait forever for an encoder that is already done.

    make test_py TESTS=stream_short
"""

import http.client
import json
import os
import sys
from pathlib import Path
from urllib.parse import quote, urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import profiles  # noqa: E402
from sim.box import Box  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")

RUID = "0a0b0c16500304e0"
LIBRARY = Path(SANDBOX or ".") / "data" / "library"


def web(path, body, headers=None):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=10)
    try:
        conn.request("POST", path, body, headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read().decode(errors="replace")
    finally:
        conn.close()


@pytest.fixture
def box():
    b = Box("deadbeef0616", SANDBOX, BASE.hostname, HTTPS_API_PORT)
    yield b
    b.close()


@pytest.fixture(autouse=True)
def no_buffering():
    settings = {"encode.ffmpeg_sweep_startup_buffer": ("false", "true"), "encode.ffmpeg_stream_buffer_ms": ("0", "2000")}
    for name, (value, _) in settings.items():
        assert web(f"/api/settings/set/{name}", value)[0] == 200
    yield
    for name, (_, default) in settings.items():
        web(f"/api/settings/set/{name}", default)


@pytest.fixture
def instant_ffmpeg():
    """Done before the server looks for the first time: how long the real one takes depends on the machine."""
    ffmpeg = Path(SANDBOX) / "bin" / "ffmpeg"
    ffmpeg.parent.mkdir(exist_ok=True)
    ffmpeg.write_text("#!/bin/sh\nexec head -c 19200 /dev/zero\n")  # 0.1 s of silence
    ffmpeg.chmod(0o755)
    yield
    ffmpeg.unlink()


@pytest.fixture(params=["file", "playlist"])
def source(request):
    LIBRARY.mkdir(parents=True, exist_ok=True)
    (LIBRARY / "__short.wav").write_bytes(b"read by instant_ffmpeg only")
    (LIBRARY / "__short.tap").write_text(json.dumps({
        "type": "tap", "audio_id": 0x5F900000, "filepath": "lib://__short_tap.taf", "name": "Short",
        "files": [{"filepath": "lib://__short.wav", "name": "1"}]}))
    return {"file": str(LIBRARY / "__short.wav"), "playlist": "lib://__short.tap"}[request.param]


def test_short_source_is_sent(box, instant_ffmpeg, source):
    status, text = web(f"/content/json/set/{RUID}", "source=" + quote(source), {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200, text

    sock = box.connect()
    sock.settimeout(10)
    try:
        sock.sendall((f"GET /v2/content/{RUID} HTTP/1.1\r\nHost: {box.host}\r\nUser-Agent: {box.user_agent}\r\n"
                      f"Authorization: {profiles.AUTHORIZATION}\r\n\r\n").encode())
        answer = b""
        while len(answer) < 4096 + 512:  # the header of the TAF and the start of the audio
            chunk = sock.recv(65536)
            assert chunk, f"the connection was closed after {len(answer)} bytes: {answer[:100]}"
            answer += chunk
    except TimeoutError:
        pytest.fail(f"no answer, got {len(answer)} bytes")
    finally:
        sock.close()
    head, _, body = answer.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200"), head
    assert body[4096:4100] == b"OggS"
