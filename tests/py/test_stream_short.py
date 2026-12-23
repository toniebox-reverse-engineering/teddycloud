"""
A stream source of a few seconds is encoded within milliseconds. The request must still be answered,
not wait forever for an encoder that is already done.

    make test_py TESTS=stream_short
"""

import http.client
import os
import sys
import wave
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


def test_short_stream_source_is_sent(box, tmp_path):
    source = tmp_path / "short.wav"
    with wave.open(str(source), "wb") as w:
        w.setparams((2, 2, 48000, 0, "NONE", ""))
        w.writeframes(os.urandom(48000 * 4))
    status, text = web(f"/content/json/set/{RUID}", "source=" + quote(str(source)), {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200, text

    # the file is sent, but not the end of the connection: read what has to come only
    sock = box.connect()
    sock.settimeout(15)
    try:
        sock.sendall((f"GET /v2/content/{RUID} HTTP/1.1\r\nHost: {box.host}\r\nUser-Agent: {box.user_agent}\r\n"
                      f"Authorization: {profiles.AUTHORIZATION}\r\n\r\n").encode())
        data = b""
        while len(data) < 3 * 4096:
            chunk = sock.recv(65536)
            assert chunk, f"the connection was closed after {len(data)} bytes"
            data += chunk
    except TimeoutError:
        pytest.fail(f"no answer, got {len(data)} bytes")
    finally:
        sock.close()
    head, _, body = data.partition(b"\r\n\r\n")
    assert head.split(b" ")[1] == b"200"
    assert body[4096:4100] == b"OggS"
