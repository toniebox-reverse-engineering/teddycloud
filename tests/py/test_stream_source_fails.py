"""
A stream or playlist whose source cannot be played (radio station offline, broken file) is answered with 404.
There was no answer at all, so the box and the player of the web UI waited for it.

    make test_py TESTS=stream_source_fails
"""

import http.client
import json
import os
import socket
import sys
import threading
import time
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

RUID = "0a0b0c17500304e0"
LIBRARY = Path(SANDBOX or ".") / "data" / "library"


def web(method, path, body=None, timeout=15):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=timeout)
    try:
        headers = {"Content-Type": "application/x-www-form-urlencoded"} if body else {}
        conn.request(method, path, body, headers)
        resp = conn.getresponse()
        return resp.status, resp.read(100_000)
    finally:
        conn.close()


@pytest.fixture
def box():
    b = Box("deadbeef0617", SANDBOX, BASE.hostname, HTTPS_API_PORT)
    yield b
    b.close()


@pytest.fixture
def slow_station():
    """Takes the connection and closes it later without a word: the encoder is running by then."""
    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            time.sleep(1)
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    yield f"http://127.0.0.1:{server.getsockname()[1]}/live.mp3"
    server.close()


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as server:
        return server.getsockname()[1]


@pytest.fixture(params=["offline", "slow", "broken file", "playlist"])
def source(request, slow_station):
    LIBRARY.mkdir(parents=True, exist_ok=True)
    (LIBRARY / "broken.mp3").write_bytes(b"this is no audio" * 100)
    (LIBRARY / "broken.tap").write_text(json.dumps({
        "type": "tap", "audio_id": 0x5F900000, "filepath": "lib://broken_tap.taf", "name": "Broken",
        "files": [{"filepath": "lib://broken.mp3", "name": "1"}]}))
    return {
        "offline": f"http://127.0.0.1:{free_port()}/live.mp3",
        "slow": slow_station,
        "broken file": "lib://broken.mp3",
        "playlist": "lib://broken.tap",
    }[request.param]


def test_source_that_cannot_be_played(box, source):
    status, text = web("POST", f"/content/json/set/{RUID}", "source=" + quote(source))
    assert status == 200, text

    ruid_path = f"{RUID[:8]}/{RUID[8:]}".upper()
    assert web("GET", f"/content/download/{ruid_path}?skip_header=true")[0] == 404

    sock = box.connect()
    sock.settimeout(15)
    try:
        sock.sendall((f"GET /v2/content/{RUID} HTTP/1.1\r\nHost: {box.host}\r\nUser-Agent: {box.user_agent}\r\n"
                      f"Authorization: {profiles.AUTHORIZATION}\r\n\r\n").encode())
        assert sock.recv(4096).split(b" ")[1] == b"404"
    finally:
        sock.close()
