"""
A stream is announced to the box with encode.stream_max_size. When its source ends, the stream must
end with a full block whose last Ogg page has the end of stream flag, and the connection must close
there, or the box waits for the rest, takes the end for a broken download and plays its connection
error prompt. The box resumes such a stream like any download that ended early: it gets the rest of
the file, and the source is not encoded again.

    make test_py TESTS=stream_end
"""

import http.client
import http.server
import io
import os
import sys
import threading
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

RUID = "0a0b0c12500304e0"
AUTH = {"Authorization": profiles.AUTHORIZATION}


@pytest.fixture(scope="module")
def track():
    audio = io.BytesIO()
    with wave.open(audio, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(48000)
        w.writeframes(os.urandom(48000 * 2 * 3))
    fetches = []

    class Source(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            fetches.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "audio/wav")
            self.send_header("Content-Length", str(len(audio.getvalue())))
            self.end_headers()
            self.wfile.write(audio.getvalue())

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Source)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/track.wav", fetches
    server.shutdown()


@pytest.fixture(scope="module")
def box():
    b = Box("deadbeef0612", SANDBOX, BASE.hostname, HTTPS_API_PORT)
    yield b
    b.close()


def web(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=10)
    try:
        conn.request(method, path, body, headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read().decode(errors="replace")
    finally:
        conn.close()


def setting(name, value):
    assert web("POST", f"/api/settings/set/{name}", value)[0] == 200


def kept_connection_request(box, path):
    """A request as the firmware sends it, on a connection it keeps open; returns (status, body) once the
    server closed the connection, and fails when the server keeps it open."""
    sock = box.connect()
    sock.settimeout(30)
    head = f"GET {path} HTTP/1.1\r\nHost: {box.host}\r\nUser-Agent: {box.user_agent}\r\n"
    sock.sendall((head + "".join(f"{k}: {v}\r\n" for k, v in AUTH.items()) + "\r\n").encode())
    data = b""
    try:
        while chunk := sock.recv(65536):
            data += chunk
    except TimeoutError:
        pytest.fail(f"the connection stayed open after {len(data)} bytes")
    finally:
        sock.close()
    raw_head, _, body = data.partition(b"\r\n\r\n")
    return int(raw_head.split(b" ")[1]), body


def ogg_page_flags(data):
    """The header type flags of the Ogg pages in data, in order."""
    pos, flags = 0, []
    while pos + 27 <= len(data) and data[pos:pos + 4] == b"OggS":
        segments = data[pos + 26]
        flags.append(data[pos + 5])
        pos += 27 + segments + sum(data[pos + 27:pos + 27 + segments])
    return flags


def test_stream_whose_source_ends_ends_with_an_end_of_stream_page(box, track):
    url, fetches = track
    setting("encode.ffmpeg_sweep_startup_buffer", "false")
    setting("encode.ffmpeg_stream_buffer_ms", "0")
    try:
        status, text = web("POST", f"/content/json/set/{RUID}", "source=" + quote(url),
                           {"Content-Type": "application/x-www-form-urlencoded"})
        assert status == 200, text

        status, body = kept_connection_request(box, f"/v2/content/{RUID}")

        assert status == 200
        assert len(body) > 4096 and len(body) % 4096 == 0
        flags = ogg_page_flags(body[4096:])
        assert flags[-1] & 0x04 and not any(f & 0x04 for f in flags[:-1])
        assert ogg_page_flags(body[-4096:])[-1] & 0x04

        status, _, rest = box.request("GET", f"/v2/content/{RUID}", headers={**AUTH, "Range": "bytes=8192-"})
        assert status == 206
        assert rest == body[8192:]
        status, _, _ = box.request("GET", f"/v2/content/{RUID}", headers={**AUTH, "Range": f"bytes={len(body)}-"})
        assert status == 416
        assert len(fetches) == 1
    finally:
        setting("encode.ffmpeg_sweep_startup_buffer", "true")
        setting("encode.ffmpeg_stream_buffer_ms", "2000")
    assert web("GET", "/web/")[0] == 200, "server is not answering after the test (crashed?)"
