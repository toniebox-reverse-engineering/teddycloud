"""
A box resumes a stream source (a webradio) with a Range request (#608). Without
encode.ffmpeg_stream_restart the encoder appends to the stream file it has; with it the box is
sent back to offset 0, and that answer must not stop the stream of the box's next request.

    make test_py TESTS=stream_resume
"""

import http.client
import http.server
import os
import socket
import struct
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

NOISE = os.urandom(48000 * 2 * 2)  # one second, noise keeps the opus bitrate up
WAV = b"RIFF" + struct.pack("<I", 0xFFFFFFFF) + b"WAVEfmt " + struct.pack("<IHHIIHH", 16, 1, 2, 48000, 48000 * 4, 4, 16) \
    + b"data" + struct.pack("<I", 0xFFFFFFFF)


class Radio(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "audio/wav")
        self.end_headers()
        try:
            self.wfile.write(WAV)
            while True:
                self.wfile.write(NOISE)
        except OSError:
            pass

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def radio():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Radio)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/radio.wav"
    server.shutdown()


@pytest.fixture(scope="module")
def box():
    b = Box("deadbeef0608", SANDBOX, BASE.hostname, HTTPS_API_PORT)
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


@pytest.fixture
def stream(radio):
    setting("encode.ffmpeg_sweep_startup_buffer", "false")
    setting("encode.ffmpeg_stream_buffer_ms", "0")

    def assign(ruid):
        status, text = web("POST", f"/content/json/set/{ruid}", "source=" + quote(radio),
                           {"Content-Type": "application/x-www-form-urlencoded"})
        assert status == 200, text
        return Path(SANDBOX) / "data" / "content" / "default" / ruid[:8].upper() / f"{ruid[8:].upper()}.stream"

    yield assign
    setting("encode.ffmpeg_stream_restart", "false")
    assert web("GET", "/web/")[0] == 200, "server is not answering after the test (crashed?)"


def request(box, ruid, start=0, rcvbuf=None):
    """Opens a /v2/content request and returns (socket, status, headers, first body bytes)."""
    sock = socket.socket()
    if rcvbuf:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    sock.settimeout(10)
    sock.connect((box.host, box.port))
    s = box._context(True).wrap_socket(sock)
    headers = {"Authorization": profiles.AUTHORIZATION, **({"Range": f"bytes={start}-"} if start else {})}
    head = f"GET /v2/content/{ruid} HTTP/1.1\r\nHost: {box.host}\r\nUser-Agent: {box.user_agent}\r\n"
    s.sendall((head + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n").encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(65536)
        assert chunk, "connection closed without an answer (crashed?)"
        data += chunk
    raw_head, _, body = data.partition(b"\r\n\r\n")
    lines = raw_head.decode().split("\r\n")
    return s, int(lines[0].split()[1]), dict(l.split(": ", 1) for l in lines[1:]), body


def receive(s, seconds):
    """Bytes received within the given seconds; a stream that stops gives what came before."""
    s.settimeout(1)
    received, deadline = 0, time.time() + seconds
    while time.time() < deadline:
        try:
            chunk = s.recv(65536)
        except TimeoutError:
            continue
        if not chunk:
            break
        received += len(chunk)
    return received


def until_stopped(path):
    """Waits until the encoder no longer writes the stream file, returns its size."""
    size = -1
    while size != path.stat().st_size:
        size = path.stat().st_size
        time.sleep(1)
    return size


def stream_some(box, ruid, path, size):
    s, status, _, _ = request(box, ruid)
    assert status == 200
    deadline = time.time() + 60
    while path.stat().st_size < size:
        assert time.time() < deadline, "the stream file does not grow"
        receive(s, 0.5)
    s.close()
    return until_stopped(path)


def test_resume_appends_to_the_stream(box, stream):
    path = stream("0a0b0c10500304e0")
    size = stream_some(box, "0a0b0c10500304e0", path, 64 * 1024)

    s, status, headers, _ = request(box, "0a0b0c10500304e0", start=size)

    assert status == 206, headers
    assert receive(s, 2) > 0
    s.close()
    assert until_stopped(path) > size


def test_a_force_restart_answer_does_not_stop_the_next_stream(box, stream):
    setting("encode.ffmpeg_stream_restart", "true")
    path = stream("0a0b0c11500304e0")
    stream_some(box, "0a0b0c11500304e0", path, 4 * 1024 * 1024)
    # the box neither reads nor closes the restart answer yet, so its handler is still sending
    old, status, headers, _ = request(box, "0a0b0c11500304e0", start=4096, rcvbuf=4096)
    assert status == 206, headers

    new, status, _, _ = request(box, "0a0b0c11500304e0")
    assert status == 200
    assert receive(new, 2) > 0
    old.close()
    time.sleep(1)
    size = path.stat().st_size

    assert receive(new, 3) > 0
    assert path.stat().st_size > size
    new.close()
