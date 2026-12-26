"""
A playlist (.tap) is sent to the box while it is still being encoded. The size in the TAF header must match
the announced Content-Length, a Toniebox gen 1 crashes otherwise. Issue #262.

    make test_py TESTS=tap_stream_size
"""

import http.client
import json
import os
import struct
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

RUID = "0a0b0c26200304e0"
LIBRARY = Path(SANDBOX or ".") / "data" / "library"
HEADER_SIZE = 4096


def web(path, body):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=10)
    try:
        conn.request("POST", path, body, {"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        return resp.status, resp.read().decode(errors="replace")
    finally:
        conn.close()


def varint(data, pos):
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, pos


def num_bytes(taf):
    """Field 2 of the TAF header (proto/toniebox.pb.taf-header.proto)."""
    end = 4 + struct.unpack(">I", taf[:4])[0]
    pos = 4
    while pos < end:
        key, pos = varint(taf, pos)
        value, pos = varint(taf, pos)
        if key == 2 << 3:
            return value
        if key & 7 == 2:  # length-delimited, value is the length
            pos += value
    pytest.fail("no num_bytes in the TAF header")


@pytest.fixture
def box():
    b = Box("deadbeef0262", SANDBOX, BASE.hostname, HTTPS_API_PORT)
    yield b
    b.close()


@pytest.fixture
def slow_ffmpeg():
    """Sends 10 s of audio and then stays, so the playlist is still being encoded when it is sent."""
    ffmpeg = Path(SANDBOX) / "bin" / "ffmpeg"
    ffmpeg.parent.mkdir(exist_ok=True)
    ffmpeg.write_text("#!/bin/sh\nhead -c 1920000 /dev/urandom\nsleep 3\n")
    ffmpeg.chmod(0o755)
    yield
    ffmpeg.unlink()


def test_header_matches_content_length_while_encoding(box, slow_ffmpeg):
    LIBRARY.mkdir(parents=True, exist_ok=True)
    (LIBRARY / "__size.mp3").write_bytes(b"read by slow_ffmpeg only")
    (LIBRARY / "__size.tap").write_text(json.dumps({
        "type": "tap", "audio_id": 0x5F900000, "filepath": "lib://__size_tap.taf", "name": "Size",
        "files": [{"filepath": "lib://__size.mp3", "name": "1"}]}))
    status, text = web(f"/content/json/set/{RUID}", "source=" + quote("lib://__size.tap"))
    assert status == 200, text

    sock = box.connect()
    sock.settimeout(10)
    answer = b""
    try:
        sock.sendall((f"GET /v2/content/{RUID} HTTP/1.1\r\nHost: {box.host}\r\nUser-Agent: {box.user_agent}\r\n"
                      f"Authorization: {profiles.AUTHORIZATION}\r\n\r\n").encode())
        while len(answer.partition(b"\r\n\r\n")[2]) < HEADER_SIZE:
            chunk = sock.recv(65536)
            assert chunk, f"the connection was closed after {len(answer)} bytes: {answer[:100]}"
            answer += chunk
    finally:
        sock.close()
    head, _, body = answer.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200"), head
    assert not (LIBRARY / "__size_tap.taf").exists(), "already encoded, nothing was streamed"
    content_length = int(head.lower().split(b"content-length: ")[1].split(b"\r\n")[0])
    assert num_bytes(body) + HEADER_SIZE == content_length
