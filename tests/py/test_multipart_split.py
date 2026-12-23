"""
A multipart upload arrives complete, wherever the network splits it. When the headers of the file came in one
piece and the file in the next, as Node sends it, the server saved an empty file and answered OK. When the first
piece was only a part of the boundary, it looped forever.

    make test_py TESTS=multipart_split
"""

import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

import pytest

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")

pytestmark = pytest.mark.skipif(not SANDBOX, reason="needs the sandbox from tests/py/with_server.sh")

BOUNDARY = "----formdata-undici-080249722691"
CONTENT = b"\r\n--" + bytes(range(256)) * 5 + b"\r\n------formdata"  # more than one buffer, and almost a boundary


def body(name):
    head = f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: audio/mpeg\r\n\r\n'
    return head.encode(), CONTENT + f"\r\n--{BOUNDARY}--\r\n".encode()


def upload(name, pieces):
    """Sends the pieces one after the other and returns the status and what the server saved."""
    with socket.create_connection((BASE.hostname, BASE.port), timeout=10) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(f"POST /api/fileUpload?special=library&path=%2F HTTP/1.1\r\nHost: {BASE.netloc}\r\nConnection: close\r\n"
                     f"Content-Type: multipart/form-data; boundary={BOUNDARY}\r\n"
                     f"Content-Length: {sum(map(len, pieces))}\r\n\r\n".encode())
        for piece in pieces:
            time.sleep(0.02)  # let the server read what it has
            sock.sendall(piece)
        answer = sock.recv(4096)
    saved = Path(SANDBOX) / "data" / "library" / name
    return int(answer.split()[1]), saved.read_bytes() if saved.exists() else None


def test_split_at_every_position():
    head_length = len(body("000.mp3")[0])

    def split(position):
        name = f"{position:03}.mp3"
        data = b"".join(body(name))
        return position, upload(name, [data[:position], data[position:]])

    with ThreadPoolExecutor(8) as pool:
        positions = [*range(1, head_length + 8), *(head_length + len(CONTENT) + n for n in range(-4, 40))]
        wrong = [position for position, result in pool.map(split, positions) if result != (200, CONTENT)]
    assert wrong == []


def test_single_bytes():
    head, rest = body("bytes.mp3")
    assert upload("bytes.mp3", [bytes([b]) for b in head] + [rest]) == (200, CONTENT)


def test_headers_that_do_not_fit():
    try:
        status = upload("long.mp3", [body("x" * 2000)[0], body("long.mp3")[1]])[0]
    except ConnectionError:
        status = None  # the server gave up before it had everything
    assert status != 200
    assert upload("after.mp3", list(body("after.mp3"))) == (200, CONTENT)
