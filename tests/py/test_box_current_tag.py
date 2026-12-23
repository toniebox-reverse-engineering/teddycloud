"""
/api/getBoxes tells which tag is on a box, until the box reports that it was removed or that the playback
stopped (#406).

    make test_py TESTS=box_current_tag
"""

import http.client
import json
import os
import struct
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import rtnl  # noqa: E402
from sim.box import Box  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")

MAC = "deadbeef0406"
# the box sends the two 4-byte halves of the UID swapped
UID, RUID = 0x240C0B0AE0040350, "0a0b0c24500304e0"
TAG_VALID_REMOVED_CC3200 = 8630  # include/handler_rtnl.h
PLAYBACK_STOPPED = 13


def api(method, path):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=10)
    try:
        conn.request(method, path)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def box_info(mac):
    return next(b for b in json.loads(api("GET", "/api/getBoxes")[1])["boxes"] if b["commonName"].lower() == mac)


def current_tag(mac=MAC):
    return box_info(mac)["currentTag"]


def reported(expected, mac=MAC):
    """The server handles the log after the box sent it."""
    deadline = time.monotonic() + 5
    while (tag := current_tag(mac)) != expected and time.monotonic() < deadline:
        time.sleep(0.1)
    return tag


def test_current_tag():
    placed = {"ruid": RUID, "valid": True}
    removed = rtnl.log2(1000, 3, rtnl.FUGR_TAG, TAG_VALID_REMOVED_CC3200, struct.pack(">Q", UID), field9=rtnl.CRLF)
    box = Box(MAC, SANDBOX, BASE.hostname, HTTPS_API_PORT)
    try:
        box.rtnl(rtnl.frame(rtnl.volume_changed(3, -20, sequence=1)))
        assert current_tag() is None

        box.rtnl(rtnl.frame(rtnl.tag_placed(UID, sequence=2)))
        assert reported(placed) == placed
        box.rtnl(rtnl.frame(removed))
        assert reported(None) is None

        box.rtnl(rtnl.frame(rtnl.tag_placed(UID, valid=False, sequence=4)))
        assert reported({**placed, "valid": False}) == {**placed, "valid": False}
        # the first record of a connection needs a line feed, see rtnl.py
        box.rtnl(rtnl.frame(rtnl.volume_changed(3, -20, sequence=5)), rtnl.frame(rtnl.log3(1700000000, PLAYBACK_STOPPED)))
        assert reported(None) is None
    finally:
        box.close()


def test_removed_box():
    """The settings of the boxes behind a removed one move up, each box must keep its own tag."""
    macs = ["deadbeef0407", "deadbeef0408"]
    tags = [{"ruid": RUID, "valid": True}, {"ruid": "0a0b0c25500304e0", "valid": True}]
    boxes = [Box(mac, SANDBOX, BASE.hostname, HTTPS_API_PORT) for mac in macs]
    try:
        for box, uid, tag in zip(boxes, (UID, 0x250C0B0AE0040350), tags):
            box.rtnl(rtnl.frame(rtnl.tag_placed(uid, sequence=1)))
            assert reported(tag, box.mac) == tag

        assert api("POST", f"/api/settings/removeOverlay?overlay={box_info(macs[0])['ID']}")[0] == 200
        assert current_tag(macs[1]) == tags[1], "a box got the tag of the removed one"

        # the removed box comes back, at the place the other one had before
        boxes[0].rtnl(rtnl.frame(rtnl.volume_changed(3, -20, sequence=2)))
        assert current_tag(macs[0]) is None, "a new box got the tag of another one"
        assert current_tag(macs[1]) == tags[1]
    finally:
        for box in boxes:
            box.close()
