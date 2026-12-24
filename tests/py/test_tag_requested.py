"""
A box without RTNL tells about a placed tag only by asking the cloud API for it: a claim, and a content
request if it has no content yet. Both together are one TagRequested event with the rUID and the box.

    make test_py TESTS=tag_requested
"""

import os
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import profiles  # noqa: E402
from sim.box import Box, SseListener  # noqa: E402
from test_mqtt_commands import broker, wait_until  # noqa: E402, F401

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")

AUTH = {"Authorization": profiles.AUTHORIZATION}
FIRST, SECOND, THIRD = "0a0b0c13500304e0", "0a0b0c14500304e0", "0a0b0c15500304e0"


@pytest.fixture
def box():
    b = Box("deadbeef0613", SANDBOX, BASE.hostname, HTTPS_API_PORT)
    yield b
    b.close()


@pytest.fixture
def sse():
    s = SseListener(BASE.hostname, BASE.port)
    time.sleep(0.3)  # let the server register the subscription
    yield s
    s.close()


def test_claim_and_content_request_are_one_event(box, sse):
    box.request("GET", f"/v1/claim/{FIRST}", headers=AUTH)
    box.request("GET", f"/v2/content/{FIRST}", headers=AUTH)
    # a box that has no claim to send
    box.request("GET", f"/v2/content/{SECOND}", headers=AUTH)
    # the rest of a download is no placed tag
    box.request("GET", f"/v2/content/{THIRD}", headers={**AUTH, "Range": "bytes=4096-"})
    box.request("GET", f"/v1/claim/{FIRST}", headers=AUTH)

    events = sse.wait_for("TagRequested", count=3)
    time.sleep(0.5)
    events = [d for n, d in sse.events if n == "TagRequested"]
    assert [e["ruid"] for e in events] == [FIRST, SECOND, FIRST]
    assert all(box.mac in e["box"].lower() for e in events), events


def test_rubbish_is_no_event(box, sse):
    box.request("GET", '/v1/claim/%22%7D%0a0123456789', headers=AUTH)
    box.request("GET", f"/v1/claim/{THIRD}", headers=AUTH)
    assert [e["ruid"] for e in sse.wait_for("TagRequested")] == [THIRD]


def test_mqtt(box, broker):  # noqa: F811
    box.request("GET", f"/v1/claim/{SECOND}", headers=AUTH)

    def published(suffix):
        return [p for topic, payloads in broker.published.items() if topic.endswith(suffix) for p in payloads]

    assert wait_until(lambda: SECOND in published("/TagRequested"), 10), list(broker.published)
    # Home Assistant creates the sensor from this
    assert wait_until(lambda: published("TagRequested/config"), 10), list(broker.published)
