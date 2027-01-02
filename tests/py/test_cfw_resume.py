"""
Global resume of the custom firmware: two simulated boxes hand a figure over through the server's positions,
with the revisions, a conflict decided in the API and the wait for the box the figure still plays on.

    make test_py TESTS=cfw_resume
"""

import http.client
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import cfw  # noqa: E402
from sim.mqtt_broker import MqttBroker  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")

CAPS = 0x7FFF
FIGURE_UID = 0xE0040350DEADBEEF
FIGURE_RUID = "EFBEADDE500304E0"


def api(method, path, body=None):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
    try:
        conn.request(method, path, json.dumps(body) if isinstance(body, dict) else body)
        resp = conn.getresponse()
        return resp.status, resp.read().decode(errors="replace")
    finally:
        conn.close()


def api_json(method, path, body=None):
    status, text = api(method, path, body)
    return status, json.loads(text)


def set_setting(name, value):
    assert api("POST", f"/api/settings/set/{name}", str(value).lower())[0] == 200
    assert api("GET", "/api/triggerWriteConfig")[0] == 200
    time.sleep(1.2)


def wait_until(condition, timeout=5.0):
    deadline = time.time() + timeout
    while not condition():
        assert time.time() < deadline, "condition not met in time"
        time.sleep(0.1)


class FigureBox:
    """a CFW box with an open log connection after its hello, on which it reports and asks the position of the
    figure"""

    def __init__(self, mac):
        self.box = cfw.box(mac)
        assert self.box.request("GET", "/v1/time")[0] == 200
        self.start = cfw.BoxStart(sequence=10)
        self.log = cfw.LogBox(self.box, cfw.hello(cfw.BUILD, CAPS, **self.start.next()))

    def send(self, function, payload):
        self.log.send(cfw.record(function, payload, **self.start.next()))

    def report(self, position, base=0, listened=0, reason=0):
        self.send(cfw.FUNC_POSITION, cfw.position(FIGURE_UID, position, base, listened, reason))

    def query(self, position=0, base=0, listened=0):
        self.send(cfw.FUNC_POSITION_QUERY, cfw.position(FIGURE_UID, position, base, listened, reason=4))
        return self.answer()

    def answer(self):
        return cfw.position_answer(dict(self.log.wait_for(cfw.command(cfw.CMD_POSITION), timeout=8))[3])

    def close(self):
        self.log.close()
        self.box.close()


@pytest.fixture(scope="module", autouse=True)
def cfw_enabled():
    set_setting("cfw.enabled", True)
    yield
    set_setting("cfw.enabled", False)


@pytest.fixture(scope="module")
def boxes():
    a, b = FigureBox("deadbeefcf21"), FigureBox("deadbeefcf22")
    status, text = api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", {"kind": "profile", "profile": {"globalResume": True}})
    assert status == 200, text
    yield a, b
    a.close()
    b.close()


def resume():
    return api_json("GET", f"/api/cfw/tag?ruid={FIGURE_RUID}")[1]["resume"]


def test_profile_holds_global_resume(boxes):
    data = api_json("GET", f"/api/cfw/tag?ruid={FIGURE_RUID}")[1]
    assert data["profile"]["globalResume"] is True


def test_position_handed_to_the_other_box(boxes):
    a, b = boxes
    a.report(30, base=0, listened=120)
    wait_until(lambda: api("GET", f"/api/cfw/tag?ruid={FIGURE_RUID}")[1].count('"revision":1') > 0)
    assert b.query() == (0, 1, 30)
    assert a.query() == (1, None, None)  # its own position: keep it


def test_diverged_positions_wait_for_a_decision(boxes):
    a, b = boxes
    b.report(300, base=1, listened=900)
    a.report(100, base=1, listened=600)
    wait_until(lambda: resume()["conflict"])
    assert len(resume()["branches"]) == 2
    assert a.query(100, base=1) == (2, None, None)
    branch = next(i for i, p in enumerate(resume()["branches"]) if p["position"] == 300)
    assert api("POST", f"/api/cfw/resume/choose?ruid={FIGURE_RUID}&branch={branch}%22x")[0] == 400
    assert api("POST", f"/api/cfw/resume/choose?ruid={FIGURE_RUID}&branch={branch}")[0] == 200
    assert a.query(100, base=1) == (0, 3, 300)
    assert b.query(300, base=1) == (1, None, None)


def test_query_waits_for_the_box_it_plays_on(boxes):
    a, b = boxes
    a.report(310, base=3, listened=40, reason=1)  # a plays it now
    time.sleep(0.5)
    b.send(cfw.FUNC_POSITION_QUERY, cfw.position(FIGURE_UID, 300, base=1, reason=4))
    time.sleep(0.5)
    a.report(320, base=3, listened=60)  # taken off a
    assert b.answer() == (0, 4, 320)


def test_conflict_reaches_the_mqtt_device_of_a_renamed_box(boxes):
    _, b = boxes
    new = cfw.box("deadbeefcf23")
    assert new.request("GET", "/v1/time")[0] == 200
    new.close()
    assert api("GET", "/api/triggerWriteConfig")[0] == 200
    time.sleep(1.2)
    path = Path(SANDBOX) / "config" / "config.overlay.ini"
    path.write_text(path.read_text().replace("overlay.deadbeefcf23.", "overlay.attic."))
    wait_until(lambda: "attic" in {entry["id"] for entry in api_json("GET", "/api/cfw/boxes")[1]["boxes"]})
    renamed = FigureBox("deadbeefcf23")
    broker = MqttBroker()
    try:
        set_setting("mqtt.hostname", "127.0.0.1")
        set_setting("mqtt.port", broker.port)
        set_setting("mqtt.enabled", True)
        topic = broker.wait_subscribed("/box/deadbeefcf23/CfwPause/set", timeout=30).replace("CfwPause/set", "CfwResumeConflict")
        renamed.report(400, base=4, listened=90)
        b.report(500, base=4, listened=90)
        wait_until(lambda: broker.value(topic) == FIGURE_RUID)
        assert api("POST", f"/api/cfw/resume/choose?ruid={FIGURE_RUID}&branch=0")[0] == 200
        wait_until(lambda: broker.value(topic) == "")
    finally:
        set_setting("mqtt.enabled", False)
        broker.close()
        renamed.close()
