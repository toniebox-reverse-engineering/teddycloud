"""
Custom firmware (CFW) support: hello and settings files in the freshness-check answer, the
records of the box, commands on the log connection and the firmware update.

One simulated CFW box goes through these tests in file order, each building on the state the ones
before left (pytest keeps the order of a file).

    make test_py TESTS=cfw
"""

import hashlib
import http.client
import json
import os
import socket
import struct
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import cfw  # noqa: E402
from sim import rtnl  # noqa: E402
from sim.mqtt_broker import MqttBroker  # noqa: E402
from sim.upstream import FakeCloud  # noqa: E402
from sim.cfw import BUILD, CFW_AGENT, ORIGINAL_AGENT, ORIGINAL_BUILD_3_1, ORIGINAL_BUILD_3_4  # noqa: E402
from sim.freshness import request as freshness_request  # noqa: E402
from test_openapi_spec import SPEC, problems  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")

CAPS_ALL = 0x1FFF
CAPS_WITHOUT_EXTENSIONS = CAPS_ALL & ~(1 << 9)
CAPS_WITHOUT_REMOTE = CAPS_ALL & ~(1 << 10)
FIGURE_UID = 0xE0040350DEADBEEF
FIGURE_RUID = "EFBEADDE500304E0"  # the same UID in content path order
GLOBAL_RUID = "0000000000000000"
ESP32_ORIGINAL_AGENT = "toniebox-esp32-eu/v5.233.0"
ESP32_ORIGINAL_BUILD = 1701777214
REPO = Path(__file__).resolve().parents[2]
EVENT_NOTICE = REPO / "contrib" / "data" / "www" / "cfw" / "event-notice-en.taf"


def api(method, path, body=None, headers=None, decode=True):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
    try:
        conn.request(method, path, json.dumps(body) if isinstance(body, dict) else body, headers or {})
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data.decode(errors="replace") if decode else data
    finally:
        conn.close()


def api_json(method, path, body=None):
    status, text = api(method, path, body)
    return status, json.loads(text)


def persist():
    # API changes live in memory until written; the server reloads the written files within a main loop
    # pass plus the file time granularity (see test_cloud_proxy.setting)
    assert api("GET", "/api/triggerWriteConfig")[0] == 200
    time.sleep(1.2)


def set_setting(name, value, overlay=None):
    value = str(value).lower() if isinstance(value, bool) else str(value)
    assert api("POST", f"/api/settings/set/{name}" + (f"?overlay={overlay}" if overlay else ""), value) == (200, "OK")
    persist()


def reset_setting(name, overlay=None):
    assert api("POST", f"/api/settings/reset/{name}" + (f"?overlay={overlay}" if overlay else ""))[0] == 200
    persist()


def setting_value(name, overlay=None):
    return api("GET", f"/api/settings/get/{name}" + (f"?overlay={overlay}" if overlay else ""))[1]


def wait_until(condition, timeout=5.0):
    deadline = time.time() + timeout
    while not condition():
        assert time.time() < deadline, "condition not met in time"
        time.sleep(0.1)


def freshness(box):
    status, _, body = box.request("POST", "/v1/freshness-check", freshness_request([(FIGURE_UID, cfw.AUDIO_ID)]))
    assert status == 200, body
    return cfw.fields(body)


def files(answer, ruid):
    return [value[8:] for field, value in answer if field == 100 and value[:8] == bytes.fromhex(ruid)]


def box_entry(box):
    # a new box writes its overlay to the config, and the server reloads the config file a moment
    # later; while it does, the box may be missing from the list for a short time
    for _ in range(50):
        status, data = api_json("GET", "/api/cfw/boxes")
        assert status == 200
        entry = next((e for e in data["boxes"] if e["commonName"].lower() == box.mac), None)
        if entry is not None:
            return entry
        time.sleep(0.1)
    raise AssertionError("box %s not in /api/cfw/boxes" % box.mac)


def ota(box, version, rolled_back=0):
    """item 3 of a box running build version: the CFW sends it in X-CFW-Build and the original firmware's build
    as cv; the original firmware sends its own build as cv"""
    if "X-CFW-Build" in box.headers:
        return box.request("GET", f"/v1/ota/3?cv={ORIGINAL_BUILD_3_4}", headers=cfw.update_headers(version, rolled_back))
    return box.request("GET", f"/v1/ota/3?cv={version}")


def upload(image, channel):
    return upload_query(image, f"channel={channel}")


def upload_query(image, query):
    boundary = uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"image.bin\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n").encode() + image + f"\r\n--{boundary}--\r\n".encode()
    status, text = api("POST", f"/api/cfw/firmware/upload?{query}", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    return status, json.loads(text)


def global_report(timestamp, speaker=None):
    """settings change report of the global file: LED dimmed, both-ears switch-off on, slap and
    volume lock on, headphones 15 and, if given, the speaker limit"""
    packed = 3 | (1 << 8) | (1 << 9) | (1 << 10) | (2 << 14) | (1 << 16) | ((1 << 7) if speaker is not None else 0)
    values = ((speaker or 0) << 16) | (15 << 20) | (0b111 << 24) | (1 << 27) | (1 << 29)
    return bytes(8) + struct.pack("<III", packed, values, timestamp)


@pytest.fixture(scope="module", autouse=True)
def cfw_enabled():
    """the CFW support is off by default (as without it); these tests need it on"""
    set_setting("cfw.enabled", True)
    yield
    set_setting("cfw.enabled", False)


@pytest.fixture(scope="module")
def box():
    b = cfw.box("deadbeefcf01")
    assert b.request("GET", "/v1/time")[0] == 200
    yield b
    b.close()


@pytest.fixture(scope="module")
def box_id(box):
    return box_entry(box)["id"]


@pytest.fixture(scope="module")
def start():
    return cfw.BoxStart(sequence=10)


def send_hello(box, start, capabilities=CAPS_ALL):
    box.rtnl(cfw.hello(BUILD, capabilities, **start.next()))
    wait_until(lambda: box_entry(box)["helloValid"] and box_entry(box)["capabilities"] == capabilities)


def test_request_with_the_header_comes_from_the_cfw(box):
    entry = box_entry(box)
    assert entry["isCfw"] and entry["version"] == BUILD


def test_hello_in_freshness_answer(box):
    # old-style limits, taken over when the first CFW box connects: set before the first hello; checked in
    # test_first_cfw_box_shows_the_settings_once
    set_setting("toniebox.max_vol_spk", 1)
    set_setting("toniebox.slap_enabled", False)
    assert setting_value("cfw.show_tag_settings") == "false" and setting_value("cfw.show_box_settings") == "false"
    answer = freshness(box)
    assert (101, 1) in answer, answer
    assert {3, 7} <= {field for field, _ in answer}


def test_hello_answer_is_recorded(box, start):
    send_hello(box, start)
    entry = box_entry(box)
    assert entry["helloValid"] and entry["capabilities"] == CAPS_ALL


def test_box_host_is_offered_for_a_new_box(box):
    # the address the boxes use, for the server line of a new box's card
    freshness(box)
    status, data = api_json("GET", "/api/cfw/boxHost")
    assert status == 200 and data["host"] == box.host, data
    assert data["apiPort"] > 0


def test_long_box_host_is_offered_whole(box):
    host = "toniebox." + "a" * 40 + ".example:8443"
    sock = box.connect()
    try:
        sock.sendall((f"GET /v1/time HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {box.user_agent}\r\n"
                      f"X-CFW-Build: {BUILD}\r\nConnection: close\r\n\r\n").encode())
        assert b" 200 " in sock.recv(65536)
    finally:
        sock.close()
    try:
        assert api_json("GET", "/api/cfw/boxHost")[1]["host"] == host
    finally:
        assert box.request("GET", "/v1/time")[0] == 200


def test_requests_only_the_cfw_sends_stay_here(box):
    """item 7, and item 3 of the ESP32 CFW, come only from the CFW: answered here, never passed on to the cloud"""
    esp32 = cfw.box("deadbeefcf06", user_agent=ESP32_ORIGINAL_AGENT)
    cloud = FakeCloud(SANDBOX)
    try:
        set_setting("cloud.remote_hostname", "localhost")
        set_setting("cloud.remote_port", cloud.port)
        set_setting("cloud.enabled", True)
        assert box.request("GET", "/v1/ota/7?cv=0")[0] == 304
        assert esp32.request("GET", f"/v1/ota/3?cv={BUILD}")[0] == 304
        assert not any(path.startswith("/v1/ota") for _, path, _, _ in cloud.requests)
    finally:
        set_setting("cloud.enabled", False)
        for name in ("cloud.remote_hostname", "cloud.remote_port"):
            reset_setting(name)
        cloud.close()
        esp32.close()

def test_hello_on_each_log_connection(box, start):
    """the hello command once per log connection of a box that is known by its X-CFW-Build header"""
    for _ in range(2):
        with cfw.LogBox(box, cfw.filler_record(**start.next())) as log:
            log.wait_for(cfw.command(cfw.CMD_HELLO))
            log.send(cfw.filler_record(**start.next()))
            log.reader.frames(1.5)
            assert not any(cfw.command(cfw.CMD_HELLO)(frame) for frame in log.reader.received), log.reader.received


def test_log_connection_without_line_feed_is_served_at_once(box, start):
    """the opening frame tells the log connection; the records after it need no line feed"""
    record = b"\n"
    while b"\n" in record:
        values = start.next()
        record = rtnl.frame(rtnl.log2(values["uptime"], values["sequence"], rtnl.FUGR_VOLUME, rtnl.FUNC_VOLUME_CHANGE_CC3200, bytes(12), field3=1))
    with cfw.LogBox(box, cfw.OPENING + record) as log:
        log.wait_for(cfw.command(cfw.CMD_HELLO))


def test_no_hello_on_the_log_connection_of_the_original_firmware():
    other = cfw.box("deadbeefcf09", build=None, user_agent=ORIGINAL_AGENT)
    try:
        assert other.request("GET", "/v1/time")[0] == 200
        with cfw.LogBox(other, cfw.filler_record(uptime=1000, sequence=1)) as log:
            assert log.reader.frames(2.0) == []
    finally:
        other.close()


def test_first_cfw_box_shows_the_settings_once(box, start):
    wait_until(lambda: setting_value("cfw.show_box_settings") == "true")
    assert setting_value("cfw.show_tag_settings") == "true"
    # 50 % -> step 9, slap to skip off -> slap lock
    assert setting_value("cfw.box.speaker_limit") == "9" and setting_value("cfw.box.slap_lock") == "true"
    assert setting_value("cfw.box.headphone_limit") == "15"
    # switched off by the user: a later hello does not switch it on again
    set_setting("cfw.show_tag_settings", False)
    send_hello(box, start)
    time.sleep(1.2)
    assert setting_value("cfw.show_tag_settings") == "false"


def test_volume_fields_dropped_after_hello(box):
    fields = {field for field, _ in freshness(box)}
    assert 3 not in fields and 7 not in fields and 101 in fields


def test_profile_is_delivered(box):
    # 3 and 4 are no LED levels
    for level in (3, 4):
        assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", {"kind": "profile", "profile": {"ledLevel": level}})[0] == 400
    profile = {"resume": True, "sleepMinutes": 30, "ledLevel": 2}
    assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", {"kind": "profile", "profile": profile})[0] == 200
    tag = api_json("GET", f"/api/cfw/tag?ruid={FIGURE_RUID}")[1]
    assert tag["kind"] == "profile" and tag["profile"]["resume"] is True and tag["profile"]["sleepMinutes"] == 30
    assert tag["profile"]["shuffle"] is None

    delivered = files(freshness(box), FIGURE_RUID)
    assert len(delivered) == 1 and delivered[0][4] == 1 and delivered[0][5] == 1
    assert cfw.tbs_body(delivered[0]) == bytes([0x01, 1, 1, 0x03, 2, 30, 0, 0x06, 1, 2])
    # the server knows the box holds it now
    assert not files(freshness(box), FIGURE_RUID)


def test_every_start_gets_every_file_again(box, start):
    profile = {"resume": True, "sleepMinutes": 30, "ledLevel": 2}
    assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", {"kind": "profile", "profile": profile})[0] == 200
    files(freshness(box), FIGURE_RUID)
    assert not files(freshness(box), FIGURE_RUID)
    time.sleep(2)
    start.restart(sequence=1)
    box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()))
    wait_until(lambda: files(freshness(box), FIGURE_RUID))


def test_files_of_the_first_answer_of_a_start_stay_held(box, start):
    profile = {"resume": False, "sleepMinutes": 15, "ledLevel": 1}
    assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", {"kind": "profile", "profile": profile})[0] == 200
    time.sleep(1)
    start.restart(sequence=1)
    files(freshness(box), FIGURE_RUID)
    box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()))
    time.sleep(1)
    assert not files(freshness(box), FIGURE_RUID)


def test_files_of_an_answer_the_box_lost_go_again(box, box_id, start):
    # without remote control: the profile goes in freshness answers only, not by the apply settings command
    set_setting("cfw.remote_control", False, box_id)
    try:
        profile = {"resume": True, "sleepMinutes": 20, "ledLevel": 2}
        assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", {"kind": "profile", "profile": profile})[0] == 200
        time.sleep(1)
        start.restart(sequence=1)
        assert files(freshness(box), FIGURE_RUID)  # lost on the way to the box
        time.sleep(1)
        assert not files(freshness(box), FIGURE_RUID)  # the retry, answered with the hello
        box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()))
        wait_until(lambda: files(freshness(box), FIGURE_RUID))
    finally:
        reset_setting("cfw.remote_control", box_id)


EVENT_RUID = "11223344556677E0"


def test_event_tag_round_trip():
    event = {"tones": False, "temporary": False, "actions": [{"action": 13, "mode": 0, "value": 0}, {"action": 9, "mode": 1, "value": 6}]}
    assert api("POST", f"/api/cfw/tag?ruid={EVENT_RUID}", {"kind": "event", "event": event})[0] == 200
    assert api_json("GET", f"/api/cfw/tag?ruid={EVENT_RUID}")[1]["event"] == event
    tags = api_json("GET", "/api/cfw/tags")[1]["tags"]
    assert next(tag for tag in tags if tag["ruid"] == EVENT_RUID)["kind"] == "event"


def test_event_tag_idle_times_take_the_whole_parameter_as_minutes():
    event = {"tones": True, "temporary": False, "actions": [{"action": 17, "mode": 0, "value": 30}, {"action": 18, "mode": 0, "value": 65535}]}
    assert api("POST", f"/api/cfw/tag?ruid={EVENT_RUID}", {"kind": "event", "event": event})[0] == 200
    assert api_json("GET", f"/api/cfw/tag?ruid={EVENT_RUID}")[1]["event"] == event


def test_temporary_event_tag_with_a_one_time_sleep_timer():
    """box settings until switch-off, with a one-time sleep timer for the next figure"""
    event = {"tones": True, "temporary": True, "actions": [{"action": 15, "mode": 1, "value": 0}, {"action": 19, "mode": 0, "value": 30}]}
    assert api("POST", f"/api/cfw/tag?ruid={EVENT_RUID}", {"kind": "event", "event": event})[0] == 200
    assert api_json("GET", f"/api/cfw/tag?ruid={EVENT_RUID}")[1]["event"] == event


def test_none_replaces_an_event_tag_with_an_empty_profile():
    assert api("POST", f"/api/cfw/tag?ruid={EVENT_RUID}", {"kind": "none"})[0] == 200
    assert api_json("GET", f"/api/cfw/tag?ruid={EVENT_RUID}")[1]["kind"] == "none"


def test_invalid_values_are_refused():
    for body in ({"kind": "profile", "profile": {"speakerLimit": 16}},
                 {"kind": "profile", "profile": {"sleepMinutes": 1.5}},
                 {"kind": "profile", "profile": {"sleepMinutes": -1}},
                 {"kind": "event", "event": {"actions": [{"action": 20, "mode": 0, "value": 0}]}},
                 {"kind": "event", "event": {"actions": [{"action": 1, "mode": 0, "value": 16384}]}},
                 {"kind": "event", "event": {"actions": []}},
                 {"kind": "other"}):
        assert api("POST", f"/api/cfw/tag?ruid={FIGURE_RUID}", body)[0] == 400, body


def test_box_settings_are_delivered(box, box_id):
    files(freshness(box), GLOBAL_RUID)  # whatever the box gets first
    try:
        set_setting("cfw.box.both_ears_off", False)
        set_setting("cfw.box.headphone_limit", 12, box_id)
        delivered = files(freshness(box), GLOBAL_RUID)
        assert len(delivered) == 1 and delivered[0][4] == 3
        # speaker 9, headphones 12 (this box), LED on, both ears off, slap lock, tilt and volume unlocked
        assert cfw.tbs_body(delivered[0]) == bytes([0x04, 1, 9, 0x05, 1, 12, 0x06, 1, 0, 0x07, 1, 0, 0x08, 1, 1, 0x09, 1, 0, 0x0A, 1, 0])
        assert not files(freshness(box), GLOBAL_RUID)
        # an idle power-off time other than 10 minutes is a 2-byte record
        set_setting("cfw.box.idle_off_station", 1440, box_id)
        delivered = files(freshness(box), GLOBAL_RUID)
        assert len(delivered) == 1 and cfw.tbs_body(delivered[0])[-4:] == bytes([0x0C, 2, 0xA0, 0x05])
    finally:
        set_setting("cfw.box.both_ears_off", True)
        reset_setting("cfw.box.headphone_limit", box_id)
        reset_setting("cfw.box.idle_off_station", box_id)


def test_led_permanently_dimmed(box, box_id):
    files(freshness(box), GLOBAL_RUID)
    try:
        set_setting("toniebox.led", 6, box_id)
        answer = freshness(box)
        # the global file has the CFW's own level, field 8 the nearest one of the original
        assert cfw.tbs_body(files(answer, GLOBAL_RUID)[0])[6:9] == bytes([0x06, 1, 6])
        assert dict(answer)[8] == 2
        # 3 and 4 are no levels
        api("POST", f"/api/settings/set/toniebox.led?overlay={box_id}", "3")
        assert setting_value("toniebox.led", box_id) == "6"
    finally:
        reset_setting("toniebox.led", box_id)


def test_own_old_settings_of_a_box_are_taken_over(box, box_id, start):
    try:
        # 25 % and slap to skip on, set for this box only before it ran the CFW
        set_setting("toniebox.max_vol_spk", 0, box_id)
        set_setting("toniebox.slap_enabled", True, box_id)
        send_hello(box, start)
        wait_until(lambda: setting_value("cfw.box.speaker_limit", box_id) == "6")
        assert setting_value("cfw.box.slap_lock", box_id) == "false"
    finally:
        reset_setting("cfw.box.speaker_limit", box_id)
        reset_setting("cfw.box.slap_lock", box_id)


def test_settings_report_from_box(box, start):
    timestamp = int(time.time()) + 100
    # figure 0102030405060708: shuffle on (presence bit 5, value bit 13), volume lock on
    payload = bytes.fromhex("0102030405060708") + struct.pack("<III", 1 | (1 << 5) | (1 << 13), (1 << 26) | (1 << 29), timestamp)
    box.rtnl(cfw.record(cfw.FUNC_SETTINGS_CHANGED, payload, **start.next()))
    wait_until(lambda: api_json("GET", "/api/cfw/tag?ruid=0102030405060708")[1]["kind"] == "profile")
    tag = api_json("GET", "/api/cfw/tag?ruid=0102030405060708")[1]
    assert tag["origin"] == "box" and tag["timestamp"] == timestamp
    assert tag["profile"]["shuffle"] is True and tag["profile"]["volumeLock"] is True and tag["profile"]["resume"] is None
    # the box holds that file: it is not sent back
    assert not files(freshness(box), "0102030405060708")


def test_settings_due_ask_for_a_freshness_check(start):
    """a box without remote control gets new settings files with its next freshness check; when it logs
    meanwhile, the sync command asks it for that check (files are looked at every 30 s)"""
    other = cfw.box("deadbeefcf07")
    try:
        assert other.request("GET", "/v1/time")[0] == 200
        assert api("POST", "/api/cfw/tag?ruid=1112131415161718", {"kind": "profile", "profile": {"shuffle": True}})[0] == 200
        # the box has none of the files yet: they are due from its hello on
        with cfw.LogBox(other, cfw.hello(BUILD, CAPS_WITHOUT_REMOTE, **start.next())) as log:

            def logs_and_asked():
                # the sync command answers log data: the box keeps logging, as a real box does
                log.send(cfw.filler_record(**start.next()))
                log.reader.frames(2.0)
                return any(cfw.command(cfw.CMD_SYNC)(frame) for frame in log.reader.received)

            wait_until(logs_and_asked, timeout=40)
    finally:
        api("POST", "/api/cfw/tag?ruid=1112131415161718", {"kind": "none"})
        other.close()


REPORTED_SETTINGS = ("cfw.box.speaker_limit", "cfw.box.headphone_limit", "toniebox.led", "cfw.box.both_ears_off", "cfw.box.slap_lock",
                     "cfw.box.tilt_lock", "cfw.box.volume_lock")


def test_box_settings_report_becomes_box_setting(box, box_id, start):
    files(freshness(box), GLOBAL_RUID)
    timestamp = int(time.time()) + 100
    try:
        box.rtnl(cfw.record(cfw.FUNC_SETTINGS_CHANGED, global_report(timestamp, speaker=5), **start.next()))
        wait_until(lambda: setting_value("cfw.box.speaker_limit", box_id) == "5")
        assert setting_value("toniebox.led", box_id) == "2" and setting_value("cfw.box.volume_lock", box_id) == "true"
        assert setting_value("cfw.box.speaker_limit") == "9"
        time.sleep(1.2)
        assert not files(freshness(box), GLOBAL_RUID)
    finally:
        for name in REPORTED_SETTINGS:
            reset_setting(name, box_id)


def test_removed_box_setting_is_sent_back_at_once(box, box_id, start):
    """the box removed its speaker limit (mode clear): it gets teddyCloud's value again, at once by the apply
    settings command as it has remote control"""
    files(freshness(box), GLOBAL_RUID)
    timestamp = int(time.time()) + 100
    try:
        with cfw.LogBox(box, cfw.record(cfw.FUNC_SETTINGS_CHANGED, global_report(timestamp), **start.next())) as log:
            log.wait_for(lambda frame: cfw.command(cfw.CMD_APPLY_SETTINGS)(frame) and cfw.tbs_body(dict(frame)[3][8:])[:3] == bytes([0x04, 1, 9]))
        assert setting_value("cfw.box.speaker_limit", box_id) == "9"
    finally:
        for name in REPORTED_SETTINGS:
            reset_setting(name, box_id)


def test_idle_times_report_becomes_box_setting(box, box_id, start):
    files(freshness(box), GLOBAL_RUID)
    timestamp = int(time.time()) + 200
    try:
        # an event tag set 2 minutes on battery and 1440 on the station: the sixth number of the report.
        # With the speaker limit teddyCloud has (a report without it would make teddyCloud send its own)
        report = global_report(timestamp, speaker=9)
        packed = struct.unpack_from("<I", report, 8)[0] | (1 << 17) | (1 << 18)
        report = report[:8] + struct.pack("<I", packed) + report[12:] + struct.pack("<I", 2 | (1440 << 16))
        box.rtnl(cfw.record(cfw.FUNC_SETTINGS_CHANGED, report, **start.next()))
        wait_until(lambda: setting_value("cfw.box.idle_off_station", box_id) == "1440")
        assert setting_value("cfw.box.idle_off_battery", box_id) == "2" and setting_value("cfw.box.idle_off_station") == "10"
        time.sleep(1.2)
        assert not files(freshness(box), GLOBAL_RUID)
    finally:
        for name in ("cfw.box.idle_off_battery", "cfw.box.idle_off_station") + REPORTED_SETTINGS:
            reset_setting(name, box_id)


def test_report_without_idle_times_keeps_10_minutes(box, box_id, start):
    """a report without them: the box keeps 10 minutes, also when the global value differs"""
    files(freshness(box), GLOBAL_RUID)
    timestamp = int(time.time()) + 200
    try:
        set_setting("cfw.box.idle_off_battery", 30)
        set_setting("cfw.box.idle_off_battery", 2, box_id)
        box.rtnl(cfw.record(cfw.FUNC_SETTINGS_CHANGED, global_report(timestamp), **start.next()))
        wait_until(lambda: setting_value("cfw.box.idle_off_battery", box_id) == "10")
    finally:
        reset_setting("cfw.box.idle_off_battery")
        for name in ("cfw.box.idle_off_battery", "cfw.box.idle_off_station") + REPORTED_SETTINGS:
            reset_setting(name, box_id)


def test_event_tag_for_box_without_extensions(box, start):
    ruid = "AABBCCDD000004E0"
    event = {"tones": True, "actions": [{"action": 1, "mode": 0, "value": 0}, {"action": 2, "mode": 2, "value": 0}, {"action": 13, "mode": 0, "value": 0}]}
    try:
        # a new start of the box, with a firmware without bit 9
        start.restart(sequence=20)
        send_hello(box, start, capabilities=CAPS_WITHOUT_EXTENSIONS)
        assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": event})[0] == 200
        delivered = files(freshness(box), ruid)
        # only the actions 1 to 9 in mode toggle: the meaning of the others would change
        assert len(delivered) == 1 and cfw.tbs_body(delivered[0]) == bytes([0x10, 3, 1, 0, 0])
        only_global = {"tones": True, "actions": [{"action": 13, "mode": 0, "value": 0}]}
        assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": only_global})[0] == 200
        assert not files(freshness(box), ruid)
    finally:
        api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "none"})
        start.restart(sequence=10)
        send_hello(box, start)


def test_temporary_event_tag_only_for_box_with_the_feature(box, start):
    ruid = "AABBCCDD000005E0"
    event = {"tones": True, "temporary": True, "actions": [{"action": 15, "mode": 1, "value": 0}]}
    try:
        # the box of this test lacks bit 13: it would keep the settings
        assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": event})[0] == 200
        assert not files(freshness(box), ruid)
        start.restart(sequence=20)
        send_hello(box, start, capabilities=CAPS_ALL | 1 << 13)
        delivered = files(freshness(box), ruid)
        assert len(delivered) == 1 and cfw.tbs_body(delivered[0]).endswith(bytes([0x12, 1, 1]))
    finally:
        api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "none"})
        start.restart(sequence=10)
        send_hello(box, start)


def test_new_build_waits_for_its_own_hello(box, start):
    """the capabilities of the last build's hello do not choose the files for another build"""
    ruid = "AABBCCDD000006E0"
    event = {"tones": True, "actions": [{"action": 13, "mode": 0, "value": 0}]}
    other = {"X-CFW-Build": str(BUILD + 60)}
    request = freshness_request([(FIGURE_UID, cfw.AUDIO_ID)])
    try:
        assert box.request("GET", "/v1/time", headers=other)[0] == 200
        assert not box_entry(box)["helloValid"] and box_entry(box)["capabilities"] == 0
        assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": event})[0] == 200
        status, _, body = box.request("POST", "/v1/freshness-check", request, headers=other)
        assert status == 200 and not files(cfw.fields(body), ruid)
        start.restart(sequence=20)
        box.rtnl(cfw.hello(BUILD + 60, CAPS_ALL, **start.next()))
        wait_until(lambda: box_entry(box)["helloValid"])
        status, _, body = box.request("POST", "/v1/freshness-check", request, headers=other)
        assert status == 200 and len(files(cfw.fields(body), ruid)) == 1
    finally:
        api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "none"})
        assert box.request("GET", "/v1/time")[0] == 200
        start.restart(sequence=10)
        send_hello(box, start)


def test_remote_command_reaches_the_box(box, box_id, start):
    with cfw.LogBox(box, cfw.hello(BUILD, CAPS_ALL, **start.next())) as log:
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "volume", "volume": 9})
        assert status == 200, text
        volume = log.wait_for(cfw.command(cfw.CMD_VOLUME, b"\x09"))
        # no sequence numbers: the box closes the connection on one it does not expect
        assert all(field != 2 for frame in [volume] + log.reader.received for field, _ in frame)


def test_remote_control_through_mqtt(box, box_id, start):
    # Home Assistant: buttons, volume and play tag on the MQTT device of the box, and its state
    broker = MqttBroker()
    status = struct.pack("<9I", 2, 0, 0, 0, 3, 0, 5 | (15 << 8), 0, 0)
    try:
        box.rtnl(cfw.record(cfw.FUNC_STATUS, status, **start.next()))
        set_setting("mqtt.hostname", "127.0.0.1")
        set_setting("mqtt.port", broker.port)
        set_setting("mqtt.enabled", True)
        base = broker.wait_subscribed(f"/box/{box_id}/CfwPause/set", timeout=30)[: -len("/CfwPause/set")]
        # the discovery of every box known so far comes first: as long as the subscription above
        wait_until(lambda: any("CfwVolume" in t and t.endswith("/config") for t in list(broker.published)), timeout=30)

        with cfw.LogBox(box, cfw.hello(BUILD, CAPS_ALL, **start.next())) as log:
            broker.publish(base + "/CfwPause/set", "PRESS")
            broker.publish(base + "/CfwVolume/set", "11")
            log.wait_for(cfw.command(cfw.CMD_PAUSE))
            log.wait_for(cfw.command(cfw.CMD_VOLUME, b"\x0b"))

            box.rtnl(cfw.record(cfw.FUNC_STATUS, status, **start.next()))
            wait_until(lambda: broker.value(base + "/CfwState") == "playing")
            assert broker.value(base + "/CfwChapter") == "3" and broker.value(base + "/CfwVolume") == "5"
    finally:
        set_setting("mqtt.enabled", False)
        reset_setting("mqtt.hostname")
        reset_setting("mqtt.port")
        broker.close()


def test_mqtt_command_reaches_its_box_after_another_was_removed(start):
    # both are known before MQTT starts, the removed one first: its overlay comes before the other's
    removed, kept = cfw.box("deadbeefcf08"), cfw.box("deadbeefcf09")
    broker = MqttBroker()
    try:
        for b in (removed, kept):
            assert b.request("GET", "/v1/time")[0] == 200
        kept_id = box_entry(kept)["id"]
        set_setting("mqtt.hostname", "127.0.0.1")
        set_setting("mqtt.port", broker.port)
        set_setting("mqtt.enabled", True)
        topic = broker.wait_subscribed(f"/box/{kept_id}/CfwPause/set", timeout=30)
        assert api("POST", f"/api/settings/removeOverlay?overlay={box_entry(removed)['id']}")[0] == 200
        with cfw.LogBox(kept, cfw.hello(BUILD, CAPS_ALL, **start.next())) as log:
            wait_until(lambda: box_entry(kept)["helloValid"])
            broker.publish(topic, "PRESS")
            log.wait_for(cfw.command(cfw.CMD_PAUSE))
        assert api("POST", f"/api/settings/removeOverlay?overlay={kept_id}")[0] == 200
    finally:
        set_setting("mqtt.enabled", False)
        reset_setting("mqtt.hostname")
        reset_setting("mqtt.port")
        broker.close()
        removed.close()
        kept.close()


def test_log_connection_ends_when_another_box_was_removed(start):
    # the settings of the box after the removed one move, the open log connection would go on with another box's
    removed, kept = cfw.box("deadbeefcf0a"), cfw.box("deadbeefcf0b")
    try:
        assert removed.request("GET", "/v1/time")[0] == 200
        with cfw.LogBox(kept, cfw.hello(BUILD, CAPS_ALL, **start.next())) as log:
            wait_until(lambda: box_entry(kept)["helloValid"])
            assert api("POST", f"/api/settings/removeOverlay?overlay={box_entry(removed)['id']}")[0] == 200
            log.sock.settimeout(5)
            while log.sock.recv(4096):
                pass
        with cfw.LogBox(kept, cfw.hello(BUILD, CAPS_ALL, **start.next())):
            wait_until(lambda: box_entry(kept)["helloValid"])
        assert api("POST", f"/api/settings/removeOverlay?overlay={box_entry(kept)['id']}")[0] == 200
    finally:
        removed.close()
        kept.close()


def test_certificate_name_with_other_characters(start):
    box = cfw.box("box +#/ 0001")
    try:
        for _ in range(2):
            assert box.request("GET", "/v1/time")[0] == 200
        entries = [b for b in api_json("GET", "/api/cfw/boxes")[1]["boxes"] if b["commonName"] == "box0001"]
        assert len(entries) == 1
        with cfw.LogBox(box, cfw.hello(BUILD, CAPS_ALL, **start.next())) as log:
            log.sock.settimeout(2)
            with pytest.raises(TimeoutError):
                while log.sock.recv(4096):
                    pass
        assert api("POST", "/api/settings/removeOverlay?overlay=box0001")[0] == 200
    finally:
        box.close()


def test_box_with_a_renamed_key_in_the_settings_file(start):
    box = cfw.box("deadbeefcf12")
    try:
        assert box.request("GET", "/v1/time")[0] == 200
        persist()
        path = Path(SANDBOX) / "config" / "config.overlay.ini"
        path.write_text(path.read_text().replace(f"overlay.{box_entry(box)['id']}.", "overlay.kidsroom."))
        wait_until(lambda: box_entry(box)["id"] == "kidsroom")
        with cfw.LogBox(box, cfw.hello(BUILD, CAPS_ALL, **start.next())) as log:
            wait_until(lambda: box_entry(box)["helloValid"])
            assert api("POST", "/api/cfw/remote?overlay=kidsroom", {"command": "pause"})[0] == 200
            log.wait_for(cfw.command(cfw.CMD_PAUSE))
        set_setting("cfw.box.speaker_limit", 4, "kidsroom")
        assert files(freshness(box), GLOBAL_RUID)
        assert api("POST", "/api/settings/removeOverlay?overlay=kidsroom")[0] == 200
        assert box.mac not in {b["commonName"].lower() for b in api_json("GET", "/api/cfw/boxes")[1]["boxes"]}
    finally:
        box.close()


def test_image_is_assigned_to_its_box_only(start):
    # a box is removed after the header of the request, before its body
    def deliver(box_id, build, removed_id):
        body = json.dumps({"build": build}).encode()
        with socket.create_connection((BASE.hostname, BASE.port), timeout=10) as s:
            s.sendall(f"POST /api/cfw/deliver?overlay={box_id} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(body)}\r\n\r\n".encode())
            time.sleep(0.5)
            assert api("POST", f"/api/settings/removeOverlay?overlay={removed_id}")[0] == 200
            s.sendall(body)
            return int(s.recv(4096).split()[1])

    boxes = [cfw.box(mac) for mac in ("deadbeefcf0c", "deadbeefcf0d", "deadbeefcf0e")]
    build = BUILD + 900
    try:
        assert upload(cfw.slot_image(build), "alpha")[0] == 200
        for b in boxes:
            assert b.request("GET", "/v1/time")[0] == 200
        first, second, third = [box_entry(b)["id"] for b in boxes]
        assert deliver(second, build, first) == 200
        assert box_entry(boxes[1])["update"]["target"] == build and box_entry(boxes[2])["update"]["target"] == 0
        assert deliver(third, build, third) == 404
        assert setting_value("cfw.update.target") == ""
        assert api("POST", f"/api/settings/removeOverlay?overlay={second}")[0] == 200
    finally:
        api("POST", "/api/cfw/firmware/delete", {"build": build, "platform": "cc3200"})
        for b in boxes:
            b.close()


def test_freshness_answer_after_another_box_was_removed():
    # the box is removed while the cloud is asked for the next one
    boxes = [cfw.box(mac) for mac in ("deadbeefcf0f", "deadbeefcf10", "deadbeefcf11")]
    cloud = FakeCloud(SANDBOX)
    asked, removed = threading.Event(), threading.Event()

    def answer_after_removal(request):
        asked.set()
        removed.wait(10)
        required = {2: 7, 3: 1, 4: 0, 5: 0, 6: 1, 7: 3, 8: 3}
        cloud.reply(request, 200, b"".join(bytes([field << 3, value]) for field, value in required.items()))

    def speaker_limit(answer):
        body = cfw.tbs_body(files(answer, GLOBAL_RUID)[0])
        assert body[:2] == bytes([0x04, 1])
        return body[2]

    try:
        for b in boxes:
            send_hello(b, cfw.BoxStart(1))
        first, second, third = [box_entry(b)["id"] for b in boxes]
        set_setting("cfw.box.speaker_limit", 4, second)
        set_setting("cfw.box.speaker_limit", 14, third)
        cloud.script = answer_after_removal
        set_setting("cloud.remote_hostname", "localhost")
        set_setting("cloud.remote_port", cloud.port)
        set_setting("cloud.enabled", True)
        with ThreadPoolExecutor() as pool:
            answer = pool.submit(freshness, boxes[1])
            assert asked.wait(10)
            assert api("POST", f"/api/settings/removeOverlay?overlay={first}")[0] == 200
            removed.set()
            assert speaker_limit(answer.result()) == 4
        set_setting("cloud.enabled", False)
        assert speaker_limit(freshness(boxes[2])) == 14
        for box_id in (second, third):
            assert api("POST", f"/api/settings/removeOverlay?overlay={box_id}")[0] == 200
    finally:
        removed.set()
        set_setting("cloud.enabled", False)
        for name in ("cloud.remote_hostname", "cloud.remote_port"):
            reset_setting(name)
        cloud.close()
        for b in boxes:
            b.close()


def test_mqtt_led_slider_returns_from_an_unused_level(box_id):
    broker = MqttBroker()
    try:
        set_setting("mqtt.hostname", "127.0.0.1")
        set_setting("mqtt.port", broker.port)
        set_setting("mqtt.enabled", True)
        led = broker.wait_subscribed(f"/box/{box_id}/CmdLed/set", timeout=30)[: -len("/set")]
        broker.publish(led + "/set", "5")
        wait_until(lambda: broker.value(led) == "5")
        with broker.lock:
            del broker.published[led]
        broker.publish(led + "/set", "3")
        wait_until(lambda: broker.value(led) == "5")
    finally:
        set_setting("mqtt.enabled", False)
        reset_setting("mqtt.hostname")
        reset_setting("mqtt.port")
        broker.close()


def test_update_check_now_without_assignment(box, box_id, start):
    # automatic delivery: "now" without a build only starts the check and keeps the assignment as it is
    with cfw.LogBox(box, cfw.hello(BUILD, CAPS_ALL, **start.next())) as log:
        status, text = api("POST", f"/api/cfw/deliver?overlay={box_id}", {"now": True})
        assert status == 200, text
        log.wait_for(cfw.command(cfw.CMD_UPDATE_CHECK))
        assert box_entry(box)["update"]["target"] == 0


def test_remote_command_after_a_silent_minute(box, box_id, start):
    # the box logs only on events; its log connection must outlast the server's 60 s request timeout
    with cfw.LogBox(box, cfw.hello(BUILD, CAPS_ALL, **start.next())) as log:
        deadline = time.time() + 70
        while time.time() < deadline:
            log.reader.frames(1)
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "volume", "volume": 7})
        assert status == 200, text
        log.wait_for(cfw.command(cfw.CMD_VOLUME, b"\x07"))


def test_remote_result_and_status(box, box_id, start):
    status = struct.pack("<9I", 2, 0xDEADBEEF, 0xE0040350, cfw.AUDIO_ID, 2, 120, 6 | (15 << 8), 3900 | (1 << 31), 0b001)
    box.rtnl(cfw.record(cfw.FUNC_REMOTE_RESULT, struct.pack("<III", 72, 0, 0), **start.next()),
             cfw.record(cfw.FUNC_STATUS, status, **start.next()))
    wait_until(lambda: "status" in api_json("GET", f"/api/cfw/status?overlay={box_id}")[1])
    data = api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]
    assert data["status"]["state"] == "playing" and data["status"]["ruid"] == FIGURE_RUID
    assert data["status"]["volume"] == 6 and data["status"]["limit"] == 15 and data["status"]["charging"] is True
    assert data["status"]["locks"] == {"slap": True, "tilt": False, "volume": False}
    assert data["lastResult"]["command"] == 72 and data["lastResult"]["result"] == 0


def test_virtual_tonie_plays_library_content(box, box_id, start):
    """a TAF of the library played on the box without a tag: a hidden content entry of its own per
    audio id, which the box's content request gets and which never becomes the box's last tonie"""
    taf = Path(SANDBOX) / "data" / "library" / "__virtual.taf"
    taf.parent.mkdir(parents=True, exist_ok=True)
    expected = EVENT_NOTICE.read_bytes()
    taf.write_bytes(expected)
    log = cfw.LogBox(box, cfw.hello(BUILD, CAPS_ALL, **start.next()))
    try:
        last = api("GET", f"/api/settings/get/internal.last_ruid?overlay={box_id}")[1]
        status, text = api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "file": "__virtual.taf"})
        assert status == 200, text
        args = dict(log.wait_for(cfw.command(cfw.CMD_PLAY)))[3]
        ruid = args.hex().upper()
        assert ruid.endswith("76697274")
        status, _, body = box.request("GET", f"/v1/content/{ruid}")
        assert status == 200 and body == expected
        assert api("GET", f"/api/settings/get/internal.last_ruid?overlay={box_id}")[1] == last

        playing = struct.pack("<9I", 2, int.from_bytes(args[:4], "little"), int.from_bytes(args[4:], "little"), 0, 0, 0, 6 | (15 << 8), 0, 0)
        box.rtnl(cfw.record(cfw.FUNC_REMOTE_RESULT, struct.pack("<III", cfw.CMD_PLAY, 0, 0), **start.next()),
                 cfw.record(cfw.FUNC_STATUS, playing, **start.next()))
        wait_until(lambda: api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["status"]["ruid"] == ruid)
        data = api_json("GET", f"/api/cfw/status?overlay={box_id}")[1]["status"]
        assert data["remotePlay"] is True and data["file"] == "__virtual.taf"
        assert api("POST", f"/api/cfw/remote?overlay={box_id}", {"command": "play", "file": "missing.taf"})[0] == 400
    finally:
        log.close()
        taf.unlink()


def test_battery_report_shown_and_logged(box, box_id, start):
    later = start.next()
    later["uptime"] += 120000
    box.rtnl(cfw.record(cfw.FUNC_BATTERY, cfw.battery(3712, station=True, reason=0, adc=920), **start.next()),
             cfw.record(cfw.FUNC_BATTERY, cfw.battery(3720, low=True, state=2, step=6, adc=905), **later))

    def battery():
        entry = next(b for b in api_json("GET", "/api/cfw/boxes")[1]["boxes"] if b["id"] == box_id)
        return entry.get("battery")

    wait_until(lambda: battery() is not None and battery()["mv"] == 3720)
    assert battery()["low"] is True and battery()["station"] is False and battery()["reason"] == 1
    status, text = api("GET", f"/api/cfw/battery?overlay={box_id}")
    assert status == 200, text
    lines = text.strip().split("\n")
    assert lines[0].startswith("time,mv,station,low,critical,implausible,reason,state,step")
    assert lines[1].split(",")[1:7] == ["3712", "1", "0", "0", "0", "0"] and lines[1].split(",")[10] == "920"
    assert lines[2].split(",")[1:10] == ["3720", "0", "1", "0", "0", "1", "2", "6", "0"]
    # the charge: none on the charger; the first report off it gives the charge of its voltage,
    # 3720 mV is 12 % on the default curve
    assert battery()["percent"] == 12 and battery()["learned"] is False and "remainingMin" not in battery()
    model = json.load(open(os.path.join(SANDBOX, "config", "cfw", "battery", f"{box_id}.model.json")))
    assert model["version"] == 5 and model["cycle"]["active"] is True and model["last"]["station"] is False
    # the last report is kept with the box state: shown again after a restart
    state = json.load(open(os.path.join(SANDBOX, "config", "cfw", "boxes", f"{box_id}.json")))
    assert state["battery"][0] == 3720 and state["batteryResult"]["percent"] == 12


def test_tag_record_names_the_tonie(box, box_id, start):
    """the tag record of a placed figure: the UID halves as teddyCloud reads them; a low half from 0x80000000 on
    (here 0xA154537F) must not spoil the high half"""
    box.rtnl(cfw.record(rtnl.FUNC_TAG_VALID_CC3200, cfw.tag_valid("E0040350A154537F"), group=rtnl.FUGR_TAG, **start.next()))
    wait_until(lambda: api("GET", f"/api/settings/get/internal.last_ruid?overlay={box_id}")[1] == "7f5354a1500304e0")


def test_firmware_upload_checks_the_image():
    status, result = upload(cfw.slot_image(BUILD + 10, family=b"XXXX"), "beta")
    assert status == 400 and "CFW1" in result["message"]
    broken = bytearray(cfw.slot_image(BUILD + 10))
    broken[5] ^= 1
    assert upload(bytes(broken), "beta")[0] == 400
    status, result = upload(cfw.slot_image(BUILD + 10, code_size=213000), "beta")
    assert status == 400 and "212992" in result["message"]  # the limit of a CC3200 slot image
    status, result = upload(cfw.slot_image(BUILD + 10, code_size=200000), "beta")
    assert status == 200, result
    assert result["image"]["build"] == BUILD + 10 and result["image"]["version"] == "CFW_0.2.0" and result["image"]["channel"] == "beta"


def test_update_manual_and_automatic(box, box_id):
    release = cfw.slot_image(BUILD + 20)
    beta = cfw.slot_image(BUILD + 30)
    assert upload(release, "release")[0] == 200
    assert upload(beta, "beta")[0] == 200
    try:
        # manual (the default): nothing without an assignment
        assert ota(box, BUILD)[0] == 304
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 20})[0] == 200
        status, _, body = ota(box, BUILD)
        assert status == 200 and body == release
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})[0] == 200

        # automatic: the newest image of the channel or of a more stable one
        set_setting("cfw.update.mode", 1, box_id)
        set_setting("cfw.update.channel", 2, box_id)
        assert ota(box, BUILD)[2] == beta
        set_setting("cfw.update.channel", 1, box_id)
        assert ota(box, BUILD)[2] == release
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})


def test_rollback_left(box):
    """the release image BUILD + 20 was offered last; it starts, then the box runs the old build again"""
    assert ota(box, BUILD + 20)[0] == 304
    assert ota(box, BUILD)[0] == 304
    entry = box_entry(box)
    assert entry["rolledBackBuild"] == BUILD + 20 and entry["rolledBackReason"] == "left"
    assert entry["rolledBackTime"] > 0


def test_rollback_after_three_attempts(box):
    """an offered image that never runs counts as rolled back after three starts"""
    image = cfw.slot_image(BUILD + 40)
    assert upload(image, "release")[0] == 200
    for _ in range(3):
        assert ota(box, BUILD)[2] == image
    assert ota(box, BUILD)[0] == 304
    entry = box_entry(box)
    assert entry["rolledBackBuild"] == BUILD + 40 and entry["rolledBackReason"] == "attempts"


def test_newer_build_ends_the_rollback(box):
    """a build newer than the offered one is no rollback and ends the one shown"""
    newer = cfw.slot_image(BUILD + 45)
    assert upload(newer, "release")[0] == 200
    assert ota(box, BUILD)[2] == newer
    assert ota(box, BUILD + 47)[0] == 304
    entry = box_entry(box)
    assert entry["rolledBackBuild"] == 0 and entry["lastOfferedBuild"] == 0
    assert entry["rolledBackReason"] == "" and entry["rolledBackTime"] == 0


def test_manual_downgrade_counts_as_rollback(box, box_id):
    """an older image assigned by hand that does not stay counts as rolled back after three starts as well"""
    older = cfw.slot_image(BUILD - 10)
    assert upload(older, "alpha")[0] == 200
    try:
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD - 10})[0] == 200
        for _ in range(3):
            assert ota(box, BUILD)[2] == older
        assert ota(box, BUILD)[0] == 304
        assert box_entry(box)["rolledBackBuild"] == BUILD - 10
        status, text = api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD - 10})
        assert status == 200 and "rolled this image back" in text, text
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})


def test_rollback_reported_in_the_hello(box, box_id, start):
    """the bootloader went back after a failed trial start"""
    try:
        box.rtnl(cfw.hello(BUILD, CAPS_ALL, result=2, rolled_back=BUILD + 37, **start.next()))
        entry = box_entry(box)
        assert entry["rolledBackBuild"] == BUILD + 37 and entry["rolledBackReason"] == "box"
    finally:
        # the automatic delivery of test_update_manual_and_automatic, kept for the rollback tests
        reset_setting("cfw.update.mode", box_id)
        reset_setting("cfw.update.channel", box_id)


def test_failed_downgrade_in_the_hello_counts_as_rolled_back(box, start):
    box.rtnl(cfw.hello(BUILD, CAPS_ALL, result=2, rolled_back=BUILD - 5, **start.next()))
    wait_until(lambda: box_entry(box)["rolledBackBuild"] == BUILD - 5)


def test_rolled_back_build_of_an_earlier_update_is_not_shown_again(box, start):
    box.rtnl(cfw.hello(BUILD, CAPS_ALL, result=2, rolled_back=BUILD - 6, **start.next()))
    wait_until(lambda: box_entry(box)["rolledBackBuild"] == BUILD - 6)
    box.rtnl(cfw.hello(BUILD, CAPS_ALL, result=1, rolled_back=BUILD - 6, **start.next()))
    wait_until(lambda: box_entry(box)["updateResult"] == 1)
    assert box_entry(box)["rolledBackBuild"] == 0


def test_rollback_reported_with_the_update_check(box, box_id):
    image = cfw.slot_image(BUILD + 80)
    assert upload(image, "alpha")[0] == 200
    try:
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 80})[0] == 200
        assert ota(box, BUILD)[2] == image
        # its trial start failed; the next start reports it on item 3, before any hello
        assert ota(box, BUILD, rolled_back=BUILD + 80)[0] == 304
        assert box_entry(box)["rolledBackBuild"] == BUILD + 80
        assert ota(box, BUILD)[0] == 304
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})


def test_cfw_gets_no_items_4_to_6():
    """the CFW cannot install them; an offer would end its update check before item 3"""
    folder = Path(SANDBOX) / "data" / "firmware" / "ota" / "cc3200" / "4"
    folder.mkdir(parents=True, exist_ok=True)
    servicepack = folder / "2000000000_servicepack.bin"
    servicepack.write_bytes(b"servicepack")
    set_setting("cloud.localOta", True)
    cfw_box = cfw.box("deadbeefcf0a")
    original = cfw.box("deadbeefcf08", build=None)
    try:
        assert original.request("GET", "/v1/ota/4?cv=1")[0] == 200
        for item in (4, 5, 6):
            assert cfw_box.request("GET", f"/v1/ota/{item}?cv=1")[0] == 304
    finally:
        reset_setting("cloud.localOta")
        servicepack.unlink()
        cfw_box.close()
        original.close()


def test_image_without_a_platform_in_its_metadata_is_for_the_cc3200(box_id):
    build = BUILD + 70
    assert upload(cfw.slot_image(build), "alpha")[0] == 200
    meta = Path(SANDBOX) / "data" / "firmware" / "cfw" / f"{build}.json"
    data = json.loads(meta.read_text())
    del data["platform"]
    meta.write_text(json.dumps(data))
    try:
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": build})[0] == 200
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})
        api("POST", "/api/cfw/firmware/delete", {"build": build, "platform": "cc3200"})


def test_update_checks_asked_for_are_no_starts(box, box_id, start):
    # "check now" three times while the box can not install (no free slot): the image stays on offer
    image = cfw.slot_image(BUILD + 60)
    assert upload(image, "release")[0] == 200
    sock = box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()), keep_open=True)
    try:
        wait_until(lambda: box_entry(box)["helloValid"])
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 60})[0] == 200
        for _ in range(3):
            assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"now": True})[0] == 200
            assert ota(box, BUILD)[2] == image
        assert ota(box, BUILD)[2] == image
        assert box_entry(box)["rolledBackBuild"] != BUILD + 60
    finally:
        sock.close()
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})


def test_original_firmware_box_is_not_offered_an_image(box, box_id):
    other = cfw.box("deadbeefcf02", build=None, user_agent=ORIGINAL_AGENT)
    try:
        assert other.request("GET", "/v1/time")[0] == 200
        assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 30})[0] == 200
        assert api("POST", "/api/cfw/deliver?overlay=deadbeefcf02", {"build": BUILD + 30})[0] == 200
        assert ota(other, ORIGINAL_BUILD_3_1)[0] == 304
        # the CFW box gets the image assigned the same way
        assert ota(box, BUILD)[0] == 200
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})
        api("POST", "/api/cfw/deliver?overlay=deadbeefcf02", {"build": 0})
        other.close()


def test_switched_off_behaves_like_upstream(box, box_id):
    assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 30})[0] == 200
    assert ota(box, BUILD)[0] == 200
    set_setting("cfw.enabled", False)
    other = cfw.box("deadbeefcf05")
    boxes = Path(SANDBOX) / "config" / "cfw" / "boxes"
    kept = boxes.rename(boxes.with_name("boxes-kept"))
    try:
        fields = {field for field, _ in freshness(box)}
        assert 101 not in fields and 100 not in fields and {3, 7} <= fields
        assert ota(box, BUILD)[0] == 304
        # the API is gone and a new box leaves no CFW state behind
        assert api("GET", "/api/cfw/boxes")[0] == 404
        assert api("POST", "/api/cfw/deliver?overlay=deadbeefcf05", {"build": 0})[0] == 404
        assert upload(cfw.slot_image(BUILD + 99), "beta")[0] == 404
        assert other.request("GET", "/v1/time")[0] == 200
        assert 101 not in {field for field, _ in freshness(other)}
        assert not boxes.exists()
    finally:
        other.close()
        kept.rename(boxes)
        set_setting("cfw.enabled", True)
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})


def test_card_build_unknown_to_the_server_gets_the_assigned_image(box, box_id):
    # a build written to the card: not in the library, not yet in a hello, as the update check comes first
    assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 30})[0] == 200
    try:
        status, _, body = ota(box, BUILD + 7)
        assert status == 200 and cfw.slot_image_build(body) == BUILD + 30
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})


def test_event_tag_serves_no_content(box, box_id, start):
    """an event tag keeps its source but plays no content: the CFW box gets none, a box without the CFW gets
    the notice, and every freshness check marks it, so a cached content is not played"""
    ruid, uid = "0A0B0C0D500304E0", 0xE00403500D0C0B0A
    notice = Path(SANDBOX) / "data" / "www" / "cfw" / "event-notice-en.taf"
    notice.parent.mkdir(parents=True, exist_ok=True)
    expected = EVENT_NOTICE.read_bytes()
    notice.write_bytes(expected)
    other = cfw.box("deadbeefcf04", build=None, user_agent=ORIGINAL_AGENT)
    event = {"actions": [{"action": 1, "mode": 0, "value": 3}]}
    try:
        assert other.request("GET", "/v1/time")[0] == 200
        set_setting("cfw.event_notice_language", 1)
        assert api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "event", "event": event})[0] == 200
        status, _, body = other.request("GET", f"/v1/content/{ruid}")
        assert status == 200 and body == expected
        box.rtnl(cfw.hello(BUILD, CAPS_ALL, **start.next()))
        assert box.request("GET", f"/v1/content/{ruid}")[0] == 404
        status, _, answer = other.request("POST", "/v1/freshness-check", freshness_request([(uid, cfw.AUDIO_ID)]))
        assert status == 200 and (1, struct.pack("<Q", uid)) in cfw.fields(answer)
        tag = api_json("GET", "/api/getTagIndex")[1]["tags"]
        entry = next(t for t in tag if t["ruid"].upper() == ruid)
        assert entry["cfwEvent"] is True and entry["sourceInfo"]["picture"] == "/img_cfw_event.png"
    finally:
        api("POST", f"/api/cfw/tag?ruid={ruid}", {"kind": "none"})
        reset_setting("cfw.event_notice_language")
        other.close()


def test_setup_page_as_item_7(box):
    page = b"<html>x</html"
    path = os.path.join(SANDBOX, "data", "firmware", "cfw", "default.htm")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(page)
    try:
        status, _, body = box.request("GET", "/v1/ota/7?cv=0")
        assert status == 200 and body == page
        assert box.request("GET", f"/v1/ota/7?cv={cfw.page_version(page)}")[0] == 304  # the box has this page
        # without X-CFW-Build it is a request of the original firmware: not answered with the page
        original = cfw.box(box.mac, build=None)
        try:
            status, _, body = original.request("GET", "/v1/ota/7?cv=0")
            assert body != page
        finally:
            original.close()
        set_setting("cfw.setup_page_update", False)
        assert box.request("GET", "/v1/ota/7?cv=0")[0] == 304
    finally:
        reset_setting("cfw.setup_page_update")
        os.remove(path)


def test_settings_index():
    options = api_json("GET", "/api/settings/getIndex?nolevel=true")[1]["options"]
    language = next(o for o in options if o["ID"] == "cfw.event_notice_language")
    assert language["values"] == [{"value": 0, "label": "German"}, {"value": 1, "label": "English"}, {"value": 2, "label": "French"}]
    led = next(o for o in options if o["ID"] == "toniebox.led")
    assert led["values"] == [{"value": 0, "label": "On"}, {"value": 1, "label": "Off"}, {"value": 2, "label": "Dimmed"},
                             {"value": 5, "label": "Off permanently"}, {"value": 6, "label": "Dimmed permanently"}]


def test_github_needs_a_repository():
    status, result = api_json("POST", "/api/cfw/firmware/github")
    assert status == 502 and "repository" in result["message"]


def test_cloud_gets_the_user_agent_of_the_original_firmware(box, box_id, start):
    """the CFW box itself sends the User-Agent of the original firmware,
    which teddyCloud passes on unchanged; its X-CFW-Build header stays with teddyCloud"""
    send_hello(box, start)
    cloud = FakeCloud(SANDBOX)
    try:
        set_setting("cloud.remote_hostname", "localhost")
        set_setting("cloud.remote_port", cloud.port)
        set_setting("cloud.enabled", True)
        freshness(box)
        wait_until(lambda: any(path == "/v1/freshness-check" for _, path, _, _ in cloud.requests))
        headers = next(h for _, path, h, _ in cloud.requests if path == "/v1/freshness-check")
        assert headers["User-Agent"] == CFW_AGENT
        assert not any(name.lower() == "x-cfw-build" for name in headers)
    finally:
        set_setting("cloud.enabled", False)
        for name in ("cloud.remote_hostname", "cloud.remote_port"):
            reset_setting(name)
        cloud.close()


def test_original_firmware_3_4_is_not_the_cfw(box, box_id, start):
    """the same User-Agent without X-CFW-Build is the original firmware 3.4.0: no image for it, also when one is
    assigned (a box that fell back to the original firmware must not install the CFW from flash)"""
    original = cfw.box(box.mac, build=None)
    assert upload(cfw.slot_image(BUILD + 33), "alpha")[0] == 200  # one no earlier test offered (not rolled back)
    assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 33})[0] == 200
    try:
        assert original.request("GET", "/v1/time")[0] == 200
        entry = box_entry(box)
        assert not entry["isCfw"] and entry["version"] == ORIGINAL_BUILD_3_4
        assert ota(original, ORIGINAL_BUILD_3_4)[0] == 304
        status, _, body = ota(box, BUILD)
        assert status == 200 and cfw.slot_image_build(body) == BUILD + 33
        assert box_entry(box)["isCfw"]
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})
        original.close()
    send_hello(box, start)


def test_original_firmware_start_is_recognised(box, box_id, start):
    original = cfw.box(box.mac, build=None, user_agent=ORIGINAL_AGENT)
    try:
        assert original.request("GET", "/v1/time")[0] == 200
        wait_until(lambda: not box_entry(box)["isCfw"])
        assert box_entry(box)["version"] == ORIGINAL_BUILD_3_1
    finally:
        original.close()
    send_hello(box, start)
    assert box_entry(box)["isCfw"]


def test_only_the_header_tells_the_cfw(box, box_id, start):
    """only X-CFW-Build tells that a request comes from the CFW; without it the request is the
    original firmware's, even with a build the box reported in a hello as the CFW's"""
    box.rtnl(cfw.hello(BUILD + 3, CAPS_ALL, **start.next()))
    wait_until(lambda: box_entry(box)["version"] == BUILD + 3)
    original = cfw.box(box.mac, build=None, user_agent=f"TB/{BUILD + 3} SP/1 HW/16")
    assert api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": BUILD + 30})[0] == 200
    try:
        assert original.request("GET", "/v1/time")[0] == 200
        entry = box_entry(box)
        assert not entry["isCfw"] and entry["version"] == BUILD + 3
        assert ota(original, BUILD + 3)[0] == 304
    finally:
        api("POST", f"/api/cfw/deliver?overlay={box_id}", {"build": 0})
        original.close()
    send_hello(box, start)
    assert box_entry(box)["isCfw"]


def test_esp32_image_upload():
    status, result = upload(cfw.esp32_image(BUILD + 50, digest_text=False), "beta")
    assert status == 200, result
    assert result["image"]["build"] == BUILD + 50 and result["image"]["platform"] == "esp32" and result["image"]["version"] == "CFW_0.3.0"


def test_esp32_image_without_build_date_and_time_is_refused():
    undated = bytearray(cfw.esp32_image(BUILD + 53, digest_text=False))
    undated[32 + 80: 32 + 112] = bytes(32)
    status, result = upload(cfw.esp32_fix(bytes(undated)), "beta")
    assert status == 400 and "date and time" in result["message"]


def test_esp32_image_of_the_original_project_is_kept_outside_the_channels():
    """the original firmware's project: kept as the original firmware; edit and delete name the platform of the
    image"""
    status, result = upload(cfw.esp32_image(BUILD + 51, project=b"toniebox-esp32-eu"), "beta")
    assert status == 200 and result["image"]["original"] and result["image"]["channel"] == "none"
    assert api("POST", "/api/cfw/firmware/delete", {"build": result["image"]["build"]})[0] == 404
    assert api("POST", "/api/cfw/firmware/delete", {"build": result["image"]["build"], "platform": "esp32"})[0] == 200


def test_broken_esp32_image_is_refused():
    broken = bytearray(cfw.esp32_image(BUILD + 51))
    broken[100] ^= 1
    assert upload(bytes(broken), "beta")[0] == 400


def test_esp32_install_through_the_original_firmware():
    """the image assigned to an ESP32 box with the original firmware, at most three times, with the
    server the box asked in its server block"""
    esp = cfw.box("deadbeefe301", build=None, user_agent=ESP32_ORIGINAL_AGENT)
    try:
        assert esp.request("GET", "/v1/time")[0] == 200
        entry = box_entry(esp)
        assert entry["platform"] == "esp32" and not entry["isCfw"]
        # an image of the other platform is not one the box can take
        assert upload(cfw.slot_image(BUILD + 35), "beta")[0] == 200
        assert api("POST", f"/api/cfw/deliver?overlay={entry['id']}", {"build": BUILD + 35})[0] == 404
        assert api("POST", f"/api/cfw/deliver?overlay={entry['id']}", {"build": BUILD + 50})[0] == 200
        status, _, body = ota(esp, ESP32_ORIGINAL_BUILD)
        assert status == 200
        image, text = body[:-64], body[-64:]
        assert hashlib.sha256(image).hexdigest().encode() == text
        # Host without a port: the box reached the server on 443, whatever port it listens on inside
        assert cfw.esp32_server_block(body) == (BASE.hostname, 443)
        assert hashlib.sha256(image[:-32]).digest() == image[-32:]
        assert box_entry(esp)["esp32Delivered"] == BUILD + 50
        # the box asks again (the download broke off or the image did not stay): twice more, then the build
        # counts as rolled back and the box gets nothing
        assert ota(esp, ESP32_ORIGINAL_BUILD)[0] == 200
        assert ota(esp, ESP32_ORIGINAL_BUILD)[0] == 200
        assert ota(esp, ESP32_ORIGINAL_BUILD)[0] == 304
        assert box_entry(esp)["rolledBackBuild"] == BUILD + 50
        # assigned again: delivered again
        assert api("POST", f"/api/cfw/deliver?overlay={entry['id']}", {"build": BUILD + 50})[0] == 200
        set_setting("cfw.update.allow_rolled_back", True, entry["id"])
        assert ota(esp, ESP32_ORIGINAL_BUILD)[0] == 200
    finally:
        api("POST", "/api/cfw/deliver?overlay=deadbeefe301", {"build": 0})
        reset_setting("cfw.update.allow_rolled_back", "deadbeefe301")
        esp.close()


def test_esp32_image_for_the_setup_in_the_browser():
    """an ESP32 image as it goes into an app slot, with the server block the web UI asks for"""
    status, body = api("GET", f"/api/cfw/firmware/esp32Image?build={BUILD + 50}&host=tc.local:8443", decode=False)
    assert status == 200 and cfw.esp32_server_block(body) == ("tc.local", 8443)
    assert hashlib.sha256(body[:-32]).digest() == body[-32:]
    assert api("GET", f"/api/cfw/firmware/esp32Image?build={BUILD + 50}&host=prod.de0.tonies.de")[0] == 404
    assert api("GET", f"/api/cfw/firmware/esp32Image?build={BUILD + 35}&host=tc.local")[0] == 404


def test_esp32_platform_survives_a_settings_reload():
    """the platform of an ESP32 box that has not asked since the settings were written and reloaded (which
    resets the platform taken from the User-Agent) stays ESP32: its images stay assignable"""
    esp = cfw.box("deadbeefe303", build=None, user_agent=ESP32_ORIGINAL_AGENT)
    try:
        assert esp.request("GET", "/v1/time")[0] == 200
        assert box_entry(esp)["platform"] == "esp32"
        set_setting("cfw.update.allow_rolled_back", True, "deadbeefe303")
        assert box_entry(esp)["platform"] == "esp32"
        assert upload(cfw.esp32_image(BUILD + 54, digest_text=False), "beta")[0] == 200
        assert api("POST", "/api/cfw/deliver?overlay=deadbeefe303", {"build": BUILD + 54})[0] == 200
    finally:
        api("POST", "/api/cfw/deliver?overlay=deadbeefe303", {"build": 0})
        reset_setting("cfw.update.allow_rolled_back", "deadbeefe303")
        esp.close()


def test_esp32_cfw_box_gets_only_esp32_images():
    esp = cfw.box("deadbeefe302", build=BUILD + 50, user_agent=ESP32_ORIGINAL_AGENT)
    try:
        assert esp.request("GET", "/v1/time")[0] == 200
        box_entry(esp)  # the new box's overlay is written and loaded again before its settings change
        newer = cfw.esp32_image(BUILD + 60)
        assert upload(newer, "release")[0] == 200
        set_setting("cfw.update.mode", 1, "deadbeefe302")
        set_setting("cfw.update.channel", 3, "deadbeefe302")
        status, _, body = ota(esp, BUILD + 50)
        assert status == 200 and body == newer
    finally:
        reset_setting("cfw.update.mode", "deadbeefe302")
        reset_setting("cfw.update.channel", "deadbeefe302")
        esp.close()


def test_esp32_cfw_with_the_original_user_agent():
    """the ESP32 CFW sends the User-Agent of its original firmware and its build in X-CFW-Build: it is the CFW
    and gets CFW images, not the installation for the original firmware; the same User-Agent without the header is
    the original firmware"""
    mac = "deadbeefe305"
    esp = cfw.box(mac, build=BUILD + 50, user_agent=ESP32_ORIGINAL_AGENT)
    original = cfw.box(mac, build=None, user_agent=ESP32_ORIGINAL_AGENT)
    try:
        assert esp.request("GET", "/v1/time")[0] == 200
        entry = box_entry(esp)
        assert entry["isCfw"] and entry["version"] == BUILD + 50
        newer = cfw.esp32_image(BUILD + 70)
        assert upload(newer, "release")[0] == 200
        set_setting("cfw.update.mode", 1, mac)
        set_setting("cfw.update.channel", 3, mac)
        status, _, body = ota(esp, BUILD + 50)
        assert status == 200 and body == newer
        assert original.request("GET", "/v1/time")[0] == 200
        assert not box_entry(esp)["isCfw"]
    finally:
        reset_setting("cfw.update.mode", mac)
        reset_setting("cfw.update.channel", mac)
        esp.close()
        original.close()


def original_esp32_build(image):
    """the key of an original image in the library: from the SHA-256 of the image as uploaded (before the
    patches, so another upload of it with other patches replaces it), below every CFW build number"""
    return 1 + int.from_bytes(hashlib.sha256(image[:-32]).digest()[:4], "little") % 1000000000


def test_esp32_original_firmware_upload_with_patches():
    """the original firmware of the ESP32 box from a flash dump (the slot with the highest version),
    with teddyCloud's host patch, kept out of the channels"""
    older = cfw.esp32_original_image(version=b"v5.99.9", code_size=3000)
    newest = cfw.esp32_original_image()
    dump = cfw.esp32_flash_dump([older, cfw.esp32_image(BUILD + 50, digest_text=False), newest])
    # a host longer than the shortest vendor host would overwrite what follows
    status, result = upload_query(dump, "hostname=203.0.113.123")
    assert status == 400 and "at most 12" in result["message"]
    # patches are for the original firmware only
    assert upload_query(cfw.esp32_image(BUILD + 52, digest_text=False), "hostname=tc.local")[0] == 400
    # the port patch needs the connect function of a real original image
    assert upload_query(newest, "port=8443")[0] == 400
    status, result = upload_query(dump, "hostname=tc.local&channel=release")
    assert status == 200, result
    image = result["image"]
    build = image["build"]
    assert build < 1000000001 and image["original"] and image["platform"] == "esp32"
    assert image["version"] == "v5.233.1" and image["channel"] == "none" and image["patches"] == "host tc.local (2 times)"
    # the stored body: patched, checksum, hash and digest text right
    status, data = api_json("GET", "/api/cfw/firmware")
    assert any(entry["build"] == build and entry["original"] for entry in data["images"])
    path = Path(SANDBOX) / "data" / "firmware" / "cfw" / f"esp32-{build}.bin"
    body = path.read_bytes()
    stored, text = body[:-64], body[-64:]
    assert hashlib.sha256(stored).hexdigest().encode() == text
    assert hashlib.sha256(stored[:-32]).digest() == stored[-32:]
    assert build == original_esp32_build(newest)
    assert b"https://tc.local\x00" in stored and b"\x00tc.local\x00\x00\x00\x00\x00" in stored and b"tbs.toys" not in stored
    # the edit keeps it out of the channels
    assert api("POST", "/api/cfw/firmware/edit", {"build": build, "platform": "esp32", "channel": "release", "notes": "back"})[0] == 200
    assert next(entry for entry in api_json("GET", "/api/cfw/firmware")[1]["images"] if entry["build"] == build)["channel"] == "none"


def test_esp32_return_to_the_original_firmware():
    """the original image assigned to an ESP32 box with the custom firmware is delivered as item 3,
    never automatically; when the box asks as the original firmware afterwards, the assignment goes"""
    mac = "deadbeefe304"
    esp = cfw.box(mac, build=BUILD + 50, user_agent=ESP32_ORIGINAL_AGENT)
    original = None
    try:
        status, result = upload_query(cfw.esp32_original_image(), "hostname=tc.local")
        assert status == 200
        original_build = result["image"]["build"]
        assert esp.request("GET", "/v1/time")[0] == 200
        # automatic delivery never offers the original firmware
        set_setting("cfw.update.mode", 1, mac)
        set_setting("cfw.update.channel", 3, mac)
        status, _, body = ota(esp, BUILD + 50)
        assert status != 200 or b"toniebox-esp32-eu" not in body
        entry = box_entry(esp)
        assert api("POST", f"/api/cfw/deliver?overlay={entry['id']}", {"build": original_build})[0] == 200
        status, _, body = ota(esp, BUILD + 50)
        assert status == 200 and b"toniebox-esp32-eu" in body and b"https://tc.local\x00" in body
        assert hashlib.sha256(body[:-64]).hexdigest().encode() == body[-64:]
        # the box restarted into the original firmware, which runs its update check
        original = cfw.box(mac, build=None, user_agent=ESP32_ORIGINAL_AGENT)
        assert original.request("GET", "/v1/time")[0] == 200
        ota(original, ESP32_ORIGINAL_BUILD)
        assert setting_value("cfw.update.target", entry["id"]) == ""
    finally:
        api("POST", f"/api/cfw/deliver?overlay={mac}", {"build": 0})
        reset_setting("cfw.update.mode", mac)
        reset_setting("cfw.update.channel", mac)
        esp.close()
        if original is not None:
            original.close()


def library_entry(build, platform="cc3200"):
    status, data = api_json("GET", "/api/cfw/firmware")
    assert status == 200
    return next(entry for entry in data["images"] if entry["build"] == build and entry["platform"] == platform)


def test_package_brings_its_images_and_page():
    """a release package brings an image per platform and the setup page; the library tells when the
    page differs from the one of the older image"""
    assert cfw.page_version(b"<html>x</html") == 913657113  # as the firmware computes it
    page1 = b"<html>page one</html>"
    page2 = b'<html><head><meta name="cfw-page-version" content="CFW_9.9.9"></head>page two</html>'
    readme = b"# Release\n"
    first, second, third = BUILD + 300, BUILD + 400, BUILD + 500
    packages = [
        # built from one commit, both images carry the same build number
        # the SD bootloader, its preloader and the card tree travel with the package but are no images
        {"cc3200/ng-cfw.bin": cfw.slot_image(first), "cc3200/ngbootloader.bin": bytes(range(256)) * 64,
         "cc3200/flash/sys/mcuimg.bin": bytes(range(256)) * 32, "cc3200/card/revvox/boot/ng-cfw1.bin": cfw.slot_image(first),
         "cc3200/card/revvox/boot/ngbootloader.bin": bytes(range(256)) * 64, "cc3200/card/cfw/setup.htm": b"<html>card copy</html>",
         "esp32/toniebox-cfw-esp32.bin": cfw.esp32_image(first), "setup.htm": page1, "README.md": readme},
        {"cc3200/ng-cfw.bin": cfw.slot_image(second), "setup.htm": page1},
        {"cc3200/ng-cfw.bin": cfw.slot_image(third), "setup.htm": page2},
    ]
    builds = [(first, "cc3200"), (first, "esp32"), (second, "cc3200"), (third, "cc3200")]
    try:
        package = cfw.release_package(packages[0])
        status, result = upload(package, "beta")
        assert status == 200 and sorted((i["build"], i["platform"]) for i in result["images"]) == [(first, "cc3200"), (first, "esp32")]
        assert result["message"] == "OK", result["message"]
        for platform, version in (("cc3200", "CFW_0.2.0"), ("esp32", "CFW_0.3.0")):
            entry = library_entry(first, platform)
            # a page without its own version gets the one of the image it came with
            assert entry["page"] == cfw.page_version(page1) and entry["pageNew"] and entry["pageLabel"] == version
        assert upload(cfw.release_package(packages[1]), "beta")[0] == 200
        assert library_entry(second)["page"] == cfw.page_version(page1) and not library_entry(second)["pageNew"]
        assert upload(cfw.release_package(packages[2]), "beta")[0] == 200
        assert library_entry(third)["page"] == cfw.page_version(page2) and library_entry(third)["pageNew"]
        assert library_entry(third)["pageLabel"] == "CFW_9.9.9"
    finally:
        for build, platform in builds:
            api("POST", "/api/cfw/firmware/delete", {"build": build, "platform": platform})


def test_package_with_a_card_tree_is_kept_for_the_browser():
    """kept for the installation in the browser, beside the CC3200 image only; a package without a card tree
    is not kept"""
    build = BUILD + 600
    package = cfw.release_package({"cc3200/ng-cfw.bin": cfw.slot_image(build), "cc3200/card/revvox/boot/ng-cfw1.bin": cfw.slot_image(build),
                                   "esp32/toniebox-cfw-esp32.bin": cfw.esp32_image(build)})
    try:
        assert upload(package, "beta")[0] == 200
        assert upload(cfw.release_package({"cc3200/ng-cfw.bin": cfw.slot_image(build + 1)}), "beta")[0] == 200
        assert library_entry(build, "cc3200")["package"] and not library_entry(build, "esp32")["package"]
        status, body = api("GET", f"/api/cfw/firmware/package?build={build}", decode=False)
        assert status == 200 and body == package
        assert not library_entry(build + 1)["package"]
        assert api("GET", f"/api/cfw/firmware/package?build={build + 1}")[0] == 404
    finally:
        for image_build, platform in ((build, "cc3200"), (build, "esp32"), (build + 1, "cc3200")):
            api("POST", "/api/cfw/firmware/delete", {"build": image_build, "platform": platform})


def test_item_7_serves_the_page_of_the_running_firmware():
    """the page of the box's firmware; the box's own value is remembered"""
    page = b'<html><head><meta name="cfw-page-version" content="CFW_9.9.9"></head>page two</html>'
    build = BUILD + 500
    assert upload(cfw.release_package({"cc3200/ng-cfw.bin": cfw.slot_image(build), "setup.htm": page}), "beta")[0] == 200
    runner = cfw.box("deadbeefc031", build=build)
    try:
        assert runner.request("GET", "/v1/time")[0] == 200
        status, _, body = runner.request("GET", f"/v1/ota/7?cv={cfw.page_version(b'<html>page one</html>')}")
        assert status == 200 and body == page
        # the box installs it without a restart: from now on it counts as having it, not only from its next start
        assert box_entry(runner)["pageVersion"] == cfw.page_version(page)
        assert runner.request("GET", f"/v1/ota/7?cv={cfw.page_version(page)}")[0] == 304
        assert box_entry(runner)["pageVersion"] == cfw.page_version(page)
    finally:
        runner.close()
        api("POST", "/api/cfw/firmware/delete", {"build": build, "platform": "cc3200"})


def test_page_alone_for_one_image():
    """the image uploaded alone again keeps its page; a page for an image not in the library is refused"""
    page = b'<!DOCTYPE html><html><head><meta name="cfw-page-version" content="CFW_9.9.10"></head></html>'
    build = BUILD + 400
    assert upload(cfw.slot_image(build), "beta")[0] == 200
    try:
        status, result = upload_query(page, f"build={build}&platform=cc3200")
        assert status == 200 and result["page"]["label"] == "CFW_9.9.10"
        assert library_entry(build)["page"] == cfw.page_version(page) and library_entry(build)["pageNew"]
        assert upload(cfw.slot_image(build), "beta")[0] == 200
        assert library_entry(build)["page"] == cfw.page_version(page) and library_entry(build)["pageLabel"] == "CFW_9.9.10"
        assert upload_query(page, "build=1&platform=cc3200")[0] == 400
    finally:
        api("POST", "/api/cfw/firmware/delete", {"build": build, "platform": "cc3200"})


def test_default_page():
    """a page alone without a build is the page of the images without one, kept in the firmware directory (a
    volume of the Docker image), not served as a static file"""
    page = b"<html>default</html>"
    path = Path(SANDBOX) / "data" / "firmware" / "cfw" / "default.htm"
    try:
        status, result = upload_query(page, "")
        assert status == 200 and result["page"]["label"].startswith("#")
        assert api_json("GET", "/api/cfw/firmware")[1]["defaultPage"]["page"] == cfw.page_version(page)
        assert path.read_bytes() == page
        assert not (Path(SANDBOX) / "data" / "www" / "cfw" / "setup.htm").exists()
    finally:
        path.unlink(missing_ok=True)


def test_compressed_package_is_refused():
    """a package packed again with compression is refused with a reason"""
    package = cfw.release_package({"cc3200/ng-cfw.bin": cfw.slot_image(BUILD + 400), "setup.htm": b"<html>page one</html>"}, compressed=True)
    status, result = upload(package, "beta")
    assert status == 400 and "compressed" in result["message"]


def test_setup_page_needs_a_firmware():
    """the page has its own version and names the firmware it needs at
    least (cfw-page-requires); item 7 does not serve it to a box whose firmware is older"""
    def page(version, needs):
        return f'<html><head><meta name="cfw-page-version" content="{version}"><meta name="cfw-page-requires" content="{needs}"></head></html>'.encode()

    fits, too_new = page("1.0", "CFW_0.1.6"), page("2.0", "CFW_9.9.9")
    first, second = BUILD + 900, BUILD + 1000
    mac = "deadbeefc033"
    runner = None
    try:
        for build, p in ((first, fits), (second, too_new)):
            assert upload(cfw.release_package({"cc3200/ng-cfw.bin": cfw.slot_image(build), "setup.htm": p}), "alpha")[0] == 200
        assert library_entry(first)["pageLabel"] == "1.0" and library_entry(first)["pageRequires"] == "CFW_0.1.6"
        assert library_entry(second)["pageLabel"] == "2.0" and library_entry(second)["pageRequires"] == "CFW_9.9.9"

        runner = cfw.box(mac, build=first)
        assert runner.request("GET", "/v1/time")[0] == 200
        status, _, body = runner.request("GET", "/v1/ota/7?cv=0")
        assert status == 200 and body == fits
        runner.close()
        # the image's own firmware (CFW_0.2.0) is older than the page asks for: the box keeps its page
        runner = cfw.box(mac, build=second)
        assert runner.request("GET", f"/v1/ota/7?cv={cfw.page_version(fits)}")[0] == 304
    finally:
        if runner is not None:
            runner.close()
        for build in (first, second):
            api("POST", "/api/cfw/firmware/delete", {"build": build, "platform": "cc3200"})


def test_answers_are_those_of_the_api_description(box, box_id, start):
    send_hello(box, start)
    box.rtnl(cfw.record(cfw.FUNC_STATUS, struct.pack("<9I", 2, 0, 0, 0, 3, 0, 5 | (15 << 8), 0, 0), **start.next()))
    wait_until(lambda: "status" in api_json("GET", f"/api/cfw/status?overlay={box_id}")[1])
    build = BUILD + 1100
    assert upload(cfw.slot_image(build), "alpha")[0] == 200
    assert api("POST", "/api/cfw/tag?ruid=2122232425262728", {"kind": "event", "event": {"actions": [{"action": 1, "mode": 0, "value": 0}]}})[0] == 200
    try:
        for path in ("boxes", f"status?overlay={box_id}", "tags", "tag?ruid=2122232425262728", f"tag?ruid={FIGURE_RUID}", "resume", "boxHost", "firmware"):
            status, answer = api_json("GET", "/api/cfw/" + path)
            assert status == 200
            answers = SPEC["paths"]["/api/cfw/" + path.split("?")[0]]["get"]["responses"]
            assert problems(answer, answers["200"]["content"]["text/json"]["schema"], path) == []
    finally:
        api("POST", "/api/cfw/tag?ruid=2122232425262728", {"kind": "none"})
        api("POST", "/api/cfw/firmware/delete", {"build": build, "platform": "cc3200"})
