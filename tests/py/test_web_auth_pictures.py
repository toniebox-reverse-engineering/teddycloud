#!/usr/bin/env python3
"""
With the web login on, Home Assistant still fetches the pictures that MQTT names for the content
of a box (image.toniebox_content_picture), and it has no session: the cache of the tonie pictures
and the pictures for unknown, custom and empty content are served without a login, for GET only.

Run via: make test_py TESTS=web_auth_pictures
"""

import hashlib
import http.client
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import rtnl  # noqa: E402
from sim.box import Box  # noqa: E402
from test_mqtt_commands import Broker, wait_until  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))
USER, PASSWORD = "pictures-test", "pictures-test-password"
MAC = "deadbeef0628"
AUDIO_ID = 998877


def request(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=10)
    h = dict(headers or {})
    data = None
    if body is not None:
        data = body if isinstance(body, (bytes, str)) else json.dumps(body)
        h.setdefault("Content-Type", "application/json")
    conn.request(method, path, data, h)
    resp = conn.getresponse()
    payload = resp.read()
    out = (resp.status, {k.lower(): v for k, v in resp.getheaders()}, payload)
    conn.close()
    return out


def login():
    status, _, payload = request("POST", "/api/auth/login", {"username": USER, "password": PASSWORD})
    assert status == 200, status
    return {"Authorization": f"Bearer {json.loads(payload)['token']}"}


@pytest.fixture(scope="module")
def user():
    status, _, _ = request("POST", "/api/auth/users/create", {"username": USER, "password": PASSWORD})
    assert status == 200, status
    auth = login()
    assert request("POST", "/api/settings/set/frontend.web_auth_enabled", "true", auth)[0] == 200
    yield auth
    request("POST", "/api/settings/set/frontend.web_auth_enabled", "false", login())
    request("POST", "/api/auth/users/delete", {"username": USER}, login())


def test_pictures_for_home_assistant_need_no_login(user):
    """the cache and the fallback pictures pass without a session; the sandbox has no web files, so a
    picture that passes is not found rather than refused; the cache statistics, a POST and the
    custom pictures still need a login"""
    assert request("GET", "/api/settings/getIndex")[0] == 401
    assert request("GET", "/cache/" + "0" * 64 + ".png")[0] == 404
    for picture in ("/img_custom.png", "/img_unknown.png", "/img_empty.png"):
        assert request("GET", picture)[0] == 404, picture
    assert request("GET", "/cache/stats.html")[0] == 401
    assert request("POST", "/cache/0000.png", {})[0] == 401
    assert request("GET", "/custom_img/x.png")[0] == 401


@pytest.fixture
def custom_picture(user):
    """a custom tonie with a picture of its own, with the image cache on: (cache name, picture)"""
    www = request("GET", "/api/settings/get/internal.wwwdirfull", headers=user)[2].decode().strip()
    os.makedirs(os.path.join(www, "custom_img"), exist_ok=True)
    picture = b"\x89PNG\r\n\x1a\n" + os.urandom(64)
    with open(os.path.join(www, "custom_img", "ha_test.png"), "wb") as f:
        f.write(picture)
    assert request("POST", "/api/settings/set/tonie_json.cache_images", "true", user)[0] == 200
    entry = {"model": "HA_TEST", "series": "HA", "audio_id": [AUDIO_ID], "hash": ["%040x" % AUDIO_ID],
             "title": "HA", "tracks": ["one"], "pic": "/custom_img/ha_test.png"}
    assert request("POST", "/api/toniesCustomJsonUpsert", [entry], user)[0] == 200
    assert request("GET", "/api/toniesJsonReload", headers=user)[0] == 200
    yield "/cache/%s.png" % hashlib.sha256(b"/custom_img/ha_test.png").hexdigest().upper(), picture
    request("POST", "/api/settings/set/tonie_json.cache_images", "false", user)


def test_custom_picture_through_the_cache_needs_no_login(custom_picture):
    """a custom tonie's picture is served by its cache name without a login, while the picture under
    /custom_img/ still needs one"""
    cached, picture = custom_picture

    status, headers, payload = request("GET", cached)

    assert status == 200 and payload == picture, (status, headers)
    assert request("GET", "/custom_img/ha_test.png")[0] == 401


@pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")
def test_mqtt_names_a_custom_picture_by_its_cache_name(custom_picture, user):
    """the web UI keeps the path of the picture, see test_cache_local_pictures.py"""
    def setting(name, value):
        assert request("POST", f"/api/settings/set/{name}", value, user)[2].strip() == b"OK", name

    def pictures():
        return [p for topic, sent in list(broker.published.items()) if MAC in topic and topic.endswith("/ContentPicture") for p in sent]

    broker = Broker()
    box = Box(MAC, SANDBOX, BASE.hostname, HTTPS_API_PORT)
    try:
        for name, value in (("hostname", "127.0.0.1"), ("port", str(broker.port)), ("qosLevel", "0"), ("enabled", "true")):
            setting(f"mqtt.{name}", value)
        assert broker.subscribed.wait(30), "teddyCloud did not connect to the test broker"
        box.rtnl(rtnl.frame(rtnl.volume_changed(3, -20)), rtnl.frame(rtnl.audio_id(AUDIO_ID, sequence=2)))
        assert wait_until(pictures, 30), "no picture was sent"
        url = urlparse(pictures()[-1])
        assert url.path == custom_picture[0]
        assert request("GET", url.path)[2] == custom_picture[1]
    finally:
        setting("mqtt.enabled", "false")
        broker.close()
        box.close()
