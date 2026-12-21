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
from urllib.parse import urlparse

import pytest

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
USER, PASSWORD = "pictures-test", "pictures-test-password"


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


def test_custom_picture_through_the_cache_needs_no_login(user):
    """MQTT names a custom tonie's picture by its cache name, which is served without a login, while
    the picture under /custom_img/ still needs one"""
    www = request("GET", "/api/settings/get/internal.wwwdirfull", headers=user)[2].decode().strip()
    os.makedirs(os.path.join(www, "custom_img"), exist_ok=True)
    picture = b"\x89PNG\r\n\x1a\n" + os.urandom(64)
    with open(os.path.join(www, "custom_img", "ha_test.png"), "wb") as f:
        f.write(picture)
    assert request("POST", "/api/settings/set/tonie_json.cache_images", "true", user)[0] == 200
    try:
        entry = {"model": "HA_TEST", "series": "HA", "audio_id": [998877], "hash": ["%040x" % 998877],
                 "title": "HA", "tracks": ["one"], "pic": "/custom_img/ha_test.png"}
        assert request("POST", "/api/toniesCustomJsonUpsert", [entry], user)[0] == 200
        assert request("GET", "/api/toniesJsonReload", headers=user)[0] == 200
        cached = "/cache/%s.png" % hashlib.sha256(b"/custom_img/ha_test.png").hexdigest().upper()

        status, headers, payload = request("GET", cached)

        assert status == 200 and payload == picture, (status, headers)
        assert request("GET", "/custom_img/ha_test.png")[0] == 401
    finally:
        request("POST", "/api/settings/set/tonie_json.cache_images", "false", user)
