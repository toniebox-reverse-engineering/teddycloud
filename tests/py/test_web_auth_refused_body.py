#!/usr/bin/env python3
"""
With the web login on, a request without a session that carries a body is refused with 401 before
its body is read. The body must not be taken for the start of the next request on the same
connection: the browser sends the login there next, which then failed with 404.

Run via: make test_py TESTS=web_auth_refused_body
"""

import http.client
import json
import os
from urllib.parse import urlparse

import pytest

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
USER, PASSWORD = "refused-body-test", "refused-body-test-password"


def request(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=10)
    conn.request(method, path, body, headers or {})
    resp = conn.getresponse()
    out = resp.status, resp.read()
    conn.close()
    return out


def login():
    status, payload = request("POST", "/api/auth/login", json.dumps({"username": USER, "password": PASSWORD}),
                              {"Content-Type": "application/json"})
    assert status == 200, status
    return {"Authorization": f"Bearer {json.loads(payload)['token']}"}


@pytest.fixture(scope="module")
def web_login():
    status, _ = request("POST", "/api/auth/users/create", json.dumps({"username": USER, "password": PASSWORD}),
                        {"Content-Type": "application/json"})
    assert status == 200, status
    assert request("POST", "/api/settings/set/frontend.web_auth_enabled", "true", login())[0] == 200
    yield
    request("POST", "/api/settings/set/frontend.web_auth_enabled", "false", login())
    request("POST", "/api/auth/users/delete", json.dumps({"username": USER}),
            {**login(), "Content-Type": "application/json"})


def test_refused_request_does_not_spoil_the_next_on_the_connection(web_login):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=10)
    try:
        conn.request("POST", "/api/settings/set/core.allowOrigin", "true")
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 401

        conn.request("GET", "/api/auth/status")
        resp = conn.getresponse()
        resp.read()

        assert resp.status == 200
    finally:
        conn.close()
