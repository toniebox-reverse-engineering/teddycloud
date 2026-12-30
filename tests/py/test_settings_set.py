#!/usr/bin/env python3
"""
POST /api/settings/set answers with its result ("OK", or an error status with the reason). The response was sent with
Content-Length 0, so clients always received an empty body, and an unknown setting was reported as
success. Clients could not tell success from failure.

Run via: make test_py TESTS=settings_set
"""

import http.client
import unittest

from test_hardening import BASE, Base, request


def post(path, body):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
    try:
        conn.request("POST", path, body=body, headers={"Content-Type": "text/plain"})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


class SettingsSet(Base):
    def test_ok_is_in_the_body(self):
        self.assertEqual(post("/api/settings/set/toniebox.max_vol_spk", b"2"), (200, b"OK"))

    def test_unknown_setting(self):
        self.assertEqual(post("/api/settings/set/does.not.exist", b"1"), (404, b"unknown setting"))

    def test_refused_value_keeps_the_old_one(self):
        self.assertEqual(post("/api/settings/set/toniebox.max_vol_spk", b"2"), (200, b"OK"))
        for value in (b"7", b""):
            self.assertEqual(post("/api/settings/set/toniebox.max_vol_spk", value), (400, b"invalid value"))
        self.assertEqual(request("GET", "/api/settings/get/toniebox.max_vol_spk")[1], "2")

    def test_text_can_be_emptied(self):
        name = request("GET", "/api/settings/get/hass.name")[1]
        try:
            self.assertEqual(post("/api/settings/set/hass.name", b""), (200, b"OK"))
            self.assertEqual(request("GET", "/api/settings/get/hass.name")[1], "")
        finally:
            post("/api/settings/set/hass.name", name.encode())

    def test_reset_does_not_spoil_the_next_request_on_the_connection(self):
        conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
        try:
            # the web UI sends the value along
            conn.request("POST", "/api/settings/reset/toniebox.max_vol_spk", body=b"2")
            self.assertEqual(conn.getresponse().read(), b"OK")
            conn.request("GET", "/api/settings/get/toniebox.max_vol_spk")
            self.assertEqual(conn.getresponse().status, 200)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
