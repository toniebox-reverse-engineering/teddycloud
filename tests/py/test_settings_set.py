#!/usr/bin/env python3
"""
POST /api/settings/set answers with its result ("OK", or an error status with the reason). The response was sent with
Content-Length 0, so clients always received an empty body, and an unknown setting was reported as
success. Clients could not tell success from failure.

Run via: make test_py TESTS=settings_set
"""

import http.client
import json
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


def led_option():
    """the highest value of toniebox.led and its choices"""
    options = json.loads(request("GET", "/api/settings/getIndex")[1])["options"]
    led = next(option for option in options if option["ID"] == "toniebox.led")
    return led["max"], [choice["value"] for choice in led["values"]]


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

    def test_permanent_led_levels_need_the_custom_firmware(self):
        led = "/api/settings/set/toniebox.led"
        self.assertEqual(post(led, b"5"), (400, b"invalid value"))
        self.assertEqual(led_option(), (2, [0, 1, 2]))
        post("/api/settings/set/cfw.enabled", b"true")
        try:
            self.assertEqual(led_option(), (6, [0, 1, 2, 5, 6]))
            self.assertEqual(post(led, b"5"), (200, b"OK"))
        finally:
            post(led, b"0")
            post("/api/settings/set/cfw.enabled", b"false")


if __name__ == "__main__":
    unittest.main()
