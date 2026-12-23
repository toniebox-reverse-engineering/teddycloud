#!/usr/bin/env python3
"""
A config file that was edited by hand must not end the server. A line without a name or without a "="
crashed it, and a line with more than 255 characters was skipped.

Run via: make test_py TESTS=config_file
"""

import os
import unittest
from pathlib import Path

from test_hardening import Base, request

CONFIG = Path(os.environ["TC_SANDBOX"]) / "config"
BOX = "aabbccddeeff"


class ConfigFile(Base):
    def load(self, name, lines):
        file = CONFIG / name
        before = file.read_bytes() if file.exists() else b""
        try:
            file.write_bytes(before + lines)
            self.assertEqual(request("GET", "/api/triggerReloadConfig"), (200, "OK"))
        finally:
            self.addCleanup(file.write_bytes, before)

    def get(self, name, query=""):
        status, body = request("GET", f"/api/settings/get/{name}{query}")
        self.assertEqual(status, 200)
        return body

    def test_broken_lines_are_skipped(self):
        self.load("config.ini", b"=\n==\n=x\nmqtt.port\nno.such.setting=1\n.\n\nmqtt.port=1885\n")
        self.assertEqual(self.get("mqtt.port"), "1885")

    def test_broken_box_lines_are_skipped(self):
        broken = b"overlay.\noverlay.=1\noverlay.x\noverlay..mqtt.port=1\noverlay.%s\noverlay.%s.\noverlay.%s.mqtt.port\n"
        port = self.get("mqtt.port")
        self.load("config.overlay.ini", broken.replace(b"%s", BOX.encode()) + f"overlay.{BOX}.mqtt.port=1886\n".encode())
        self.assertEqual(self.get("mqtt.port", f"?overlay={BOX}"), "1886")
        self.assertEqual(self.get("mqtt.port"), port)

    def test_long_value(self):
        value = "=".join(["x" * 300] * 3)
        self.load("config.ini", f"mqtt.password={value}\nmqtt.port=1887\n".encode())
        self.assertEqual(self.get("mqtt.password"), value)
        self.assertEqual(self.get("mqtt.port"), "1887")

    def test_windows_line_ends_and_no_newline_at_the_end(self):
        self.load("config.ini", b"mqtt.username=me\r\nmqtt.enabled=false\r\nmqtt.port=1888")
        self.assertEqual(self.get("mqtt.username"), "me")
        self.assertEqual(self.get("mqtt.port"), "1888")

    def test_single_line_without_newline(self):
        file = CONFIG / "config.ini"
        self.addCleanup(file.write_bytes, file.read_bytes())
        file.write_bytes(b"mqtt.port=1889")
        self.assertEqual(request("GET", "/api/triggerReloadConfig"), (200, "OK"))
        self.assertEqual(self.get("mqtt.port"), "1889")


if __name__ == "__main__":
    unittest.main(verbosity=2)
