#!/usr/bin/env python3
"""
/api/plugins/get answers with an empty list when there is no plugins folder. It dropped the
connection without a response, a proxy in front of it made a 502 of that (#538).

Run via: make test_py TESTS=plugins_get
"""

import http.client
import json
import os
import shutil
import unittest
from pathlib import Path

from test_hardening import BASE, Base

SANDBOX = os.environ.get("TC_SANDBOX")


def plugins():
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
    try:
        conn.request("GET", "/api/plugins/get")
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read())
    finally:
        conn.close()


@unittest.skipUnless(SANDBOX, "needs the sandbox from tests/py/with_server.sh")
class PluginsGet(Base):
    def test_folder_missing_empty_and_filled(self):
        folder = Path(SANDBOX) / "data" / "www" / "plugins"
        shutil.rmtree(folder, ignore_errors=True)
        self.assertEqual(plugins(), (200, []))
        folder.mkdir()
        self.assertEqual(plugins(), (200, []))
        (folder / "one").mkdir()
        (folder / "a file").write_text("no plugin")
        self.assertEqual(plugins(), (200, ["one"]))


if __name__ == "__main__":
    unittest.main()
