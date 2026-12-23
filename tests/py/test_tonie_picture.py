#!/usr/bin/env python3
"""
/api/toniePicture sends the pictures of the tonies JSONs from this server, as the picture hosts do not let the
web UI read them. It must not fetch any other URL.

Run via: make test_py TESTS=tonie_picture
"""

import http.server
import json
import os
import threading
import unittest
from pathlib import Path
from urllib.parse import quote

from test_hardening import request

CUSTOM_JSON = Path(os.environ.get("TC_SANDBOX", ".")) / "config" / "tonies.custom.json"
PICTURE = "\N{FROG FACE} not really a picture"


class ToniePicture(unittest.TestCase):
    def setUp(self):
        self.fetched = fetched = []

        class Host(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                fetched.append(self.path)
                found = "missing" not in self.path
                self.send_response(200 if found else 404)
                self.end_headers()
                if found:
                    self.wfile.write(PICTURE.encode())

            def log_message(self, *args):
                pass

        self.host = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Host)
        threading.Thread(target=self.host.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.host.server_address[1]}"
        self.custom = CUSTOM_JSON.read_bytes() if CUSTOM_JSON.exists() else b"[]"
        self.set("core.allowPrivateFetch", "true")

    def tearDown(self):
        self.host.shutdown()
        self.host.server_close()
        CUSTOM_JSON.write_bytes(self.custom)
        self.set("tonie_json.cache_images", "false")
        self.set("core.allowPrivateFetch", "false")
        self.reload()

    def set(self, name, value):
        self.assertEqual(request("POST", f"/api/settings/set/{name}", value), (200, "OK"))

    def reload(self):
        self.assertEqual(request("GET", "/api/toniesJsonReload")[0], 200)

    def picture(self, url):
        return request("GET", "/api/toniePicture?url=" + quote(url, safe=""))

    def test_pictures_of_the_tonies_json(self):
        for cache_images in ("false", "true"):
            with self.subTest(cache_images=cache_images):
                self.fetched.clear()
                known, missing = [f"{self.base}/{name}_{cache_images}.png?v=1&w=2" for name in ("known", "missing")]
                CUSTOM_JSON.write_text(json.dumps([
                    {"no": str(i), "model": f"99-{i}", "audio_id": [], "hash": [], "title": "", "series": "Test",
                     "episodes": "", "tracks": [], "release": "0", "language": "de-de", "category": "", "pic": pic}
                    for i, pic in enumerate((known, missing))]))
                self.set("tonie_json.cache_images", cache_images)
                self.reload()

                self.assertEqual(self.picture(known), (200, PICTURE))
                self.assertEqual(self.picture(known), (200, PICTURE))
                self.assertEqual(len(self.fetched), 1, "the second one comes from the cache")
                self.assertEqual(self.picture(missing)[0], 404)

                self.fetched.clear()
                for url in (f"{self.base}/other.png", "", "/etc/passwd", "file:///etc/passwd"):
                    self.assertEqual(self.picture(url)[0], 404, url)
                self.assertEqual(request("GET", "/api/toniePicture")[0], 404)
                self.assertEqual(self.fetched, [])


if __name__ == "__main__":
    unittest.main()
