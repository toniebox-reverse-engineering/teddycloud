"""
With tonie_json.cache_images on, a picture on this server stays what it is. It was replaced by a /cache/ URL
that could never be downloaded, so the picture was gone (#283).

    make test_py TESTS=cache_local_pictures
"""

import http.client
import json
import os
import time
from urllib.parse import quote, urlparse

import pytest

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
LOCAL = "/custom_img/Alben, Sampler & Singles/Cover.jpg"

pytestmark = pytest.mark.skipif(not os.environ.get("TC_SANDBOX"), reason="needs the sandbox from tests/py/with_server.sh")


def request(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
    try:
        conn.request(method, path, body, headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read().decode(errors="replace")
    finally:
        conn.close()


def picture_of(model):
    """The picture the web UI shows for a custom tonie."""
    tonies = json.loads(request("GET", f"/api/toniesJsonSearch?searchModel={quote(model)}")[1])
    return next((t["picture"] for t in tonies if t["model"] == model), None)


def test_local_picture_is_not_cached():
    assert request("POST", "/api/settings/set/tonie_json.cache_images", "true")[0] == 200
    entries = [{"model": f"cache-{name}", "series": "Cache", "episodes": name, "title": name, "audio_id": [str(number)],
                "hash": [f"{number:040x}"], "tracks": [], "pic": pic}
               for number, (name, pic) in enumerate((("local", LOCAL), ("web", "http://127.0.0.1:1/cover.jpg")), 1234)]
    status, text = request("POST", "/api/toniesCustomJsonUpsert", json.dumps(entries), {"Content-Type": "application/json"})
    assert status == 200, text

    deadline = time.monotonic() + 10
    while picture_of("cache-web") is None and time.monotonic() < deadline:
        time.sleep(0.2)
    assert picture_of("cache-local") == LOCAL
    assert "/cache/" in picture_of("cache-web")
