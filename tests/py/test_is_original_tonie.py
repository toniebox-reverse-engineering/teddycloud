"""
/api/getTagIndex tells original tonies from custom tags: both have a cloud auth, but that of a custom tag is
all zero (#367). Without a known auth of the tag itself the field is missing.

    make test_py TESTS=is_original_tonie
"""

import http.client
import json
import os
from pathlib import Path
from urllib.parse import urlparse

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
CONTENT = Path(os.environ.get("TC_SANDBOX", ".")) / "data" / "content" / "default"


def tag(ruid, auth, override=False):
    directory = CONTENT / ruid[:8].upper()
    directory.mkdir(exist_ok=True)
    (directory / f"{ruid[8:].upper()}.json").write_text(json.dumps(
        {"live": False, "nocloud": False, "source": "", "skip_seconds": 0, "cache": False, "cloud_ruid": ruid if auth else "",
         "cloud_auth": auth, "cloud_override": override, "tonie_model": "", "hide": False, "claimed": False, "_version": 5}))


def test_is_original_tonie():
    tag("0a0b0c20500304e0", "00" * 31 + "01")
    tag("0a0b0c21500304e0", "00" * 32)
    tag("0a0b0c22500304e0", "")
    tag("0a0b0c23500304e0", "11" * 32, override=True)  # the auth of another tonie

    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
    conn.request("GET", "/api/getTagIndex")
    tags = json.loads(conn.getresponse().read())["tags"]
    conn.close()
    found = {t["ruid"][6:8]: (t["hasCloudAuth"], t.get("isOriginalTonie")) for t in tags if t["ruid"].startswith("0a0b0c2")}
    assert found == {"20": (True, True), "21": (True, False), "22": (False, None), "23": (False, None)}
