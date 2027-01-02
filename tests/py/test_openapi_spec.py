#!/usr/bin/env python3
"""
contrib/data/www/api/openapi.json, served at /api/openapi.json, describes the /api routes. Its routes are those
of the server, and the GET routes that change nothing answer as it says.

Run via: make test_py TESTS=openapi_spec
"""

import http.client
import json
import os
import re
import unittest
from pathlib import Path

from test_hardening import BASE, REPO

SPEC_PATH = REPO / "contrib" / "data" / "www" / "api" / "openapi.json"
SPEC = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
SANDBOX = os.environ.get("TC_SANDBOX")
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "number": (int, float), "null": type(None)}
RUID = "0a0b0c30500304e0"

# request, path in the spec (if it is another one), status
GET_ROUTES = [
    ("/api/auth/status", None, 200),
    ("/api/auth/users/get", None, 200),
    ("/api/plugins/get", None, 200),
    ("/api/fileIndex", None, 200),
    ("/api/fileIndexV2", None, 200),
    ("/api/fileIndexV2?path=" + RUID[:8].upper(), None, 200),
    ("/api/getFile/ca.der", None, 200),
    ("/api/getFile/c2.der", None, 200),
    ("/api/esp32/patchFirmware?filename=none", None, 404),
    ("/api/toniesJson", None, 200),
    ("/api/toniePicture?url=http://127.0.0.1/none.png", None, 404),
    ("/api/toniesJsonSearch?searchModel=openapi", None, 200),
    ("/api/toniesCustomJson", None, 200),
    ("/api/tonieboxesJson", None, 200),
    ("/api/tonieboxesCustomJson", None, 200),
    ("/api/getBoxes", None, 200),
    ("/api/getTagIndex", None, 200),
    ("/api/getTagInfo?ruid=" + RUID, None, 200),
    ("/api/getTagInfo?ruid=ffffffffffffffff", None, 404),
    ("/api/settings/getIndex", None, 200),
    ("/api/settings/get/core.server.http_port", "/api/settings/get/{name}", 200),
    ("/api/settings/get/core.none", "/api/settings/get/{name}", 404),
    ("/api/jsonStore/openapi", "/api/jsonStore/{name}", 404),
    ("/api/stats", None, 200),
    ("/api/cacheStats", None, 200),
    ("/api/cfw/boxes", None, 404),  # off by default
]


def get(path):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.getheader("Content-Type", "").split(";")[0], resp.read()
    finally:
        conn.close()


def resolve(node):
    while "$ref" in node:
        target = SPEC
        for key in node["$ref"][2:].split("/"):
            target = target[key]
        node = target
    return node


def problems(value, schema, at="body"):
    """The types and required fields that do not fit, no full JSON schema check."""
    schema = resolve(schema)
    kind = schema.get("type")
    if isinstance(kind, list):  # one of several, e.g. an object or null
        kind = next((name for name in kind if isinstance(value, TYPES[name])), kind[0])
    if kind and (not isinstance(value, TYPES[kind]) or (isinstance(value, bool) and kind != "boolean")):
        return [f"{at} is no {kind}: {value!r}"]
    found = []
    if isinstance(value, dict):
        found += [f"{at}.{name} is missing" for name in schema.get("required", []) if name not in value]
        for name, sub in schema.get("properties", {}).items():
            if name in value:
                found += problems(value[name], sub, f"{at}.{name}")
    elif isinstance(value, list) and "items" in schema:
        for item in value:
            found += problems(item, schema["items"], f"{at}[]")
    return found


class OpenApiSpec(unittest.TestCase):
    maxDiff = None

    def test_served(self):
        status, content_type, body = get("/api/openapi.json")
        self.assertEqual((status, content_type), (200, "application/json"))
        self.assertEqual(json.loads(body), SPEC)

    def test_routes_are_those_of_the_server(self):
        table = (REPO / "src" / "server.c").read_text(encoding="utf-8").split("request_type_t request_paths[] = {")[1].split("}};")[0]
        server = set(re.findall(r'\{REQ_(\w+), "(/api/[^"]*)"', table))
        self.assertIn(("GET", "/api/stats"), server)
        # one route for all triggers, the handler compares the rest of the path
        server.remove(("GET", "/api/trigger"))
        handlers = (REPO / "src" / "handler_api.c").read_text(encoding="utf-8")
        server |= {("GET", "/api/" + name) for name in re.findall(r'strcmp\(item, "(trigger\w+)"\)', handlers)}
        # routes that end with a slash take a name
        server = {(method, path + "{name}" if path.endswith("/") else path) for method, path in server}

        spec = {(method.upper(), path) for path, item in SPEC["paths"].items() for method in item}
        self.assertEqual(spec, server)

    @unittest.skipUnless(SANDBOX, "needs the sandbox from tests/py/with_server.sh")
    def test_get_routes_answer_as_described(self):
        config = Path(SANDBOX) / "config"
        (config / "tonies.custom.json").write_text(json.dumps([{"model": "openapi-1", "series": "Test"}]))
        (config / "tonieboxes.json").write_text(json.dumps([{"id": "1", "name": "Box", "img_src": "", "crop": [0, 0, 1]}]))
        tag = Path(SANDBOX) / "data" / "content" / "default" / RUID[:8].upper()
        tag.mkdir(exist_ok=True)
        (tag / f"{RUID[8:].upper()}.json").write_text(json.dumps(
            {"live": False, "nocloud": False, "source": "", "skip_seconds": 0, "cache": False, "cloud_ruid": "", "cloud_auth": "",
             "cloud_override": False, "tonie_model": "openapi-1", "hide": False, "claimed": False, "_version": 5}))
        self.assertEqual(get("/api/toniesJsonReload")[0], 200)

        for request, path, expected in GET_ROUTES:
            with self.subTest(request=request):
                status, content_type, body = get(request)
                self.assertEqual(status, expected)
                responses = SPEC["paths"][path or request.split("?")[0]]["get"]["responses"]
                self.assertIn(str(status), responses)
                content = resolve(responses[str(status)])["content"]
                self.assertIn(content_type, content)
                schema = content[content_type]["schema"]
                if resolve(schema).get("type") in ("object", "array"):
                    value = json.loads(body)
                    self.assertTrue(value or request.split("?")[0] in ("/api/plugins/get", "/api/toniesJson", "/api/tonieboxesCustomJson"), "empty")
                    self.assertEqual(problems(value, schema), [])


if __name__ == "__main__":
    unittest.main()
