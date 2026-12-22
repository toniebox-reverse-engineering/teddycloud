#!/usr/bin/env python3
"""
/api/openapi.json serves the OpenAPI document of the /api routes, the same document as
docs/api/openapi.json in the repository (the ask: the spec is served as /api/openapi.json).

Run via: make test_py TESTS=openapi_spec
"""

import http.client
import json
import os
import unittest

from test_hardening import BASE

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SPEC_PATH = os.path.join(REPO_ROOT, "docs", "api", "openapi.json")


def get(path):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, resp.getheader("Content-Type", ""), body
    finally:
        conn.close()


class OpenApiSpec(unittest.TestCase):
    def test_served_document_is_the_repository_spec(self):
        with open(SPEC_PATH, "rb") as f:
            expected = f.read()
        status, content_type, body = get("/api/openapi.json")
        self.assertEqual(status, 200)
        self.assertTrue(content_type.startswith("application/json"), content_type)
        self.assertEqual(json.loads(body), json.loads(expected))

    def test_describes_core_api_operations(self):
        # spot check of operations from the server route table, not the full set
        status, _, body = get("/api/openapi.json")
        self.assertEqual(status, 200)
        operations = {
            (method.upper(), path)
            for path, item in json.loads(body)["paths"].items()
            for method in item
            if method in ("get", "post")
        }
        self.assertIn(("GET", "/api/stats"), operations)
        self.assertIn(("POST", "/api/toniesCustomJsonUpsert"), operations)
        self.assertIn(("GET", "/api/triggerExit"), operations)


if __name__ == "__main__":
    unittest.main()
