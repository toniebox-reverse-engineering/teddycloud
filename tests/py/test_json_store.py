"""
/api/jsonStore/<name> keeps JSON documents of the web UI and the plugins on the server (#383, #445).

    make test_py TESTS=json_store
"""

import http.client
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

import pytest

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")

pytestmark = pytest.mark.skipif(not SANDBOX, reason="needs the sandbox from tests/py/with_server.sh")


def request(method, name, body=None):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=30)
    try:
        conn.request(method, f"/api/jsonStore/{name}", body)
        resp = conn.getresponse()
        return resp.status, resp.read().decode()
    finally:
        conn.close()


def save(name, value):
    return request("POST", name, json.dumps(value))[0]


def load(name):
    status, text = request("GET", name)
    return json.loads(text) if status == 200 else status


def config_files():
    return {str(path.relative_to(SANDBOX)) for path in Path(SANDBOX).rglob("*") if "jsonStore" in str(path) and path.is_file()}


def test_save_replace_and_delete():
    name = "plugin.Kids-UI_2"
    assert load(name) == 404
    for value in ({"größe": "big", "list": [1, 2.5, None, True]}, [], "text", 0, False, {"long": "x" * 200_000}):
        assert save(name, value) == 200
        assert load(name) == value
    assert any(path.endswith(f"config/jsonStore/{name}.json") for path in config_files())
    assert save(name, None) == 200
    assert load(name) == 404
    assert save(name, None) == 200


def test_invalid_json_keeps_the_document():
    assert save("valid", {"a": 1}) == 200
    for body in ("{", "", "x" * (1024 * 1024 + 1)):
        try:
            assert request("POST", "valid", body)[0] == 400
        except ConnectionError:
            pass  # refused before it had the whole body
    assert load("valid") == {"a": 1}


@pytest.mark.parametrize("name", ["", ".", "..", ".hidden", "../config", "..%2Fconfig", "a/b", "a%2Fb", "a%5Cb", "%C3%A4", "a" * 65])
def test_names_that_are_not_allowed(name):
    before = config_files()
    assert request("POST", name, "{}")[0] >= 400
    assert request("GET", name)[0] >= 400
    assert config_files() == before


def test_saving_at_the_same_time():
    values = [{"writer": number, "data": str(number) * 20_000} for number in range(8)]
    with ThreadPoolExecutor(8) as pool:
        saved = pool.map(lambda value: save("busy", value), values * 3)
        loaded = pool.map(lambda _: load("busy"), range(24))
        assert set(saved) == {200}
        assert all(value == 404 or value in values for value in loaded)
    assert load("busy") in values
