"""
The test options of the command line: --cloud-test crashed (#231), --hash was sent as text instead
of the bytes it stands for, and --encode-test was only known as --encode_test.

    make test_py TESTS=cli_tests
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from sim.upstream import FakeCloud  # noqa: E402

SANDBOX = os.environ.get("TC_SANDBOX")
TOKEN = "00112233445566778899aabbccddeeff" * 2

pytestmark = pytest.mark.skipif(not SANDBOX, reason="needs the sandbox from tests/py/with_server.sh")


@pytest.fixture(scope="module")
def cloud():
    c = FakeCloud(SANDBOX)
    yield c
    c.close()


def run(cloud, *args):
    cloud.requests.clear()
    settings = f"core.tonies_json_auto_update=false,cloud.remote_hostname=localhost,cloud.remote_port={cloud.port}"
    return subprocess.run([ROOT / "bin" / "teddycloud", "--base_path", SANDBOX, "--config-set", settings, *args],
                          capture_output=True, text=True, errors="replace", timeout=60)


def requested(cloud):
    return [(method, path, headers.get("Authorization")) for method, path, headers, _ in cloud.requests]


def test_cloud_test_asks_the_cloud(cloud):
    result = run(cloud, "--cloud-test", "/v1/time")
    assert requested(cloud) == [("GET", "/v1/time", None)], result.stdout[-1500:] + result.stderr[-1500:]
    assert result.returncode == 0


@pytest.mark.parametrize("option", ["--cloud-test", "--url-test"])
def test_hash_is_sent_as_the_token(cloud, option):
    target = "/v2/content/x" if option == "--cloud-test" else f"https://localhost:{cloud.port}/v2/content/x"
    result = run(cloud, option, target, "--hash", TOKEN)
    assert requested(cloud) == [("GET", "/v2/content/x", "BD " + TOKEN.upper())], result.stdout[-1500:]


@pytest.mark.parametrize("token", ["", "abc", "zz" * 32, TOKEN + "00"])
def test_hash_that_is_no_token(cloud, token):
    result = run(cloud, "--cloud-test", "/v1/time", "--hash", token)
    assert result.returncode != 0
    assert "--hash needs 64 hex digits" in result.stdout + result.stderr
    assert requested(cloud) == []


def test_encode_test_writes_a_taf(cloud, tmp_path):
    taf = tmp_path / "test.taf"
    run(cloud, "--encode-test", str(taf))
    assert taf.stat().st_size > 1024 * 1024
