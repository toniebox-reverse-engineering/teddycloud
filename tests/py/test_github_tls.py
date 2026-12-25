"""
The requests to GitHub trust only the CA bundle of the system: a certificate of another CA or for another
host is refused, also after a redirect. A second server under test gets a bundle with a CA of this test, and
a preloaded library (tests/sim/local_github.c) leads its connections to a local HTTPS server.

    make test_py TESTS=github_tls
"""

import http.client
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = os.environ.get("TC_TEMPLATE")
API_HOST = "api.github.com"

pytestmark = pytest.mark.skipif(not TEMPLATE, reason="needs the template from tests/py/with_server.sh")


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def make_ca(path):
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={path.name}",
            "-keyout", path.with_suffix(".key"), "-out", path.with_suffix(".pem"))
    return path


def server_context(ca, host):
    base = ca.with_name(f"{ca.name}-{host}")
    key, csr, cert, ext = (base.with_name(base.name + suffix) for suffix in (".key", ".csr", ".crt", ".ext"))
    ext.write_text(f"subjectAltName=DNS:{host}\n")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={host}", "-keyout", key, "-out", csr)
    openssl("x509", "-req", "-in", csr, "-CA", ca.with_suffix(".pem"), "-CAkey", ca.with_suffix(".key"), "-CAcreateserial",
            "-days", "2", "-extfile", ext, "-out", cert)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


class LocalGithub(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.context = None
        self.redirect = None
        self.hosts = []
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def get_request(self):
        conn, address = super().get_request()
        conn.settimeout(10)
        return self.context.wrap_socket(conn, server_side=True), address


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.hosts.append(self.headers["Host"].split(":")[0])
        self.send_response(302 if self.server.redirect else 200)
        if self.server.redirect:
            self.send_header("Location", self.server.redirect)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"[]")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def contexts(tmp_path_factory):
    directory = tmp_path_factory.mktemp("github_ca")
    trusted, other = make_ca(directory / "trusted"), make_ca(directory / "other")
    return {
        "bundle": trusted.with_suffix(".pem"),
        "good": server_context(trusted, API_HOST),
        "other_host": server_context(trusted, "example.com"),
        "other_ca": server_context(other, API_HOST),
    }


@pytest.fixture(scope="module")
def github():
    server = LocalGithub()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def update(contexts, github, tmp_path_factory):
    """asks the server under test to read the releases: (status, message)"""
    directory = tmp_path_factory.mktemp("github_server")
    library = directory / "local_github.so"
    subprocess.run(["cc", "-shared", "-fPIC", "-o", library, REPO / "tests" / "sim" / "local_github.c", "-ldl"], check=True)
    base = directory / "base"
    shutil.copytree(TEMPLATE, base, symlinks=True)
    port = free_port()
    settings = {
        "core.tonies_json_auto_update": "false", "core.allowPrivateFetch": "true",
        "core.server.http_port": port, "core.server.https_web_port": free_port(), "core.server.https_api_port": free_port(),
        "cfw.enabled": "true", "cfw.firmware.github_repo": "owner/name",
    }
    env = {**os.environ, "LD_PRELOAD": str(library), "LOCAL_GITHUB_PORT": str(github.server_address[1]), "SSL_CERT_FILE": str(contexts["bundle"]),
           "ASAN_OPTIONS": os.environ.get("ASAN_OPTIONS", "") + ":verify_asan_link_order=0"}
    with open(directory / "server.log", "w") as log:
        server = subprocess.Popen([REPO / "bin" / "teddycloud", "--base_path", base, "--config-set", ",".join(f"{k}={v}" for k, v in settings.items())],
                                  cwd=base, env=env, stdout=log, stderr=log)

    def request():
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            conn.request("POST", "/api/cfw/firmware/github")
            response = conn.getresponse()
            return response.status, json.loads(response.read())["message"]
        finally:
            conn.close()

    try:
        deadline = time.time() + 60
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                assert server.poll() is None and time.time() < deadline, (directory / "server.log").read_text()[-3000:]
                time.sleep(0.2)
        yield request
    finally:
        server.terminate()
        server.wait(30)


@pytest.fixture(autouse=True)
def reset(contexts, github):
    github.context, github.redirect = contexts["good"], None
    github.hosts.clear()


def test_trusted_certificate_is_accepted(update, github):
    status, message = update()
    assert status == 200, message
    assert github.hosts == [API_HOST]


@pytest.mark.parametrize("certificate", ["other_host", "other_ca"])
def test_wrong_certificate_is_refused(update, github, contexts, certificate):
    github.context = contexts[certificate]
    status, message = update()
    assert status == 502 and "GitHub request failed" in message
    assert github.hosts == []


def test_wrong_certificate_is_refused_after_a_redirect(update, github):
    github.redirect = "https://example.com/file"
    assert update()[0] == 502
    assert github.hosts == [API_HOST]


def test_every_request_follows_five_redirects(update, github):
    github.redirect = f"https://{API_HOST}/again?" + "x" * 1000
    for _ in range(2):
        github.hosts.clear()
        assert update()[0] == 502
        assert len(github.hosts) == 6
