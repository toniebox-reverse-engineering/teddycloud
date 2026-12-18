#!/usr/bin/env python3
"""
Robustness regression tests: malformed input must not crash the server and
secrets must not leak. Every test checks that the server still answers
afterwards.

A crash kills the server for all following tests, so the Makefile starts a
fresh server per test class:

    make test_py TESTS=hardening

Single class against a running server:

    TEDDYCLOUD_BASE_URL=http://127.0.0.1:80 python3 tests/py/test_hardening.py Cache499
"""

import http.client
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import quote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import freshness  # noqa: E402
from sim.upstream import FakeCloud  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
REPO = Path(__file__).resolve().parents[2]
BIN = REPO / "bin" / "teddycloud"
# base directory of the server under test (with_server.sh exports the sandbox)
BASE_DIR = Path(os.environ.get("TC_SANDBOX", REPO))
BOUNDARY = "----hardening"
# Known, not yet understood: an upload built by multipart() never gets a response
# once the body reaches 64 KB (16 KB works). curl uploads 88 KB to the same
# endpoint fine, so it depends on how the body is sent. Stay below this size.
MAX_MULTIPART_BODY = 16000


def request(method, path, body=None, headers=None, timeout=10):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=timeout)
    try:
        conn.request(method, path, body, headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read().decode(errors="replace")
    finally:
        conn.close()


def multipart(parts, boundary=BOUNDARY):
    """parts: list of (filename, bytes). Returns (body, headers).
    Bodies are limited to MAX_MULTIPART_BODY, see the note there."""
    body = b""
    for name, data in parts:
        body += (
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode() + data + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    if len(body) > MAX_MULTIPART_BODY:
        raise ValueError(
            f"multipart body is {len(body)} bytes, larger uploads than {MAX_MULTIPART_BODY} bytes hang (see MAX_MULTIPART_BODY)"
        )
    return body, {"Content-Type": f"multipart/form-data; boundary={boundary}"}


class Base(unittest.TestCase):
    def setUp(self):
        self.library_files = []

    def tearDown(self):
        alive = self.server_alive()
        if alive:
            for name in self.library_files:
                request("POST", "/api/fileDelete?special=library", name)
        self.assertTrue(alive, "server is not answering after the test (crashed?)")

    @staticmethod
    def server_alive():
        for _ in range(10):
            try:
                if request("GET", "/web/", timeout=3)[0] == 200:
                    return True
            except OSError:
                pass
            time.sleep(0.3)
        return False

    def put_library(self, name, data=b"not audio\n"):
        body, headers = multipart([(name, data)])
        status, text = request("POST", "/api/fileUpload?special=library&path=/", body, headers)
        self.assertEqual(status, 200, text)
        self.library_files.append(name)

    def encode(self, sources, target):
        form = "&".join(["target=" + quote(target)] + ["source=" + quote(s) for s in sources])
        self.library_files.append(target)  # removed in tearDown, ignored if it was never created
        return request(
            "POST", "/api/fileEncode?special=library", form, {"Content-Type": "application/x-www-form-urlencoded"}, timeout=60
        )


class Cache499(Base):
    """GET /cache/00000000 matched the list sentinel (cached_url == NULL)."""

    def test_hash_zero(self):
        status, _ = request("GET", "/cache/00000000")
        self.assertEqual(status, 404)


class Multipart502(Base):
    """A multipart request without boundary made the data length underflow."""

    def test_empty_boundary(self):
        body = b'--\r\nContent-Disposition: form-data; name="file"; filename="x.bin"\r\n\r\ndata\r\n--\r\n'
        try:
            request("POST", "/api/esp32/uploadFirmware", body, {"Content-Type": "multipart/form-data; boundary="})
        except OSError:
            pass  # a dropped connection is fine, tearDown checks that the server survived


class Firmware503(Base):
    """Firmware upload without any file part used the still NULL filename."""

    def test_no_file_part(self):
        body = f"--{BOUNDARY}--\r\n".encode()
        status, _ = request("POST", "/api/esp32/uploadFirmware", body, {"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"})
        self.assertEqual(status, 400)


class Encode501(Base):
    """A failing first source made ffmpeg_stream pclose() the same pipe twice."""

    def test_two_undecodable_sources(self):
        self.put_library("__hardening_a.txt")
        self.put_library("__hardening_b.txt")
        status, _ = self.encode(["__hardening_a.txt", "__hardening_b.txt"], "__hardening_out.taf")
        self.assertEqual(status, 500)


class Tap495(Base):
    """A TAP playlist with more than 255 entries wrapped the uint8_t load index, leaving
    entries uninitialised that tap_free() then freed."""

    RUID = "0000049500000495"
    CONTENT_DIR = RUID[:8]
    CONTENT_JSON = f"{RUID[:8]}/{RUID[8:]}.json"

    def set_content_json(self, form):
        return request(
            "POST", f"/content/json/set/{self.RUID}", form, {"Content-Type": "application/x-www-form-urlencoded"}
        )

    def test_playlist_with_300_entries(self):
        if request("GET", f"/content/json/get/{self.RUID}")[0] == 200:
            self.skipTest(f"content JSON for {self.RUID} already exists, not touching it")
        playlist = {
            "type": "tap",
            "audio_id": 495,
            "filepath": "lib://__hardening.taf",
            "name": "hardening",
            "files": [{"filepath": f"lib://{i}.mp3", "name": ""} for i in range(300)],
        }
        self.put_library("__hardening.tap", json.dumps(playlist).encode())
        try:
            self.assertEqual(self.set_content_json("source=" + quote("lib://__hardening.tap"))[0], 200)
            # set loads the existing content JSON first, so this call parses and frees the playlist
            self.set_content_json("hide=true")
        except OSError:
            pass  # a dropped connection is fine, tearDown checks that the server survived
        finally:
            if self.server_alive():
                request("POST", "/api/fileDelete", self.CONTENT_JSON)
                request("POST", "/api/dirDelete", self.CONTENT_DIR)  # rmdir, only removes it if empty


class Crawler508(Base):
    """With onBlacklistDomain enabled (the default) an else-if skipped the crawler check."""

    def test_crawler_locks_access(self):
        for name, value in (
            ("security_mit.onBlacklistDomain", "true"),
            ("security_mit.onCrawler", "true"),
            ("security_mit.lockAccess", "true"),
            ("security_mit.httpsOnly", "false"),
        ):
            self.assertEqual(request("POST", f"/api/settings/set/{name}", value)[0], 200)
        _, text = request("GET", "/web/", headers={"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1)"})
        self.assertTrue("locked to mitigate security risks" in text, "crawler User-Agent was not detected")


class KeyPermissions512(Base):
    """Generated private keys were left readable for other local users (default umask)."""

    def test_generated_key_is_owner_only(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(
                [BIN, "--base_path", str(BASE_DIR), "--generate-client-cert", "0123456789ab", "--destination", d],
                check=True,
                capture_output=True,
                cwd=BASE_DIR,  # the CA to sign with is read from certs/server below the cwd
                preexec_fn=lambda: os.umask(0o022),  # what most systems use
            )
            mode = os.stat(os.path.join(d, "private.der")).st_mode & 0o777
            self.assertEqual(mode & 0o077, 0, f"private.der has mode {mode:o}")


class Traversal513(Base):
    """A relative path starting with ".." survived sanitizePath() and escaped the base directory."""

    OUTSIDE = BASE_DIR / "data" / "__hardening513.txt"  # next to data/library

    def test_dotdot_path_stays_in_root(self):
        self.OUTSIDE.write_text("must survive")
        try:
            request("POST", "/api/fileDelete?special=library", "../__hardening513.txt")
            self.assertTrue(self.OUTSIDE.exists(), "fileDelete removed a file outside the library directory")
        finally:
            self.OUTSIDE.unlink(missing_ok=True)


class LongMoveTarget(Base):
    """A move target longer than the server's buffer was cut short and the move still answered OK."""

    def test_too_long_target_is_refused(self):
        self.put_library("__move_long.txt")
        target = "a" * 300 + ".taf"
        self.library_files.append(target[:258])  # removed in tearDown, ignored if it was never created
        form = "source=__move_long.txt&target=" + target
        status, _ = request("POST", "/api/fileMove?special=library", form, {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 400)

    def test_too_long_folder_is_refused(self):
        status, body = request("POST", "/api/dirCreate?special=library", "/" + "/".join(["d" * 50] * 6))
        self.assertEqual(status, 400)
        self.assertEqual(body, "path too long")

    def test_deep_list_path_is_not_the_root(self):
        self.put_library("__deep_list.txt")
        for length in (200, 300):  # fits the buffer / does not fit and is refused
            with self.subTest(length=length):
                try:
                    _, body = request("GET", "/api/fileIndexV2?special=library&path=" + "a" * length)
                except http.client.RemoteDisconnected:
                    body = ""  # the folder does not exist, or the request was refused
                self.assertNotIn("__deep_list.txt", body)


class Ota(Base):
    """Local V3 OTA delivery: /v3/ota/<type>/<hash> serves <firmware>/ota/<type>/<hash>.bin.
    OTA hashes with ".." can't be tested over HTTP, the URI is canonicalised before the handler runs."""

    FIRMWARE = BASE_DIR / "data" / "firmware"

    def setUp(self):
        super().setUp()
        self.files = []
        for name, value in (("cloud.enabled", "false"), ("cloud.localOta", "true")):
            self.assertEqual(request("POST", f"/api/settings/set/{name}", value)[0], 200)

    def tearDown(self):
        for f in self.files:
            f.unlink(missing_ok=True)
        for d in ("ota/1", "ota"):
            try:
                (self.FIRMWARE / d).rmdir()  # only removes the directories the test created, if empty
            except OSError:
                pass
        super().tearDown()

    def put_firmware(self, relative, data):
        f = self.FIRMWARE / relative
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
        self.files.append(f)


class Range515(Ota):
    """A Range start behind the end of the file made Content-Length underflow to ~4 GB."""

    def test_range_start_past_end(self):
        self.put_firmware("ota/1/abcdef.bin", b"0123456789")
        status, text = request("GET", "/v3/ota/1/abcdef", headers={"Range": "bytes=100-"}, timeout=5)
        self.assertEqual((status, text), (200, "0123456789"))


class Extract522(Base):
    """extractCerts used the filename and MAC as path components without validation."""

    def test_traversal_mac_is_rejected(self):
        # "../../../../" is 12 characters and resolves to an existing directory, so an
        # unfixed server fails later on the missing firmware file instead of creating anything
        status, _ = request(
            "POST", "/api/esp32/extractCerts?filename=" + quote("x_../../../../") + "&overwrite=false"
        )
        self.assertEqual(status, 404)

    def test_patch_firmware_rejects_traversal(self):
        for filename in ("x_../../../../", "../../etc/x_0123456789ab", "a/b_0123456789ab", "x_zzzzzzzzzzzz"):
            status, _ = request("POST", "/api/esp32/patchFirmware?filename=" + quote(filename))
            self.assertEqual(status, 404, filename)


class PrivateFetch(Base):
    """A tonie `pic` URL is downloaded into the image cache and served back from /cache/: it must not be
    possible to make the server read internal services (SSRF), unless core.allowPrivateFetch is set."""

    def setUp(self):
        super().setUp()
        import hashlib
        import threading
        import http.server

        self.hits = []
        hits = self.hits

        class Internal(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                hits.append(self.path)
                body = b"INTERNAL-SECRET"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.internal = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Internal)
        threading.Thread(target=self.internal.serve_forever, daemon=True).start()
        self.sha = lambda url: hashlib.sha256(url.encode()).hexdigest().upper()
        self.set("tonie_json.cache_images", "true")
        self.set("core.allowPrivateFetch", "false")  # the server is shared with the other test of this class

    def tearDown(self):
        self.internal.shutdown()
        self.internal.server_close()
        super().tearDown()

    def set(self, name, value):
        self.assertEqual(request("POST", f"/api/settings/set/{name}", value)[0], 200)
        self.assertEqual(request("GET", "/api/triggerWriteConfig")[0], 200)  # a reload would drop it otherwise
        time.sleep(1.5)

    def fetch_via_cache(self, name):
        url = f"http://127.0.0.1:{self.internal.server_address[1]}/{name}.txt"
        audio_id = 999000 + sum(map(ord, name))  # unique per name, duplicates are rejected
        entry = [{"model": "ZZZ_" + name, "series": "S", "audio_id": [audio_id], "hash": [f"{audio_id:040x}"],
                  "title": "t", "tracks": ["a"], "pic": url}]
        self.assertEqual(request("POST", "/api/toniesCustomJsonUpsert", json.dumps(entry), {"Content-Type": "application/json"})[0], 200)
        self.assertEqual(request("GET", "/api/toniesJsonReload")[0], 200)
        time.sleep(1)
        return request("GET", f"/cache/{self.sha(url)}.txt")

    def test_private_address_is_refused_by_default(self):
        status, text = self.fetch_via_cache("blocked")
        self.assertEqual(self.hits, [], "the server connected to a private address")
        self.assertNotIn("INTERNAL-SECRET", text)

    def test_private_address_can_be_allowed(self):
        self.set("core.allowPrivateFetch", "true")
        status, text = self.fetch_via_cache("allowed")
        self.assertEqual((status, text), (200, "INTERNAL-SECRET"))
        self.assertEqual(self.hits, ["/allowed.txt"])


class Settings528(Base):
    """Settings are looked up by name; every option listed in the index must be found."""

    def test_every_listed_setting_is_found(self):
        status, text = request("GET", "/api/settings/getIndex?internal=t")
        self.assertEqual(status, 200)
        options = json.loads(text)["options"]
        self.assertGreater(len(options), 50)
        missing = []
        for option in options:
            if option.get("type") in ("header", None) or "ID" not in option:
                continue
            status, value = request("GET", "/api/settings/get/" + option["ID"])
            if status != 200:
                missing.append((option["ID"], status))
            elif option.get("type") in ("string", "bool", "int", "uint") and "value" in option:
                self.assertEqual(value, str(option["value"]).lower() if option["type"] == "bool" else str(option["value"]), option["ID"])
        self.assertEqual(missing, [])


class Secrets505(Base):
    """getIndex with nolevel=t returned the LEVEL_SECRET values, i.e. the private keys."""

    def test_index_has_no_private_keys(self):
        status, text = request("GET", "/api/settings/getIndex?internal=t&nolevel=t")
        self.assertEqual(status, 200)
        leaked = [o["ID"] for o in json.loads(text)["options"] if "PRIVATE KEY" in str(o.get("value", ""))]
        self.assertEqual(leaked, [])


class DumpRuidAuth(Base):
    """A box asking about a tag whose content json cannot be written (here a file is where its directory goes)
    crashed the server: dumpRuidAuth took the length of the cloud_ruid that the json never got."""

    def test_unwritable_content_json(self):
        blocker = BASE_DIR / "data" / "content" / "default" / "0A00DEAD"
        blocker.parent.mkdir(parents=True, exist_ok=True)
        blocker.write_bytes(b"")
        try:
            for path in ("/v1/claim/0a00dead500304e0", "/v1/content/0a00dead500304e0"):
                try:
                    request("GET", path, headers={"Authorization": "BD " + "5a" * 32}, timeout=5)
                except (OSError, http.client.HTTPException):
                    pass  # the crash
                self.assertTrue(self.server_alive(), f"{path} crashed the server")
        finally:
            blocker.unlink()


class OtaWithoutId(Base):
    """An OTA request without a file id used the NULL that strtok_r() returned for it, a short query was read
    behind its end."""

    def test_missing_id(self):
        for path in ("/v1/ota", "/v1/ota/", "/v1/ota/?cv=1", "/v3/ota", "/v3/ota/"):
            with self.subTest(path=path):
                try:
                    self.assertEqual(request("GET", path)[0], 404)
                except http.client.RemoteDisconnected:
                    self.assertTrue(self.server_alive(), "server crashed")

    def test_short_query(self):
        for name, value in (("cloud.enabled", "false"), ("cloud.localOta", "false")):
            self.assertEqual(request("POST", f"/api/settings/set/{name}", value)[0], 200)
        for query in ("", "?c", "?=", "?cv=", "?cv=1"):
            with self.subTest(query=query):
                self.assertEqual(request("GET", "/v1/ota/3" + query)[0], 304)


class FreshnessV3Content(Base):
    """The V3 freshness check took the keys of "content" as rUIDs; the items of an array have none (NULL)."""

    def test_content_is_no_object(self):
        self.assertEqual(request("POST", "/api/settings/set/cloud.enabled", "false")[0], 200)
        for content in ([1], [], "x", 1, None, {}):
            with self.subTest(content=content):
                status, text = request("POST", "/v3/freshness-check", json.dumps({"content": content}))
                self.assertEqual((status, json.loads(text)), (200, {"items": []}))


class FreshnessCloudAnswer(Base):
    """The answer of the cloud to a freshness check was used without checking that it could be decoded, and a
    chunked one was collected in a buffer of the size of its first chunk."""

    RUID = "aabbccdd500304e0"
    OTHER = "11223344500304e0"
    V1_REQUEST = freshness.request([(0xE0040350DDCCBBAA, 1)])
    V3_REQUEST = json.dumps({"content": {RUID: 1}})
    # field 2..8 as varints, one marked tonie (field 1, fixed64)
    V1_ANSWER = bytes([0x09]) + bytes.fromhex(OTHER) + bytes([0x10, 7, 0x18, 3, 0x20, 1, 0x28, 1, 0x30, 1, 0x38, 3, 0x40, 0])

    def setUp(self):
        super().setUp()
        self.cloud = FakeCloud(BASE_DIR)
        self.addCleanup(self.cloud.close)
        for name, value in (
            ("cloud.remote_hostname", "localhost"),
            ("cloud.remote_hostname_tb2", "localhost"),
            ("cloud.remote_port", str(self.cloud.port)),
            ("cloud.enableV1FreshnessCheck", "true"),
            ("cloud.enableV3FreshnessCheck", "true"),
            ("cloud.enabled", "true"),
        ):
            self.assertEqual(request("POST", f"/api/settings/set/{name}", value)[0], 200)

    def post(self, path, body):
        conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=10)
        try:
            conn.request("POST", path, body)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    @staticmethod
    def chunked(*parts):
        def script(h):
            h.send_response(200)
            h.send_header("Transfer-Encoding", "chunked")
            h.end_headers()
            for part in parts:
                h.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
                h.wfile.flush()
                time.sleep(0.2)
            h.wfile.write(b"0\r\n\r\n")

        return script

    def test_error_page(self):
        for body in (b'{"error":"internal"}', b"<html>maintenance</html>", b""):
            with self.subTest(body=body):
                self.cloud.script = lambda h: self.cloud.reply(h, 500, body)
                status, answer = self.post("/v1/freshness-check", self.V1_REQUEST)
                self.assertEqual(status, 500)  # the status of the cloud is passed on
                # (field 1: tonies marked by an earlier test are kept in the freshness cache)
                self.assertEqual([f for f in freshness.response_fields(answer) if f != 1], [2, 3, 4, 5, 6, 7, 8])
                status, answer = self.post("/v3/freshness-check", self.V3_REQUEST)
                self.assertEqual(status, 500)
                self.assertIsInstance(json.loads(answer)["items"], list)

    def test_v1_answer(self):
        # overrideCloud replaces the cloud's values, the re-encoded answer may be shorter than the one received
        padded = self.V1_ANSWER[:-1] + b"\x80\x80\x80\x00"
        for body in (self.V1_ANSWER, padded):
            with self.subTest(length=len(body)):
                self.cloud.script = lambda h: self.cloud.reply(h, 200, body)
                status, answer = self.post("/v1/freshness-check", self.V1_REQUEST)
                self.assertEqual(status, 200)
                self.assertEqual(len(answer), len(self.V1_ANSWER))
                self.assertEqual(answer[:9], self.V1_ANSWER[:9])
                self.assertEqual(freshness.response_fields(answer), [1, 2, 3, 4, 5, 6, 7, 8])

    def test_chunked_answer(self):
        self.cloud.script = self.chunked(self.V1_ANSWER[:5], self.V1_ANSWER[5:])
        status, answer = self.post("/v1/freshness-check", self.V1_REQUEST)
        self.assertEqual((status, answer[:9]), (200, self.V1_ANSWER[:9]))

        self.cloud.script = self.chunked(b'{"items":[', b" " * 9000 + f'"{self.OTHER}"]}}'.encode())
        status, answer = self.post("/v3/freshness-check", self.V3_REQUEST)
        self.assertEqual(status, 200)
        self.assertIn(self.OTHER, [i.lower() for i in json.loads(answer)["items"]])


class CloudAuthLength(Base):
    """/content/download copied cloud_auth of the content json, whatever its length, over the 32 byte token of
    the connection and the pointers behind it."""

    def test_wrong_length(self):
        self.assertEqual(request("POST", "/api/settings/set/cloud.enabled", "false")[0], 200)
        content = BASE_DIR / "data" / "content" / "default" / "AABBCCDD"
        content.mkdir(parents=True, exist_ok=True)
        for length in (0, 31, 32, 33, 200, 5000):
            with self.subTest(length=length):
                (content / "500304E0.json").write_text(json.dumps({"cloud_auth": "44" * length, "_version": 5}))
                self.assertEqual(request("GET", "/content/download/AABBCCDD/500304E0")[0], 404)


if __name__ == "__main__":
    unittest.main()
