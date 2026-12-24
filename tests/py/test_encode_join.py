#!/usr/bin/env python3
"""
/api/fileEncode takes join=<n>: source n continues the track of source n-1, so more
than 99 files can become one TAF. More than 99 tracks is refused instead of cut.

The sources are generated white noise (needs ffmpeg).

Run via: make test_py TESTS=encode_join
"""

import io
import json
import os
import unittest
import wave
from urllib.parse import quote

from test_hardening import Base, request

RATE = 4000  # low rate: the test upload helper only handles small bodies, the server resamples


def white_noise_wav(seconds):
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(1)
        w.setframerate(RATE)
        w.writeframes(os.urandom(RATE * seconds))
    return buf.getvalue()


class EncodeJoin(Base):
    def put_sources(self, prefix, count, seconds=1):
        names = []
        data = white_noise_wav(seconds)
        for i in range(count):
            name = f"__{prefix}{i}.wav"
            self.put_library(name, data)
            names.append(name)
        return names

    def encode_join(self, sources, target, joins):
        form = "&".join(
            ["target=" + quote(target)] + ["source=" + quote(s) for s in sources] + ["join=" + quote(str(j)) for j in joins]
        )
        self.library_files.append(target)  # removed in tearDown, ignored if it was never created
        return request(
            "POST", "/api/fileEncode?special=library", form, {"Content-Type": "application/x-www-form-urlencoded"}, timeout=120
        )

    def track_seconds(self, target):
        status, text = request("GET", "/api/fileIndexV2?special=library&path=" + quote("/"))
        self.assertEqual(status, 200, text)
        entry = next((f for f in json.loads(text)["files"] if f["name"] == target), None)
        return None if entry is None else entry["tafHeader"]["trackSeconds"]

    def test_join_combines_tracks(self):
        sources = self.put_sources("joinab", 3)
        status, text = self.encode_join(sources, "__joinab.taf", [2])
        self.assertEqual(status, 200, text)
        self.assertEqual(len(self.track_seconds("__joinab.taf")), 2)

    def test_duplicate_join_counts_once(self):
        sources = self.put_sources("joindup", 3)
        status, text = self.encode_join(sources, "__joindup.taf", [1, 1])
        self.assertEqual(status, 200, text)
        self.assertEqual(len(self.track_seconds("__joindup.taf")), 2)

    def test_longer_parameter_names_are_other_parameters(self):
        # "xsource" and "rejoin" end like "source" and "join" and were read as them
        sources = self.put_sources("joinkey", 2)
        form = "xsource=__missing.wav&target=__joinkey.taf&rejoin=1&" + "&".join("source=" + quote(s) for s in sources)
        self.library_files.append("__joinkey.taf")
        status, text = request(
            "POST", "/api/fileEncode?special=library", form, {"Content-Type": "application/x-www-form-urlencoded"}, timeout=120
        )
        self.assertEqual(status, 200, text)
        self.assertEqual(len(self.track_seconds("__joinkey.taf")), 2)

    def test_invalid_join_is_refused(self):
        sources = self.put_sources("joinbad", 2)
        for join in ["0", "2", "x", "1x", "-1", "+1", " 1", "", "1".zfill(40)]:
            status, text = self.encode_join(sources, "__joinbad.taf", [join])
            self.assertEqual(status, 400, f"join={join}: {text}")
            self.assertIsNone(self.track_seconds("__joinbad.taf"), f"join={join} still wrote a TAF")

        status, text = self.encode_join(sources[:1], "__joinbad.taf", [1])
        self.assertEqual(status, 400, text)
        self.assertIn("two sources", text)

    def test_too_long_source_is_refused(self):
        sources = self.put_sources("joinlong", 2)
        sources.insert(1, "x" * 1100)  # does not fit, the source after it must not be dropped silently
        status, text = self.encode_join(sources, "__joinlong.taf", [])
        self.assertEqual(status, 400, text)
        self.assertIn("source 1 is too long", text)
        self.assertIsNone(self.track_seconds("__joinlong.taf"))

    def test_too_large_request_is_refused(self):
        sources = ["x" * 200 + f"{i}.wav" for i in range(200)]  # over the post buffer, the files need not exist
        status, text = self.encode_join(sources, "__jointoolarge.taf", [])
        self.assertEqual(status, 413, text)

    def test_more_than_99_tracks_is_refused(self):
        sources = self.put_sources("join100", 100)
        status, text = self.encode_join(sources, "__join100.taf", [])
        self.assertEqual(status, 400, text)
        self.assertIn("99", text)
        self.assertIsNone(self.track_seconds("__join100.taf"))

        # joining two of them brings it down to 99 tracks, all 100 files are encoded
        status, text = self.encode_join(sources, "__join100.taf", [1])
        self.assertEqual(status, 200, text)
        tracks = self.track_seconds("__join100.taf")
        self.assertEqual(len(tracks), 99)


if __name__ == "__main__":
    unittest.main()
