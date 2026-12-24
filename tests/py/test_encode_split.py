#!/usr/bin/env python3
"""
/api/fileEncode takes split=<n>:<seconds>: a new track starts that many seconds into
source n, so one long file can become several tracks. It works together with join.

The sources are generated white noise (needs ffmpeg).

Run via: make test_py TESTS=encode_split
"""

import io
import json
import os
import unittest
import wave
from urllib.parse import quote

from test_hardening import Base, request


RATE = 1000  # very low: the test upload helper only handles small bodies and these sources are long, the server resamples


class EncodeSplit(Base):
    def put_sources(self, prefix, count, seconds=1):
        buf = io.BytesIO()
        with wave.open(buf, "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(1)
            w.setframerate(RATE)
            w.writeframes(os.urandom(RATE * seconds))
        names = []
        for i in range(count):
            name = f"__{prefix}{i}.wav"
            self.put_library(name, buf.getvalue())
            names.append(name)
        return names

    def encode_split(self, sources, target, splits, joins=()):
        form = "&".join(
            ["target=" + quote(target)]
            + ["source=" + quote(s) for s in sources]
            + ["join=" + quote(str(j)) for j in joins]
            + ["split=" + quote(str(s)) for s in splits]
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

    def assert_tracks(self, target, expected):
        """Track starts in seconds. A track starts at a block of the file, so a start may be up to a second early."""
        tracks = self.track_seconds(target)
        self.assertIsNotNone(tracks, "no TAF was written")
        self.assertEqual(len(tracks), len(expected), tracks)
        for got, want in zip(tracks, expected):
            self.assertTrue(want - 1 <= got <= want, f"track starts {tracks}, expected about {expected}")

    def test_split_starts_tracks_inside_a_source(self):
        sources = self.put_sources("splita", 1, seconds=12)
        status, text = self.encode_split(sources, "__splita.taf", ["0:4", "0:8.5"])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__splita.taf", [0, 4, 8])

    def test_split_counts_from_the_start_of_its_source(self):
        sources = self.put_sources("splitb", 2, seconds=6)
        # given out of order and one twice: the order does not matter, the same split counts once
        status, text = self.encode_split(sources, "__splitb.taf", ["1:3", "0:2", "1:3"])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__splitb.taf", [0, 2, 6, 9])

    def test_split_and_join_together(self):
        sources = self.put_sources("splitc", 2, seconds=6)
        # the second file continues the track of the first, the split is the only other track
        status, text = self.encode_split(sources, "__splitc.taf", ["1:3"], joins=[1])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__splitc.taf", [0, 9])

    def test_split_behind_the_end_starts_no_track(self):
        sources = self.put_sources("splitd", 2, seconds=3)
        status, text = self.encode_split(sources, "__splitd.taf", ["0:3", "0:60", "1:60"])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__splitd.taf", [0, 3])
        # the answer tells that fewer tracks were started than asked for
        self.assertIn("only 2 of 5 tracks", text)

    def test_answer_is_plain_when_every_track_was_started(self):
        sources = self.put_sources("splith", 2, seconds=6)
        status, text = self.encode_split(sources, "__splith.taf", ["0:3"])
        self.assertEqual(status, 200, text)
        self.assertEqual(text.strip(), "OK")

    def test_split_close_to_a_track_start_starts_no_track(self):
        # a track starts at a block of the file (about a third of a second), so two tracks cannot
        # start in the same one: the first of them would have no audio
        sources = self.put_sources("splite", 2, seconds=6)
        status, text = self.encode_split(sources, "__splite.taf", ["0:0.01", "0:3", "0:3.01"])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__splite.taf", [0, 3, 6])

    def test_split_just_before_the_end_leaves_a_readable_file(self):
        # the last block of a file is only written when it is full, a track that starts in it has no audio
        for i, split in enumerate(["0:5.99", "0:5.9", "0:5.8", "0:5.7", "0:5.6"]):
            target = f"__splitf{i}.taf"
            sources = self.put_sources(f"splitf{i}x", 1, seconds=6)
            status, text = self.encode_split(sources, target, [split])
            self.assertEqual(status, 200, text)
            tracks = self.track_seconds(target)
            self.assertIn(len(tracks), (1, 2), f"split={split}: {tracks}")
            self.assertEqual(tracks[0], 0, f"split={split}: {tracks}")
            if len(tracks) == 2:
                self.assertTrue(4 <= tracks[1] <= 6, f"split={split}: {tracks}")

    def test_split_at_the_end_of_a_source_and_the_next_source_are_one_track_start(self):
        # 6.99 s lies inside the last 60 ms frame of the source, so no frame is finished
        # between the split and the next source: both starts are in the same block
        sources = self.put_sources("splitg", 2, seconds=7)
        status, text = self.encode_split(sources, "__splitg.taf", ["0:6.99"])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__splitg.taf", [0, 7])

    def test_invalid_split_is_refused(self):
        sources = self.put_sources("splitbad", 2)
        for split in ["", "0", "0:", ":1", "0:0", "0:0.0", "2:1", "x:1", "0:x", "0:1x", "0:-1", "0:+1", " 0:1", "0: 1", "0:1.", "0:.5", "0:1.2345", "0:1e3", "0:" + "9" * 30, "9" * 30 + ":1", "0:1:2", "0:" + "1" * 60]:
            status, text = self.encode_split(sources, "__splitbad.taf", [split])
            self.assertEqual(status, 400, f"split={split}: {text}")
            self.assertIn("Invalid split", text, f"split={split}")
            self.assertIsNone(self.track_seconds("__splitbad.taf"), f"split={split} still wrote a TAF")

    def test_more_than_99_tracks_is_refused(self):
        sources = self.put_sources("split100", 1, seconds=2)
        splits = [f"0:{i}.{j}" for i in range(0, 10) for j in range(0, 10)][1:]  # 99 splits, 100 tracks
        status, text = self.encode_split(sources, "__split100.taf", splits)
        self.assertEqual(status, 400, text)
        self.assertIn("99", text)
        self.assertIsNone(self.track_seconds("__split100.taf"))

        # far more splits than tracks a box plays
        splits = [f"0:{i}.{j:03d}" for i in range(1, 3) for j in range(0, 150)]
        status, text = self.encode_split(sources, "__split100.taf", splits)
        self.assertEqual(status, 400, text)
        self.assertIn("99", text)
        self.assertIsNone(self.track_seconds("__split100.taf"))


if __name__ == "__main__":
    unittest.main()
