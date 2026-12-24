#!/usr/bin/env python3
"""
/api/fileEncode takes chapters=<n>: the chapters source n carries, like those of an
audio book in one MP3, become the tracks of the TAF. The chapters of a TAF are its tracks.

The sources are made with ffmpeg: white noise with chapter marks.

Run via: make test_py TESTS=encode_chapters
"""

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

from test_hardening import Base, request


def mp3_with_chapters(seconds, starts):
    """An MP3 of that length with a chapter at each of the starts (seconds)"""
    with tempfile.TemporaryDirectory() as tmp:
        meta = [";FFMETADATA1"]
        for i, start in enumerate(starts):
            end = starts[i + 1] if i + 1 < len(starts) else seconds
            meta += ["[CHAPTER]", "TIMEBASE=1/1000", f"START={int(start * 1000)}", f"END={int(end * 1000)}", f"title=Chapter {i + 1}"]
        Path(tmp, "meta.txt").write_text("\n".join(meta) + "\n")
        out = Path(tmp, "out.mp3")
        # mono and a very low bitrate: the test upload helper only handles small bodies
        subprocess.run(
            ["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i", f"anoisesrc=d={seconds}:r=8000", "-i", str(Path(tmp, "meta.txt"))]
            + ["-map_metadata", "1", "-map_chapters", "1", "-ac", "1", "-c:a", "libmp3lame", "-b:a", "8k", "-y", str(out)],
            check=True,
        )
        return out.read_bytes()


@unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "needs ffmpeg to make sources with chapters and ffprobe to read them")
class EncodeChapters(Base):
    def put(self, name, data):
        self.put_library(name, data)
        return name

    def encode(self, sources, target, chapters=(), splits=()):
        form = "&".join(
            ["target=" + quote(target)]
            + ["source=" + quote(s) for s in sources]
            + ["chapters=" + quote(str(c)) for c in chapters]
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

    def test_chapters_become_tracks(self):
        book = self.put("__chapbook.mp3", mp3_with_chapters(12, [0, 4, 8.5]))
        status, text = self.encode([book], "__chapbook.taf", chapters=[0])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__chapbook.taf", [0, 4, 8])

    def test_chapter_close_to_the_start_starts_no_track(self):
        book = self.put("__chapnear.mp3", mp3_with_chapters(8, [0, 0.1, 4]))
        status, text = self.encode([book], "__chapnear.taf", chapters=[0])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__chapnear.taf", [0, 4])

    def test_first_chapter_a_moment_after_the_start_is_the_start(self):
        # some tools write the first chapter a few milliseconds late: with 98 more it is still 99 tracks
        late = self.put("__chaplate.mp3", mp3_with_chapters(3, [0.02 + i / 50 for i in range(99)]))
        status, text = self.encode([late], "__chaplate.taf", chapters=[0])
        self.assertEqual(status, 200, text)
        # a first chapter further in is a track of its own, after what comes before it
        intro = self.put("__chapintro.mp3", mp3_with_chapters(8, [4]))
        status, text = self.encode([intro], "__chapintro.taf", chapters=[0])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__chapintro.taf", [0, 4])

    def test_chapters_are_only_used_when_asked_for(self):
        book = self.put("__chapoff.mp3", mp3_with_chapters(8, [0, 4]))
        status, text = self.encode([book], "__chapoff.taf")
        self.assertEqual(status, 200, text)
        self.assert_tracks("__chapoff.taf", [0])

    def test_chapters_of_one_source_among_others(self):
        intro = self.put("__chapintro.mp3", mp3_with_chapters(3, [0]))
        book = self.put("__chapmix.mp3", mp3_with_chapters(9, [0, 3, 6]))
        # the first file has no chapter inside, a split adds a track to the book
        status, text = self.encode([intro, book], "__chapmix.taf", chapters=[0, 1], splits=["1:8"])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__chapmix.taf", [0, 3, 6, 9, 11])

    def test_tracks_of_a_taf_are_its_chapters(self):
        book = self.put("__chaptafsrc.mp3", mp3_with_chapters(12, [0, 4, 8.5]))
        status, text = self.encode([book], "__chaptafsrc.taf", chapters=[0])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__chaptafsrc.taf", [0, 4, 8])

        # ffprobe cannot read a TAF, its tracks are read from the file itself. They stay where they are,
        # also when the result is encoded again and again: a start a block early each time would show.
        tracks = self.track_seconds("__chaptafsrc.taf")
        source = "__chaptafsrc.taf"
        for generation in range(1, 5):
            target = f"__chaptafkept{generation}.taf"
            status, text = self.encode([source], target, chapters=[0])
            self.assertEqual(status, 200, text)
            self.assertEqual(self.track_seconds(target), tracks, f"generation {generation}")
            source = target

        status, text = self.encode(["__chaptafsrc.taf"], "__chaptafone.taf")
        self.assertEqual(status, 200, text)
        self.assert_tracks("__chaptafone.taf", [0])

        # behind another source, and a TAF with one track has none inside
        intro = self.put("__chaptafintro.mp3", mp3_with_chapters(3, [0]))
        status, text = self.encode([intro, "__chaptafsrc.taf", "__chaptafone.taf"], "__chaptafmix.taf", chapters=[1, 2])
        self.assertEqual(status, 200, text)
        self.assert_tracks("__chaptafmix.taf", [0, 3, 7, 11, 15])

    def test_invalid_chapters_is_refused(self):
        book = self.put("__chapbad.mp3", mp3_with_chapters(3, [0]))
        for chapters in ["", "1", "x", "0x", "-1", "+0", " 0", "0" * 40]:
            status, text = self.encode([book], "__chapbad.taf", chapters=[chapters])
            self.assertEqual(status, 400, f"chapters={chapters}: {text}")
            self.assertIn("Invalid chapters", text, f"chapters={chapters}")
            self.assertIsNone(self.track_seconds("__chapbad.taf"), f"chapters={chapters} still wrote a TAF")

    def test_more_than_99_chapters_is_refused(self):
        # exactly one too many: 100 chapters, the first at the start
        many = self.put("__chapmany.mp3", mp3_with_chapters(3, [i / 50 for i in range(100)]))
        status, text = self.encode([many], "__chapmany.taf", chapters=[0])
        self.assertEqual(status, 400, text)
        self.assertIn("100 tracks", text)
        self.assertIsNone(self.track_seconds("__chapmany.taf"))

        many = self.put("__chapmore.mp3", mp3_with_chapters(3, [i / 50 for i in range(130)]))
        status, text = self.encode([many], "__chapmore.taf", chapters=[0])
        self.assertEqual(status, 400, text)
        self.assertIn("130 tracks", text)
        self.assertIsNone(self.track_seconds("__chapmore.taf"))

        # 99 fit. They lie closer together than the blocks of the file, so fewer tracks come out.
        fits = self.put("__chapfits.mp3", mp3_with_chapters(3, [i / 50 for i in range(99)]))
        status, text = self.encode([fits], "__chapfits.taf", chapters=[0])
        self.assertEqual(status, 200, text)
        self.assertIsNotNone(self.track_seconds("__chapfits.taf"))


if __name__ == "__main__":
    unittest.main()
