#!/usr/bin/env python3
"""
An encoded TAF holds the source to its last sample (#619): the encoder buffers up to a frame of samples and an
unfinished TAF block, and it delays the audio by the pre-skip, so all of this has to be written at the end.

The sources are silent but for a tone at their end. Silence makes small packets, so a block holds seconds of it.

Run via: make test_py TESTS=encode_tail (needs ffmpeg)
"""

import array
import math
import subprocess
import unittest
import wave

from test_hardening import BASE_DIR, Base, multipart, request

LIBRARY = BASE_DIR / "data" / "library"
RATE = 48000
FRAME = 2880  # samples of an Opus packet (60 ms)
PRE_SKIP = 312
TONE = 960
TAF = "__encodetail.taf"


def pcm(samples):
    data = array.array("h", bytes(4 * samples))
    for i in range(max(0, samples - TONE), samples):
        data[2 * i] = data[2 * i + 1] = int(16000 * math.sin(i * 2 * math.pi * 440 / RATE))
    return data.tobytes()


def decode(name):
    ffmpeg = ["ffmpeg", "-v", "error", "-f", "ogg", "-skip_initial_bytes", "4096", "-i", str(LIBRARY / name)]
    out = subprocess.run([*ffmpeg, "-f", "s16le", "-ar", str(RATE), "-ac", "2", "-"], capture_output=True, check=True)
    return array.array("h", out.stdout)


class EncodeTail(Base):
    def assert_complete(self, samples):
        taf = (LIBRARY / TAF).read_bytes()
        self.assertEqual(len(taf) % 4096, 0)
        decoded = decode(TAF)
        self.assertEqual(len(decoded) // 2, samples)
        if samples >= TONE:
            self.assertGreater(max(decoded[-TONE:]), 8000, "the tone at the end is missing")

    def encode_wavs(self, lengths):
        names = []
        for i, samples in enumerate(lengths):
            names.append(f"__encodetail{i}.wav")
            self.library_files.append(names[-1])
            with wave.open(str(LIBRARY / names[-1]), "wb") as w:
                w.setparams((2, 2, RATE, 0, "NONE", ""))
                w.writeframes(pcm(samples))
        (LIBRARY / TAF).unlink(missing_ok=True)
        status, text = self.encode(names, TAF)
        self.assertEqual(status, 200, text)

    def test_file_encode(self):
        # around the frame borders, and long enough for several seconds of silence in the last block
        for samples in (1, 1200, FRAME - PRE_SKIP, FRAME - PRE_SKIP + 1, FRAME, FRAME + 1, 10 * RATE + 17, 45 * RATE):
            with self.subTest(samples=samples):
                self.encode_wavs([samples])
                self.assert_complete(samples)

    def test_several_sources(self):
        lengths = [RATE + 7, 2 * RATE, 3 * RATE + 1001]
        self.encode_wavs(lengths)
        self.assert_complete(sum(lengths))

    def test_pcm_upload(self):
        # the audio encoder page of the web UI uploads PCM
        samples = 3500
        body, headers = multipart([("1.pcm", pcm(samples))])
        self.library_files.append(TAF)
        status, text = request("POST", f"/api/pcmUpload?name={TAF}&path=/&special=library&audioId=1", body, headers)
        self.assertEqual(status, 200, text)
        self.assert_complete(samples)


if __name__ == "__main__":
    unittest.main()
