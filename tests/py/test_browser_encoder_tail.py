#!/usr/bin/env python3
"""The encoder of the web UI (wasm/) keeps the end of the audio.

It only encoded full frames of 60 ms and dropped the rest of the source, up to 66 ms with the delay of the encoder
(#619). Runs the native build of the encoder, `make wasm_test`; the server is not used.
"""

import array
import math
import os
import subprocess
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ENCODER = os.path.join(ROOT, "wasm", "taf_encoder_test")
RATE = 48000


def encoded_samples(directory, samples):
    """Encodes a tone of that many samples and returns how many of them are in the TAF."""
    raw, taf, ogg = (os.path.join(directory, f"tone.{ext}") for ext in ("raw", "taf", "ogg"))
    tone = array.array("h")
    for i in range(samples):
        tone.extend([int(12000 * math.sin(2 * math.pi * 440 * i / RATE))] * 2)
    with open(raw, "wb") as f:
        f.write(tone.tobytes())
    subprocess.run([ENCODER, raw, taf], check=True, capture_output=True)

    with open(taf, "rb") as f:
        content = f.read()
    assert len(content) % 4096 != 0, "a TAF of the web UI never ends on a block"
    with open(ogg, "wb") as f:
        f.write(content[4096:])
    pcm = subprocess.run(["ffmpeg", "-v", "error", "-i", ogg, "-f", "s16le", "-ac", "1", "-ar", str(RATE), "-"],
                         check=True, capture_output=True).stdout
    decoded = array.array("h")
    decoded.frombytes(pcm)
    return max((i for i, value in enumerate(decoded) if abs(value) > 1500), default=-1) + 1


def test_browser_encoder_tail():
    subprocess.run(["make", "wasm_test"], cwd=ROOT, check=True, capture_output=True)
    with tempfile.TemporaryDirectory() as directory:
        # shorter than a frame, a whole frame, and ends at different places of a frame
        for samples in (1000, 2880, 4000, 48000, 145000):
            found = encoded_samples(directory, samples)
            assert found >= samples - 48, f"{samples} samples in, only {found} in the TAF"


if __name__ == "__main__":
    test_browser_encoder_tail()
