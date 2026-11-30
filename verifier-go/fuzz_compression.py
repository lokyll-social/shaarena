#!/usr/bin/env python3
"""Compression-mode agreement fuzz: Go compression output vs Python's.

For N random cases — random step counts in 1..64, random 32-byte chaining
values, random 64-byte blocks, feed-forward on or off — compute the
single-block compression output with the Python implementation (imported
from ../verifier/verify.py, applying its feed-forward rule: compress()
returns chaining+working variables; with feed-forward off the incoming
chaining value is subtracted back out) and with the Go binary
(`verify-go --compress S FF ivhex blockhex`) and require equality.
Deterministic seed, so the run is reproducible.
"""
import random
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "verifier"))
from verify import compress, parse_iv, M32  # noqa: E402  (the Python verifier)

GO_BIN = str(HERE / "verify-go")
N = 150
rng = random.Random(20261201)


def python_output(iv_words, block, steps, feedforward):
    r = compress(list(iv_words), block, steps)
    if not feedforward:
        r = [(r[i] - iv_words[i]) & M32 for i in range(8)]
    return b"".join(x.to_bytes(4, "big") for x in r).hex()


failures = 0
for i in range(N):
    steps = rng.randrange(1, 65)
    iv = bytes(rng.randrange(256) for _ in range(32))
    block = bytes(rng.randrange(256) for _ in range(64))
    feedforward = rng.random() < 0.5
    py = python_output(parse_iv(iv.hex()), block, steps, feedforward)
    out = subprocess.run([GO_BIN, "--compress", str(steps),
                          "true" if feedforward else "false",
                          iv.hex(), block.hex()],
                         capture_output=True, text=True)
    go = out.stdout.strip()
    if out.returncode != 0 or go != py:
        failures += 1
        print(f"MISMATCH i={i} steps={steps} ff={feedforward}\n  py={py}\n  go={go} rc={out.returncode}")
        if failures >= 5:
            break

print(f"checked {N if failures == 0 else i + 1} cases, failures: {failures}")
print("COMPRESSION AGREEMENT: PASS" if failures == 0 else "COMPRESSION AGREEMENT: FAIL")
sys.exit(0 if failures == 0 else 1)
