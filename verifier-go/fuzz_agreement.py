#!/usr/bin/env python3
"""Agreement fuzz: Go reduced-round digest vs Python reduced-round digest.

For N random messages (varied lengths, including multi-block and the
padding-boundary lengths) and random round counts in 1..64, compute the
digest with the Python implementation (imported from ../verifier/verify.py)
and with the Go binary (`verify-go --digest R hexmsg`) and require equality.
Deterministic seed, so the run is reproducible.
"""
import random
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "verifier"))
from verify import sha256_reduced  # noqa: E402  (the Python verifier)

GO_BIN = str(HERE / "verify-go")
N = 250
rng = random.Random(20261130)

failures = 0
for i in range(N):
    # Mix short, padding-boundary (55/56/64) and multi-block lengths.
    length = rng.choice([0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 128,
                         rng.randrange(0, 200)])
    msg = bytes(rng.randrange(256) for _ in range(length))
    rounds = rng.randrange(1, 65)
    py = sha256_reduced(msg, rounds).hex()
    out = subprocess.run([GO_BIN, "--digest", str(rounds), msg.hex()],
                         capture_output=True, text=True)
    go = out.stdout.strip()
    if out.returncode != 0 or go != py:
        failures += 1
        print(f"MISMATCH i={i} len={length} rounds={rounds}\n  py={py}\n  go={go} rc={out.returncode}")
        if failures >= 5:
            break

print(f"checked {N if failures == 0 else i + 1} cases, failures: {failures}")
print("AGREEMENT: PASS" if failures == 0 else "AGREEMENT: FAIL")
sys.exit(0 if failures == 0 else 1)
