# Second (Go) verifier — cross-test results
Run 2026-11-30 (compression extension re-run the same day).
Go 1.27.1 (`GOTOOLCHAIN=local ~/workspace/toolchain/go/bin/go`).
Implementation: `main.go`, written from FIPS 180-4 — same claim types, JSON
format and verdict wording as `../verifier/verify.py`:

- hash mode: collision and near-collision, full and reduced-round SHA-256,
  standard IV, truncated_bits;
- compression mode (`"mode":"compression"`, per `../DEFINITIONS.md` and the
  Python verifier's `verify_compression`): single 64-byte blocks,
  `iv_mode` semi_free_start (one `iv_hex`) or free_start
  (`iv1_hex`/`iv2_hex`), `steps` (or `rounds`), optional `feedforward`
  (default true — the compression routine returns chaining + working
  variables, and with feed-forward off the incoming chaining value is
  subtracted back out), optional `truncated_bits`, near-collision with
  `max_diff_bits`. Identical block + chaining value is rejected.

Extra modes: `--selftest` (NIST vectors), `--digest R hexmsg` (hash fuzz),
`--compress S FF ivhex blockhex` (compression fuzz).

Build: `GOTOOLCHAIN=local ~/workspace/toolchain/go/bin/go build -o verify-go .`
(`go vet ./...` clean.)

## 1. NIST SHA-256 test vectors (full rounds) — PASS
```
selftest msg=""
  want e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  got  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  [OK]
selftest msg="abc"
  want ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
  got  ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  [OK]
selftest msg="abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"   (56-byte NIST message)
  want 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1
  got  248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1  [OK]
SELFTEST PASSED: all NIST vectors match (and agree with crypto/sha256)
```
Note: the Go full-round path runs through its own compression code (no
library shortcut); crypto/sha256 is only used as a second opinion in the
self-test. The 56-byte vector exercises the two-block padding boundary.

## 2. Real submission (hash mode) — both verifiers VERIFIED, identical digests
`../submissions/test-collision.json` (32-bit truncated, 20 rounds):
```
Go:     VERIFIED: collision (32-bit truncated, 20 rounds) sha256_reduced(msg1)=81c86e733a87d03df0976e09586ed5b3c5ace2a3ce0576610c2880a979188e15 sha256_reduced(msg2)=81c86e733e2360d278ddaab051ab6b61399a1d5e43a4fbb4cae9ad462fa92392   (exit 0)
Python: VERIFIED: collision (32-bit truncated, 20 rounds) sha256_reduced(msg1)=81c86e733a87d03df0976e09586ed5b3c5ace2a3ce0576610c2880a979188e15 sha256_reduced(msg2)=81c86e733e2360d278ddaab051ab6b61399a1d5e43a4fbb4cae9ad462fa92392   (exit 0)
```

## 3. Tampered submission (hash mode) — both verifiers REJECTED
Same file with msg2 replaced by "wrong":
```
Go:     REJECTED: digests differ (81c86e733a87d03df0976e09586ed5b3c5ace2a3ce0576610c2880a979188e15 vs a75bb0a62e1b972f1832162b6f16ee6173b3e0478e1bd986660ed976976e7471)   (exit 1)
Python: REJECTED: digests differ (81c86e733a87d03df0976e09586ed5b3c5ace2a3ce0576610c2880a979188e15 vs a75bb0a62e1b972f1832162b6f16ee6173b3e0478e1bd986660ed976e7471)   (exit 1)
```

## 4. Agreement fuzz (hash mode) — PASS, 250/250
`fuzz_agreement.py` (deterministic seed 20261130): random messages of mixed
lengths (0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 128 and random 0–199 —
covering empty, padding-boundary and multi-block inputs) at random round
counts 1..64, Go digest vs Python digest:
```
checked 250 cases, failures: 0
AGREEMENT: PASS
```

## 5. Real submission (compression mode) — both verifiers VERIFIED, identical outputs
`../submissions/test-sfs-collision.json` (semi-free-start, 32-bit truncated,
20 steps, feed-forward on):
```
Go:     VERIFIED: semi_free_start collision (32-bit truncated), 20 steps, output1=38c438fda9089b3976e3ac9c5016cb14490f2ea2d7d1a7faff07583457c4ee08 output2=38c438fdcd852e0391412e6a30e75b63cb139f6a81d606005955c741cd3a9b58   (exit 0)
Python: VERIFIED: semi_free_start collision (32-bit truncated), 20 steps, output1=38c438fda9089b3976e3ac9c5016cb14490f2ea2d7d1a7faff07583457c4ee08 output2=38c438fdcd852e0391412e6a30e75b63cb139f6a81d606005955c741cd3a9b58   (exit 0)
```

## 6. Tampered submission (compression mode) — both verifiers REJECTED
Same file with one byte of block2 flipped (byte 10 ^= 0xff):
```
Go:     REJECTED: compression outputs differ (38c438fda9089b3976e3ac9c5016cb14490f2ea2d7d1a7faff07583457c4ee08 vs 2e4dd21c9737fe66579a29aa1a97e88aff626fb20f15b0145e400c644edb57c3)   (exit 1)
Python: REJECTED: compression outputs differ (38c438fda9089b3976e3ac9c5016cb14490f2ea2d7d1a7faff07583457c4ee08 vs 2e4dd21c9737fe66579a29aa1a97e88aff626fb20f15b0145e400c644edb57c3)   (exit 1)
```

## 7. Agreement fuzz (compression mode) — PASS, 150/150
`fuzz_compression.py` (deterministic seed 20261201): 150 random cases —
random step counts 1..64, random 32-byte chaining values, random 64-byte
blocks, feed-forward randomly on or off — Go compression output
(`verify-go --compress`) vs Python compression output:
```
checked 150 cases, failures: 0
COMPRESSION AGREEMENT: PASS
```

## Bonus: compression-mode edge parity (both verifiers, identical verdicts)
```
identical block + IV (semi-free-start) -> both REJECTED: identical block and chaining value — not a collision   (exit 1)
free-start form of the §5 claim        -> both VERIFIED: free_start collision (32-bit truncated), 20 steps, output1=38c438fd… output2=38c438fd…   (exit 0)
compression near-collision, feedforward off, limit 256
                                       -> both VERIFIED: semi_free_start near-collision, 112 differing bits (limit 256), 20 steps   (exit 0)
```

## Bonus: near-collision parity, hash mode (both verifiers, 64 rounds, "hello"/"hellp")
```
limit 256 -> both VERIFIED: near-collision, 131 differing bits (limit 256), 64 rounds   (exit 0)
limit 1   -> both REJECTED: 131 differing bits > claimed limit 1                        (exit 1)
```

## Verdict
The two independent implementations agree everywhere they were tested:
NIST vectors, real verified claims in both modes, tampered claims in both
modes, near-collision accept/reject in both modes, identical-input
rejection, 250 randomized reduced-round hash digests, and 150 randomized
compression outputs across steps, chaining values and feed-forward
settings. The Python verifier was not modified; the new work is
`main.go` (compression mode + `--compress`), `fuzz_compression.py`, and
this file, all in this directory.
