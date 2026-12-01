#!/usr/bin/env python3
"""Adversarial probes for the SHA Arena verifiers (Python + Go) and stitcher.

Replays the exact attacks that broke the pre-PR-#1 verifiers and asserts
both verifiers now reject them, while the two public test entries still
verify. Exit 0 only if every check holds; exit 1 (with a per-check report)
otherwise. Run from the repo root; the Go verifier must already be built
(verifier-go/verify-go) — the CI workflow builds it first.

The feed-forward exploit is built, not hardcoded: two different blocks
("A"*64 / "B"*64) with IVs computed by inverting the 64-step compression
permutation to the all-zero state, so both produce raw state [0]*8 after
64 steps — a manufactured 64-step free-start collision that must be
rejected (feed-forward off + distinct IVs is not a collision claim).
"""
import json
import math
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "verifier"))
import verify as vmod  # noqa: E402

VERIFY_PY = [sys.executable, str(REPO / "verifier" / "verify.py")]
VERIFY_GO = [str(REPO / "verifier-go" / "verify-go")]
STITCH_PY = [sys.executable, str(REPO / "collab" / "stitch.py")]
M32 = vmod.M32

FAILURES = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def run(cmd, payload):
    text = payload if isinstance(payload, str) else json.dumps(payload)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        tf.write(text)
        path = tf.name
    try:
        proc = subprocess.run([*cmd, path], capture_output=True, text=True)
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    finally:
        Path(path).unlink(missing_ok=True)


def expect_reject(name, payload, verifiers):
    for label, cmd in verifiers:
        rc, out = run(cmd, payload)
        ok = rc != 0 and "Traceback" not in out and "VERIFIED" not in out
        check(f"{name} [{label}]", ok, out.split("\n")[0][:100])


def expect_verify(name, path, verifiers):
    for label, cmd in verifiers:
        proc = subprocess.run([*cmd, str(path)], capture_output=True, text=True)
        ok = proc.returncode == 0 and "VERIFIED" in proc.stdout
        check(f"{name} [{label}]", ok, (proc.stdout + proc.stderr).strip().split("\n")[0][:100])


# --- build the feed-forward exploit pair by inverting the permutation ---
def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def expand(block):
    w = [int.from_bytes(block[i * 4:i * 4 + 4], "big") for i in range(16)]
    for t in range(16, 64):
        s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & M32)
    return w


def inv_round(post, kt, wt):
    a2, b2, c2, d2, e2, f2, g2, h2 = post
    a, b, c = b2, c2, d2
    e, f, g = f2, g2, h2
    s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
    mj = (a & b) ^ (a & c) ^ (b & c)
    t2 = (s0 + mj) & M32
    t1 = (a2 - t2) & M32
    d = (e2 - t1) & M32
    s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
    ch = (e & f) ^ (((~e) & M32) & g)
    h = (t1 - s1 - ch - kt - wt) & M32
    return (a, b, c, d, e, f, g, h)


def invert_iv(block, target, rounds=64):
    w = expand(block)
    s = list(target)
    for t in range(rounds - 1, -1, -1):
        s = list(inv_round(s, vmod.K[t], w[t]))
    return s


def hex_words(words):
    return "".join(f"{x:08x}" for x in words)


def main():
    go_bin = Path(VERIFY_GO[0])
    if not go_bin.exists():
        print("FAIL Go verifier not built: run `go build -o verify-go .` in verifier-go/ first")
        return 1
    verifiers = [("py", VERIFY_PY), ("go", VERIFY_GO)]

    # sanity: the inversion really manufactures the collision under ff=false
    iv_a = invert_iv(b"A" * 64, [0] * 8)
    iv_b = invert_iv(b"B" * 64, [0] * 8)
    assert iv_a != iv_b, "inverted IVs must differ (else the probe tests the wrong invariant)"
    for blk, iv in ((b"A" * 64, iv_a), (b"B" * 64, iv_b)):
        raw = [(o - i) & M32 for o, i in zip(vmod.compress(iv, blk, 64), iv)]
        assert all(x == 0 for x in raw), "inversion construction broken"
    ff_pair = {
        "type": "collision", "mode": "compression", "iv_mode": "free_start",
        "steps": 64, "feedforward": False,
        "iv1_hex": hex_words(iv_a), "iv2_hex": hex_words(iv_b),
        "block1_hex": "41" * 64, "block2_hex": "42" * 64,
    }
    expect_reject("feedforward=false inverted 64-step pair", ff_pair, verifiers)
    ff_null = dict(ff_pair, feedforward=None)
    expect_reject("feedforward=null inverted 64-step pair", ff_null, verifiers)

    abc = {"type": "collision", "rounds": 64, "iv_mode": "standard",
           "msg1_hex": "616263", "msg2_hex": "78797a"}
    for bits in (-8, -1, "0"):
        expect_reject(f"truncated_bits={bits!r} on junk pair",
                      dict(abc, truncated_bits=bits), verifiers)
    expect_reject("truncated_bits=512 on junk pair",
                  dict(abc, truncated_bits=512), verifiers)

    h0 = "6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19"
    expect_reject("semi-free-start with standard IV",
                  {"type": "collision", "mode": "compression", "iv_mode": "semi_free_start",
                   "steps": 15, "iv_hex": h0,
                   "block1_hex": "00" * 64, "block2_hex": "00" * 63 + "01"}, verifiers)
    expect_reject("free-start with iv1 == iv2",
                  {"type": "collision", "mode": "compression", "iv_mode": "free_start",
                   "steps": 15, "iv1_hex": h0, "iv2_hex": h0,
                   "block1_hex": "00" * 64, "block2_hex": "00" * 63 + "01"}, verifiers)

    near = {"type": "near_collision", "rounds": 64, "iv_mode": "standard",
            "msg1_hex": "68656c6c6f", "msg2_hex": "776f726c64"}
    expect_reject("near-collision max_diff_bits=256 (112-bit pair)",
                  dict(near, max_diff_bits=256), verifiers)
    expect_reject("near-collision max_diff_bits=null (must not crash)",
                  '{"type":"near_collision","rounds":64,"iv_mode":"standard",'
                  '"max_diff_bits":null,"msg1_hex":"68656c6c6f","msg2_hex":"776f726c64"}',
                  verifiers)
    expect_reject("unknown mode 'compress' falls through",
                  dict(abc, mode="compress"), verifiers)
    expect_reject("unknown type 'nonsense' must exit non-zero",
                  dict(abc, type="nonsense"), verifiers)
    expect_reject("steps=64 shadowed by rounds=20",
                  {"type": "collision", "steps": 64, "rounds": 20, "iv_mode": "standard",
                   "msg1_hex": "616263", "msg2_hex": "78797a"}, verifiers)
    expect_reject("rounds=20.9 float truncation",
                  dict(abc, rounds=20.9), verifiers)
    expect_reject("rounds=NaN must not crash",
                  '{"type":"collision","rounds":NaN,"iv_mode":"standard",'
                  '"msg1_hex":"616263","msg2_hex":"78797a"}', verifiers)

    # positive controls & live PR check: EVERY file in submissions/*.json must pass
    sub_files = sorted((REPO / "submissions").glob("*.json"))
    check("submissions/ contains baseline entries", len(sub_files) >= 2, f"{len(sub_files)} file(s)")
    for sub_path in sub_files:
        try:
            sub_obj = json.loads(
                sub_path.read_text(encoding="utf-8"),
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"invalid JSON constant {c}")),
            )
            if not isinstance(sub_obj, dict):
                raise ValueError("submission is not a JSON object")
        except Exception as exc:
            check(f"submission {sub_path.name} valid JSON", False, str(exc)[:100])
            continue
        typ = sub_obj.get("type")
        if typ in ("collision", "near_collision"):
            expect_verify(f"submission {sub_path.name}", sub_path, verifiers)
        elif typ in ("trail", "negative_result", "encoding", "claim"):
            for label, cmd in verifiers:
                proc = subprocess.run([*cmd, str(sub_path)], capture_output=True, text=True)
                out = (proc.stdout + proc.stderr).strip()
                ok = proc.returncode == 2 and out.startswith("NOT-SELF-VERIFIABLE:")
                check(f"submission {sub_path.name} [{label}]", ok, out.split("\n")[0][:100])
        else:
            check(f"submission {sub_path.name} known type", False, repr(typ))

    # live segment pool check: collab/segments/ (and collab/demo/) must load with 0 errors
    for rel_dir in ("collab/segments", "collab/demo"):
        pool_dir = REPO / rel_dir
        if not pool_dir.is_dir():
            continue
        proc_pool = subprocess.run([*STITCH_PY, str(pool_dir), "--json"], capture_output=True, text=True)
        try:
            pool_report = json.loads(proc_pool.stdout)
            errs = pool_report.get("errors", ["missing errors key"])
            loaded = pool_report.get("segments_loaded", 0)
            ok = proc_pool.returncode == 0 and errs == [] and loaded > 0
            detail = f"loaded={loaded}, errors={len(errs)}"
        except Exception as exc:
            ok = False
            detail = f"invalid stitcher JSON: {exc}"
        check(f"{rel_dir} loads with 0 errors", ok, detail)

    # stitcher: NaN probability + duplicate id under a wrong filename must be skipped
    with tempfile.TemporaryDirectory() as td:
        seg_dir = Path(td) / "segments"
        seg_dir.mkdir()
        base = json.loads((REPO / "collab" / "segments" / "house-a-001.json").read_text())
        (seg_dir / "house-a-001.json").write_text(json.dumps(base))
        evil = dict(base, id="evil-nan-001")
        raw = json.dumps(evil).replace(
            '"log2_probability": ' + json.dumps(evil["log2_probability"]),
            '"log2_probability": NaN')
        (seg_dir / "evil-nan-001.json").write_text(raw)
        (seg_dir / "zzz-copy.json").write_text(json.dumps(base))
        proc = subprocess.run([*STITCH_PY, str(seg_dir)], capture_output=True, text=True)
        out = proc.stdout + proc.stderr
        ok = "Segments loaded: 1" in out and "Skipped files with errors: 2" in out
        check("stitcher skips NaN + duplicate-id files", ok, out.split("\n")[2][:100] if out else "")

    if FAILURES:
        print(f"\n{len(FAILURES)} probe(s) FAILED: {', '.join(FAILURES)}")
        return 1
    print("\nAll adversarial probes passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
