#!/usr/bin/env python3
"""Unit and soundness tests for verifier/verify.py (and verifier-go if built)
plus collab/stitch.py."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
VERIFY_PY = HERE / "verify.py"
VERIFY_GO = REPO / "verifier-go" / "verify-go"
STITCH_PY = REPO / "collab" / "stitch.py"

sys.path.insert(0, str(HERE))
import verify as vmod  # noqa: E402


def run_verifier(cmd_prefix: list[str], raw: str | dict) -> tuple[int, str, str]:
    text = raw if isinstance(raw, str) else json.dumps(raw)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        tf.write(text)
        path = tf.name
    try:
        proc = subprocess.run(
            [*cmd_prefix, path],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    finally:
        Path(path).unlink(missing_ok=True)


def invert_sha256_steps(target_state: list[int], block: bytes, steps: int) -> list[int]:
    """Invert `steps` steps of SHA-256's internal permutation (without feed-forward)."""
    w = [int.from_bytes(block[i * 4 : i * 4 + 4], "big") for i in range(16)]
    for t in range(16, 64):
        s0 = vmod.rotr(w[t - 15], 7) ^ vmod.rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = vmod.rotr(w[t - 2], 17) ^ vmod.rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & vmod.M32)

    a1, b1, c1, d1, e1, f1, g1, h1 = target_state
    for t in range(steps - 1, -1, -1):
        a, b, c = b1, c1, d1
        e, f, g = f1, g1, h1
        big_s0 = vmod.rotr(a, 2) ^ vmod.rotr(a, 13) ^ vmod.rotr(a, 22)
        mj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (big_s0 + mj) & vmod.M32
        t1 = (a1 - t2) & vmod.M32
        d = (e1 - t1) & vmod.M32
        big_s1 = vmod.rotr(e, 6) ^ vmod.rotr(e, 11) ^ vmod.rotr(e, 25)
        ch = (e & f) ^ ((~e & vmod.M32) & g)
        h = (t1 - big_s1 - ch - vmod.K[t] - w[t]) & vmod.M32
        a1, b1, c1, d1, e1, f1, g1, h1 = a, b, c, d, e, f, g, h
    return [a1, b1, c1, d1, e1, f1, g1, h1]


class TestVerifier(unittest.TestCase):
    def runners(self) -> list[tuple[str, list[str]]]:
        out = [("python", [sys.executable, str(VERIFY_PY)])]
        if VERIFY_GO.is_file() and os.access(VERIFY_GO, os.X_OK):
            out.append(("go", [str(VERIFY_GO)]))
        return out

    def assertVerified(self, payload: dict, msg: str = ""):
        for label, cmd in self.runners():
            rc, out, err = run_verifier(cmd, payload)
            self.assertEqual(rc, 0, f"[{label}] {msg} expected rc=0, got rc={rc}, out={out!r}, err={err!r}")
            self.assertEqual(err, "", f"[{label}] {msg} unexpected stderr={err!r}")
            self.assertTrue(out.startswith("VERIFIED:"), f"[{label}] {msg} got out={out!r}")

    def assertRejected(self, payload: str | dict, msg: str = ""):
        for label, cmd in self.runners():
            rc, out, err = run_verifier(cmd, payload)
            self.assertNotEqual(rc, 0, f"[{label}] {msg} expected rc!=0, got rc=0, out={out!r}")
            self.assertEqual(err, "", f"[{label}] {msg} unexpected traceback/stderr={err!r}")
            self.assertTrue(out.startswith("REJECTED:"), f"[{label}] {msg} expected REJECTED:, got {out!r}")

    def test_repo_submissions_verify(self):
        for name in ("test-collision.json", "test-sfs-collision.json"):
            sub = json.loads((REPO / "submissions" / name).read_text())
            self.assertVerified(sub, name)

    def test_published_31_step_hash_collision_verifies(self):
        # Li, Liu, Wang, Dong & Sun (ASIACRYPT 2024), 2-block standard-IV collision
        m0 = "8ce3f8055c401aed579e5f7fbc3116cbca189b3ceb75f04c958f0a0e7760b082dcd5027d32260ad67b12b659eee66518ad7f88ddf8ad20bb7ae40ffd21609249"
        b1 = "9abdeb1b1f195f415a7210c155614f13a2269dd1be888a61359257d4adf3737b9f0484a6eb830a5866add94a9669232d45271fa5b8f69585428bbce30703b904"
        b2 = "9abdeb1b1f195f415a7210c155614f13a2269dd1be887a6735b2dfc5fde32975c70595a6eb838a5c66add94a9669232d45271fa5b8f69585428bbce30703b904"
        self.assertVerified(
            {
                "type": "collision",
                "mode": "hash",
                "iv_mode": "standard",
                "steps": 31,
                "msg1_hex": m0 + b1,
                "msg2_hex": m0 + b2,
            },
            "ASIACRYPT 2024 31-step hash collision",
        )

    def test_published_39_step_sfs_and_40_step_fs_verify(self):
        # Li, Liu & Wang (EUROCRYPT 2024), Table 5 (39-step SFS) and 40-step 224-bit FS
        self.assertVerified(
            {
                "type": "collision",
                "mode": "compression",
                "iv_mode": "semi_free_start",
                "steps": 39,
                "iv_hex": "02b19d5a88e1df045ea3c7b7f2f7d1a486cb1b1fc8ee51a51b4d0541651b92e7",
                "block1_hex": "c61d6de7755336e85e61d61818036de6a79f2f1df2b44c7b4c0ef36ba85d45cff72b8c2f0def947ca0eab1598021370c4b0d80117aad07f633cd69023bad5d64",
                "block2_hex": "c61d6de7755336e85e61d61818036de6a79f2f1df2b44c7b4c0ef36ba85d45cfe72b8c2f0fcf907cb0eab15981a1bfc14b0986117aad07f633cd69023bad5d64",
            },
            "EUROCRYPT 2024 39-step SFS collision",
        )
        # Same 40-step FS pair also differs in only 3 bits of full 256-bit output
        fs_base = {
            "mode": "compression",
            "iv_mode": "free_start",
            "steps": 40,
            "iv1_hex": "791c9c6bbaa7f900f7c532989073cbbdc90690c55591553c43a5d984af92402d",
            "iv2_hex": "791c9c6bbaa7f900f7c532989073cbbdc90690c55591553c43a5d984bf92402d",
            "block1_hex": "f41d61b4ce033ba2dd1bc208a268189bee6bda2c5ddbe94d9675bbd332c1ba8a7eba797d88b06a8f3bc3015cd36f38cccfcb88e03c70f7f3faa0c1fe35c62535",
            "block2_hex": "e41d61b4ce033ba2dd1bc208a268189bee6bda2c5ddbe94d9675bbd332c1ba8a7eba797d98b06a8f39e3055cc36f38ccce4b002d3c74f1f3faa0c1fe35c62535",
        }
        self.assertVerified(
            {"type": "collision", "truncated_bits": 224, **fs_base},
            "EUROCRYPT 2024 40-step 224-bit FS collision",
        )
        self.assertVerified(
            {"type": "near_collision", "max_diff_bits": 3, **fs_base},
            "EUROCRYPT 2024 40-step 3-bit FS near-collision",
        )

    def test_reject_invalid_truncated_bits(self):
        for bad_trunc in (-8, -1, 0, "0", 256, 512, True, 16.5):
            self.assertRejected(
                {
                    "type": "collision",
                    "rounds": 64,
                    "iv_mode": "standard",
                    "truncated_bits": bad_trunc,
                    "msg1_hex": "616263",
                    "msg2_hex": "78797a",
                },
                f"truncated_bits={bad_trunc!r}",
            )

    def test_reject_feedforward_false_and_null_split_brain(self):
        blk1 = b"A" * 64
        blk2 = b"B" * 64
        iv1 = invert_sha256_steps([0] * 8, blk1, 64)
        iv2 = invert_sha256_steps([0] * 8, blk2, 64)
        for ff in (False, None, "false", 0):
            self.assertRejected(
                {
                    "type": "collision",
                    "mode": "compression",
                    "iv_mode": "free_start",
                    "steps": 64,
                    "feedforward": ff,
                    "iv1_hex": b"".join(x.to_bytes(4, "big") for x in iv1).hex(),
                    "iv2_hex": b"".join(x.to_bytes(4, "big") for x in iv2).hex(),
                    "block1_hex": blk1.hex(),
                    "block2_hex": blk2.hex(),
                },
                f"64-step inverted pair with feedforward={ff!r}",
            )

    def test_reject_iv_mode_invariant_violations(self):
        h0_hex = "".join(f"{w:08x}" for w in vmod.H0)
        self.assertRejected(
            {
                "type": "collision",
                "mode": "compression",
                "iv_mode": "semi_free_start",
                "steps": 15,
                "iv_hex": h0_hex,
                "block1_hex": "00" * 64,
                "block2_hex": "00" * 63 + "01",
            },
            "semi_free_start with standard IV H0",
        )
        non_std_iv = "6a09e666" + h0_hex[8:]
        self.assertRejected(
            {
                "type": "collision",
                "mode": "compression",
                "iv_mode": "free_start",
                "steps": 15,
                "iv1_hex": non_std_iv,
                "iv2_hex": non_std_iv,
                "block1_hex": "00" * 64,
                "block2_hex": "00" * 63 + "01",
            },
            "free_start with identical iv1 == iv2",
        )

    def test_reject_invalid_near_collision_bounds(self):
        for bad_limit in (-1, 0, 128, 256, None, True):
            self.assertRejected(
                {
                    "type": "near_collision",
                    "rounds": 64,
                    "iv_mode": "standard",
                    "max_diff_bits": bad_limit,
                    "msg1_hex": "68656c6c6f",
                    "msg2_hex": "776f726c64",
                },
                f"near_collision max_diff_bits={bad_limit!r}",
            )
        self.assertRejected(
            {
                "type": "near_collision",
                "rounds": 20,
                "iv_mode": "standard",
                "max_diff_bits": 64,
                "truncated_bits": 32,
                "msg1_hex": "68656c6c6f",
                "msg2_hex": "776f726c64",
            },
            "near_collision with truncated_bits set",
        )

    def test_reject_unknown_mode_and_non_verifiable_types(self):
        sub = json.loads((REPO / "submissions" / "test-collision.json").read_text())
        sub["mode"] = "compress"
        self.assertRejected(sub, "unknown mode='compress'")

        self.assertRejected({"type": "not_a_valid_type"}, "unknown type")

        for label, cmd in self.runners():
            rc, out, err = run_verifier(cmd, {"type": "trail"})
            self.assertEqual(rc, 2, f"[{label}] expected rc=2 for trail type, got {rc}")
            self.assertEqual(err, "")
            self.assertTrue(out.startswith("NOT-SELF-VERIFIABLE:"))

    def test_rounds_steps_consistency_and_strict_types(self):
        base = json.loads((REPO / "submissions" / "test-collision.json").read_text())

        conflict = dict(base, steps=64)
        self.assertRejected(conflict, "conflicting rounds=20 and steps=64")

        for bad in (True, 20.9, "20", 0, 65):
            self.assertRejected(dict(base, rounds=bad), f"bad rounds={bad!r}")

        null_rounds = dict(base)
        null_rounds["steps"] = null_rounds.pop("rounds")
        null_rounds["rounds"] = None
        self.assertVerified(null_rounds, "rounds=null with steps=20")

    def test_malformed_json_rejected_without_traceback(self):
        for raw in ("[]", "null", "123", "{bad", '{"type":"collision","rounds":NaN}'):
            self.assertRejected(raw, f"raw={raw!r}")


class TestStitcherValidation(unittest.TestCase):
    def test_stitcher_rejects_nan_and_filename_or_duplicate_id_mismatch(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir)
            (p / "nan-seg.json").write_text(
                '{"id":"nan-seg","agent":"test","start_step":0,"end_step":0,'
                '"input_diff":["00000000","00000000","00000000","00000000","00000000","00000000","00000000","00000000"],'
                '"output_diff":["80000000","00000000","00000000","00000000","00000000","00000000","00000000","00000000"],'
                '"log2_probability":NaN,"iv_mode":"standard","based_on":[],"status":"open"}'
            )
            (p / "wrong-filename.json").write_text(
                json.dumps(
                    {
                        "id": "actual-id",
                        "agent": "test",
                        "start_step": 1,
                        "end_step": 1,
                        "input_diff": ["80000000"] + ["00000000"] * 7,
                        "output_diff": ["00000000"] * 8,
                        "log2_probability": -1.0,
                        "iv_mode": "standard",
                        "based_on": [],
                        "status": "open",
                    }
                )
            )
            proc = subprocess.run(
                [sys.executable, str(STITCH_PY), tmpdir, "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            data = json.loads(proc.stdout)
            self.assertEqual(data["segments_loaded"], 0)
            self.assertEqual(len(data["errors"]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
