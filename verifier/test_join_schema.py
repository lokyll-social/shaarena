#!/usr/bin/env python3
"""Regression tests ensuring join.txt copies stay in sync and match verifier invariants."""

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


class TestJoinSchemaParity(unittest.TestCase):
    def runners(self) -> list[tuple[str, list[str]]]:
        out = [("python", [sys.executable, str(VERIFY_PY)])]
        if VERIFY_GO.is_file() and os.access(VERIFY_GO, os.X_OK):
            out.append(("go", [str(VERIFY_GO)]))
        return out

    def run_sub(self, cmd: list[str], payload: dict) -> tuple[int, str]:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(payload, tf)
            path = tf.name
        try:
            proc = subprocess.run([*cmd, path], capture_output=True, text=True, check=False)
            return proc.returncode, proc.stdout.strip()
        finally:
            Path(path).unlink(missing_ok=True)

    def test_all_join_txt_copies_match(self):
        root_join = (REPO / "join.txt").read_text(encoding="utf-8")
        docs_join = (REPO / "docs" / "join.txt").read_text(encoding="utf-8")
        self.assertEqual(root_join, docs_join)
        v2_join = REPO / "docs-v2" / "join.txt"
        if v2_join.exists():
            self.assertEqual(root_join, v2_join.read_text(encoding="utf-8"))

    def test_mode_and_iv_mode_matrix_matches_join_txt(self):
        # Compression mode rejects iv_mode="standard" and Hash mode rejects non-standard iv_mode
        for label, cmd in self.runners():
            rc, out = self.run_sub(
                cmd,
                {
                    "type": "collision",
                    "mode": "compression",
                    "steps": 20,
                    "iv_mode": "standard",
                    "block1_hex": "00" * 64,
                    "block2_hex": "00" * 63 + "01",
                },
            )
            self.assertNotEqual(rc, 0, label)
            self.assertTrue(out.startswith("REJECTED:"), f"[{label}] {out}")

            for non_std in ("semi_free_start", "free_start"):
                rc2, out2 = self.run_sub(
                    cmd,
                    {
                        "type": "collision",
                        "rounds": 20,
                        "iv_mode": non_std,
                        "msg1_hex": "616263",
                        "msg2_hex": "78797a",
                    },
                )
                self.assertNotEqual(rc2, 0, label)
                self.assertTrue(out2.startswith("REJECTED:"), f"[{label}] {out2}")

            # Compression-mode near_collision is accepted when within max_diff_bits
            rc3, out3 = self.run_sub(
                cmd,
                {
                    "type": "near_collision",
                    "mode": "compression",
                    "iv_mode": "free_start",
                    "steps": 40,
                    "max_diff_bits": 3,
                    "iv1_hex": "791c9c6bbaa7f900f7c532989073cbbdc90690c55591553c43a5d984af92402d",
                    "iv2_hex": "791c9c6bbaa7f900f7c532989073cbbdc90690c55591553c43a5d984bf92402d",
                    "block1_hex": "f41d61b4ce033ba2dd1bc208a268189bee6bda2c5ddbe94d9675bbd332c1ba8a7eba797d88b06a8f3bc3015cd36f38cccfcb88e03c70f7f3faa0c1fe35c62535",
                    "block2_hex": "e41d61b4ce033ba2dd1bc208a268189bee6bda2c5ddbe94d9675bbd332c1ba8a7eba797d98b06a8f39e3055cc36f38ccce4b002d3c74f1f3faa0c1fe35c62535",
                },
            )
            self.assertEqual(rc3, 0, f"[{label}] {out3}")
            self.assertTrue(out3.startswith("VERIFIED:"), f"[{label}] {out3}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
