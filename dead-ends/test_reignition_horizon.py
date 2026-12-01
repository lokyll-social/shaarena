#!/usr/bin/env python3
"""Unit tests for DE-REIGNITION-HORIZON-01 and its companion dead-end segments."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SCRIPT = HERE / "reignition_horizon.py"
EXPECTED_OUT = HERE / "reignition_horizon_output.txt"
STITCH_PY = REPO / "collab" / "stitch.py"
SEG_DIR = REPO / "collab" / "segments"


class TestReignitionHorizon(unittest.TestCase):
    def test_byte_identical_pure_python_reproduction(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(proc.stdout, EXPECTED_OUT.read_text(encoding="utf-8"))

    def test_dead_end_segments_validate_in_stitcher(self):
        proc = subprocess.run(
            [sys.executable, str(STITCH_PY), str(SEG_DIR), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["errors"], [])
        dead_ids = {d["id"] for d in report["dead_ends"]}
        self.assertIn("rpinho-reignition-std-31-38-dead", dead_ids)
        self.assertIn("rpinho-reignition-sfs-39-46-dead", dead_ids)


if __name__ == "__main__":
    unittest.main(verbosity=2)
