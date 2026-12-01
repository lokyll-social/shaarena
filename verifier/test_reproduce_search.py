#!/usr/bin/env python3
"""Unit tests for verifier/reproduce_search.py and its committed frontier pairs."""

import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "reproduce_search.py"


class TestReproduceSearch(unittest.TestCase):
    def test_committed_frontier_pairs_dual_verify_and_differ_from_published(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--check-only"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertIn("VERIFIED: collision (full digest, 31 rounds)", proc.stdout)
        self.assertIn("VERIFIED: semi_free_start collision, 39 steps", proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
