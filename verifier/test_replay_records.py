#!/usr/bin/env python3
"""Unit tests for verifier/replay_records.py."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

from replay_records import check_independent

HERE = Path(__file__).resolve().parent
REPLAY_PY = HERE / "replay_records.py"


class TestReplayRecords(unittest.TestCase):
    def test_non_colliding_two_block_messages_return_failed_verdict(self):
        submission = {
            "type": "collision",
            "mode": "hash",
            "iv_mode": "standard",
            "steps": 64,
            "msg1_hex": (b"a" * 128).hex(),
            "msg2_hex": (b"b" * 128).hex(),
        }

        passed, _ = check_independent(submission)

        self.assertFalse(passed)

    def test_replay_records_json_and_text(self):
        proc_json = subprocess.run(
            [sys.executable, str(REPLAY_PY), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
        data = json.loads(proc_json.stdout)
        self.assertEqual(data["failures"], 0)
        self.assertGreaterEqual(len(data["board_submissions"]), 2)
        self.assertEqual(len(data["published_records"]), 7)
        record = next(r for r in data["published_records"] if r["id"] == "crypto2026-35-std-hash")
        self.assertTrue(record["passed"])
        expected = "8b32c7f0ffa0e0f8a218eecb9470f7e0b0da05ccd061b20b37107cb618c51c5d"
        for verdict in record["verifiers"].values():
            self.assertIn(expected, verdict["stdout"])

        proc_txt = subprocess.run(
            [sys.executable, str(REPLAY_PY)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_txt.returncode, 0, proc_txt.stderr)
        self.assertIn("records replayed and verified.", proc_txt.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
