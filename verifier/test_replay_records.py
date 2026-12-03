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
        self.assertEqual(len(data["published_records"]), 13)
        records = {record["id"]: record for record in data["published_records"]}
        expected_digests = {
            "crypto2026-35-std-hash": "8b32c7f0ffa0e0f8a218eecb9470f7e0b0da05ccd061b20b37107cb618c51c5d",
            "li2026-36-std-hash": "8d9e66ce99054955116d31541b6516677cdde6349d01d45c2067dc49561f8e39",
            "goldzweig2026-38-std-hash": "5b61bad37673bb3323d64bc4fad45b44a7e6bf048d787d6127ec259b12d0d63f",
            "li2026-39-sfs": "f42bbd820f057a39267fcb51e202bc2581e4ed41d74409dd3247beb6ec7ed559",
            "eurocrypt2013-28-std-hash": "fb8a9468ed7f09c8f0a5e6341142b293b6512044bd9acb5d148283ece7d90068",
            "eurocrypt2013-31-sfs": "6ff5a9a79d01415812938ebbdbf8dc7629fb2c4cb48b053e1c4377a9e21554c1",
            "eurocrypt2013-38-sfs": "9312c19ed18b19ebd9c3c91f36c4e5894ab410cb692af67472cfd4278e5a0d0a",
        }
        for record_id, expected in expected_digests.items():
            with self.subTest(record=record_id):
                record = records[record_id]
                self.assertTrue(record["passed"])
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
