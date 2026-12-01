#!/usr/bin/env python3
"""Failing-first regression tests for gate/adversarial_probes.py:
ensures the automated PR gate checks ALL files in submissions/*.json and
collab/segments/*.json rather than only the two hardcoded zero-test files.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parent


def prepare_temp_repo(tmp: Path) -> Path:
    root = tmp / "repo"
    for rel in ("verifier", "collab", "submissions", "gate"):
        shutil.copytree(REPO / rel, root / rel)
    go_dir = root / "verifier-go"
    go_dir.mkdir(parents=True, exist_ok=True)
    real_go = REPO / "verifier-go" / "verify-go"
    target_go = go_dir / "verify-go"
    if real_go.is_file() and os.access(real_go, os.X_OK):
        shutil.copy2(real_go, target_go)
    else:
        # Local fallback shim when Go toolchain is absent on developer machine;
        # CI runs with the real compiled Go binary.
        target_go.write_text(
            f"#!/bin/sh\nexec {sys.executable} \"$(dirname \"$0\")/../verifier/verify.py\" \"$@\"\n",
            encoding="utf-8",
        )
        target_go.chmod(target_go.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return root


class TestPRGateCoverage(unittest.TestCase):
    def run_gate(self, repo_root: Path) -> tuple[int, str]:
        proc = subprocess.run(
            [sys.executable, str(repo_root / "gate" / "adversarial_probes.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode, proc.stdout + proc.stderr

    def test_clean_repo_passes_gate(self):
        with tempfile.TemporaryDirectory() as td:
            root = prepare_temp_repo(Path(td))
            rc, out = self.run_gate(root)
            self.assertEqual(rc, 0, out)

    def test_fake_64_step_submission_fails_gate(self):
        with tempfile.TemporaryDirectory() as td:
            root = prepare_temp_repo(Path(td))
            (root / "submissions" / "fake-64-step-collision.json").write_text(
                json.dumps(
                    {
                        "type": "collision",
                        "rounds": 64,
                        "iv_mode": "standard",
                        "msg1_hex": "616263",
                        "msg2_hex": "78797a",
                    }
                ),
                encoding="utf-8",
            )
            rc, out = self.run_gate(root)
            self.assertNotEqual(rc, 0, f"PR gate accepted fake 64-step collision submission!\n{out}")

    def test_corrupted_segment_in_live_pool_fails_gate(self):
        with tempfile.TemporaryDirectory() as td:
            root = prepare_temp_repo(Path(td))
            (root / "collab" / "segments" / "bad-seg.json").write_text(
                json.dumps(
                    {
                        "id": "mismatched-id",
                        "agent": "test",
                        "start_step": 0,
                        "end_step": 0,
                        "input_diff": ["00000000"] * 8,
                        "output_diff": ["00000000"] * 8,
                        "log2_probability": -1.0,
                        "iv_mode": "standard",
                        "based_on": [],
                        "status": "open",
                    }
                ),
                encoding="utf-8",
            )
            rc, out = self.run_gate(root)
            self.assertNotEqual(rc, 0, f"PR gate ignored invalid file in collab/segments/!\n{out}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
