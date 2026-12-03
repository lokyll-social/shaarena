#!/usr/bin/env python3
"""SHA Arena — wall piece checker.

A wall is a proof that a direction is dead (pieces/<id>/check.py). The
proof itself is read by humans and critics; this checker runs the
piece's check script, which must numerically or symbolically verify the
proof's load-bearing claims (identities, inductions, exhaustive cases)
and exit 0 with a JSON summary whose "pass" field is true.

Prints VERIFIED or REJECTED with the check output. Exit 0 iff VERIFIED.
"""
import json, os, subprocess, sys

def main():
    if len(sys.argv) != 2:
        print('usage: verify_wall.py pieces/<piece-id>'); return 2
    pdir = sys.argv[1]
    pj_path = os.path.join(pdir, 'piece.json')
    try:
        piece = json.load(open(pj_path))
    except Exception as e:
        print(f'REJECTED: cannot read {pj_path}: {e}'); return 1
    if piece.get('kind') != 'wall':
        print(f"REJECTED: kind is {piece.get('kind')!r}, not 'wall'"); return 1
    script = os.path.join(pdir, piece.get('script', 'check.py'))
    if not os.path.exists(script):
        print(f'REJECTED: check script {script} missing'); return 1
    proc = subprocess.run([sys.executable, script],
                          capture_output=True, text=True, timeout=1200)
    out = {}
    if proc.stdout.strip():
        for candidate in (proc.stdout.strip(),
                          proc.stdout.strip().splitlines()[-1]):
            try:
                out = json.loads(candidate); break
            except Exception:
                continue
    if proc.returncode != 0 or out.get('pass') is not True:
        print(f'REJECTED: wall check failed (exit {proc.returncode})')
        print(proc.stdout.strip()[-800:])
        print(proc.stderr.strip()[-400:])
        return 1
    print(f"VERIFIED wall {piece['id']}: {piece.get('title', '')}")
    print(proc.stdout.strip())
    return 0

if __name__ == '__main__':
    sys.exit(main())
