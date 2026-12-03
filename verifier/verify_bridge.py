#!/usr/bin/env python3
"""SHA Arena — bridge piece checker.

A bridge is a construction (pieces/<id>/construct.py) that, given a fresh
target chaining value and a seed, produces message words for an r-step
preimage. This checker:

  1. reads pieces/<id>/piece.json (kind must be "bridge"),
  2. generates FRESH random targets the author never saw,
  3. runs the construction on each target,
  4. independently verifies, with this file's own SHA-256 step code:
     - the forward compression from the standard IV over the produced
       words lands exactly on the target (feed-forward included),
     - the produced words satisfy the message-expansion recurrence at
       every t >= 16 (all residuals zero — a true preimage, not a
       free-schedule fit),
  5. checks the declared freedom_bits against the construction's own
     reported free-parameter count (free_params x 32).

Prints VERIFIED or REJECTED with the evidence. Exit 0 iff VERIFIED.
The construction may need z3 (pip install z3-solver); this checker does
not — it only runs the construction and checks its output.
"""
import json, os, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify import H0, K, M32, rotr  # the arena's own FIPS 180-4 primitives

S1 = lambda x: rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)
S0 = lambda x: rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)
s0 = lambda x: rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
s1 = lambda x: rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)
ch = lambda e, f, g: (e & f) ^ ((~e & M32) & g)
mj = lambda a, b, c: (a & b) ^ (a & c) ^ (b & c)

TRIALS = 3

def forward_with_W(state, W, rounds):
    a, b, c, d, e, f, g, h = state
    for t in range(rounds):
        t1 = (h + S1(e) + ch(e, f, g) + K[t] + W[t]) & M32
        t2 = (S0(a) + mj(a, b, c)) & M32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
    return [(x + y) & M32 for x, y in zip(state, (a, b, c, d, e, f, g, h))]

def expansion_residuals(W):
    res = []
    for t in range(16, len(W)):
        exp_wt = (s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16]) & M32
        res.append((W[t] - exp_wt) & M32)
    return res

def main():
    if len(sys.argv) != 2:
        print('usage: verify_bridge.py pieces/<piece-id>'); return 2
    pdir = sys.argv[1]
    pj_path = os.path.join(pdir, 'piece.json')
    try:
        piece = json.load(open(pj_path))
    except Exception as e:
        print(f'REJECTED: cannot read {pj_path}: {e}'); return 1
    if piece.get('kind') != 'bridge':
        print(f"REJECTED: kind is {piece.get('kind')!r}, not 'bridge'"); return 1
    script = os.path.join(pdir, piece.get('script', 'construct.py'))
    if not os.path.exists(script):
        print(f'REJECTED: construction script {script} missing'); return 1
    rounds = piece.get('rounds')
    if not isinstance(rounds, int) or not (1 <= rounds <= 64):
        print(f'REJECTED: bad rounds field {rounds!r}'); return 1

    import random
    rng = random.Random()  # system entropy: targets the author never saw
    evidence = []
    for trial in range(TRIALS):
        target = [rng.getrandbits(32) for _ in range(8)]
        thex = b''.join(w.to_bytes(4, 'big') for w in target).hex()
        seed = rng.getrandbits(48)
        proc = subprocess.run(
            [sys.executable, script, '--target', thex, '--seed', str(seed)],
            capture_output=True, text=True, timeout=600)
        if proc.returncode != 0:
            print(f'REJECTED: construction failed on trial {trial}: '
                  f'{proc.stdout.strip()} {proc.stderr.strip()[-400:]}')
            return 1
        try:
            out = json.loads(proc.stdout.strip().splitlines()[-1])
            W = out['W']
        except Exception as e:
            print(f'REJECTED: unparseable construction output: {e}'); return 1
        if len(W) != rounds or any(not isinstance(w, int) or w < 0 or w > M32 for w in W):
            print(f'REJECTED: W must be {rounds} 32-bit words'); return 1
        got = forward_with_W(list(H0), W, rounds)
        if got != target:
            print(f'REJECTED: trial {trial}: forward compression misses the target')
            return 1
        res = expansion_residuals(W)
        if any(r != 0 for r in res):
            print(f'REJECTED: trial {trial}: nonzero expansion residuals {res}')
            return 1
        declared = piece.get('freedom_bits')
        reported = out.get('freedom_bits')
        nfree = len(out.get('free_params', []))
        if reported != declared or (nfree and reported != 32 * nfree):
            print(f'REJECTED: freedom mismatch — piece declares {declared}, '
                  f'construction reports {reported} with {nfree} free params')
            return 1
        evidence.append(f'trial {trial}: target hit, residuals all zero, '
                        f'freedom {reported} bits, retries {out.get("retries")}')
    print(f"VERIFIED bridge {piece['id']}: {rounds}-step preimage construction "
          f"on {TRIALS} fresh targets")
    for line in evidence:
        print('  ' + line)
    return 0

if __name__ == '__main__':
    sys.exit(main())
