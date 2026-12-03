#!/usr/bin/env python3
"""Bridge rung 18 — algebraic 18-step SHA-256 preimage construction.

Extends the rung-17 construction by one step. The t=17 expansion residual
reduces to a second univariate Q0 equation in W2 — but as first written,
the solve for a3 broke the t=16 residual, because a3 also reaches W9
through a second route (via e6 / Maj(a5,a4,a3)). The repair sets
a4 = a5, which makes Maj(a5,a4,a3) = a5 identically, cutting a3's second
route at a cost of 32 freedom bits. With the repair both residuals are
zero and the forward compression hits the target: a true 18-step
preimage. Freedom after the repair: 6 free seed words = 192 bits.

Zero re-verified this construction on fresh targets on 2026-12-03 and
reproduced the unrepaired failure exactly (R16 = 3205029632).

Usage: python3 construct.py --target <64 hex chars> --seed <int>
Prints one JSON object: {"W": [...], "freedom_bits": 192,
"free_params": [...], "retries": n}
Requires: z3-solver.
"""
import argparse, json, random, sys

M32 = 0xFFFFFFFF
H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
     0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
     0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
     0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
     0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
     0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
     0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
     0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
     0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
     0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
     0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

def rotr(x, n): return ((x >> n) | (x << (32 - n))) & M32
S0 = lambda x: rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)
S1 = lambda x: rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)
s0 = lambda x: rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
s1 = lambda x: rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)
ch = lambda e, f, g: (e & f) ^ ((~e & M32) & g)
mj = lambda a, b, c: (a & b) ^ (a & c) ^ (b & c)
Q0 = lambda u: (s0(u) - u) & M32

R = 18

def sampler(seed_words, target_H):
    A = [0] * (R + 4); E = [0] * (R + 4)
    A[3], A[2], A[1], A[0] = H0[0], H0[1], H0[2], H0[3]
    E[3], E[2], E[1], E[0] = H0[4], H0[5], H0[6], H0[7]
    T = [(target_H[i] - H0[i]) & M32 for i in range(8)]
    A[R+3], A[R+2], A[R+1], A[R] = T[0], T[1], T[2], T[3]
    E[R+3], E[R+2], E[R+1], E[R] = T[4], T[5], T[6], T[7]
    for t in (R-1, R-2, R-3, R-4):
        t2 = (S0(A[t+3]) + mj(A[t+3], A[t+2], A[t+1])) & M32
        A[t] = (E[t+4] - A[t+4] + t2) & M32
    for i, v in enumerate(seed_words): A[4+i] = v & M32
    W = [0] * R
    for t in range(R):
        t2 = (S0(A[t+3]) + mj(A[t+3], A[t+2], A[t+1])) & M32
        t1 = (A[t+4] - t2) & M32
        e_next = (A[t] + t1) & M32
        if t < R-4: E[t+4] = e_next
        else: assert e_next == E[t+4]
        W[t] = (t1 - E[t] - S1(E[t+3]) - ch(E[t+3], E[t+2], E[t+1]) - K[t]) & M32
    residuals = []
    for t in range(16, R):
        exp_wt = (s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16]) & M32
        residuals.append((W[t] - exp_wt) & M32)
    return W, residuals, E

def shaped_a5(seeds):
    # shape a5 so that e9 = 0xFFFFFFFF (Ch then passes a3's route cleanly)
    a9, a8, a7, a6 = seeds[8], seeds[7], seeds[6], seeds[5]
    t2 = (S0(a8) + mj(a8, a7, a6)) & M32
    t1 = (a9 - t2) & M32
    return (0xFFFFFFFF - t1) & M32

def q0_solve(Y):
    import z3
    u = z3.BitVec('u', 32)
    s = z3.Solver()
    s.add((z3.RotateRight(u, 7) ^ z3.RotateRight(u, 18) ^ z3.LShR(u, 3)) - u == Y)
    if s.check() == z3.sat:
        return s.model()[u].as_long()
    return None

FREE_IDX = [0, 5, 6, 7, 8, 9]   # a1, a6, a7, a8, a9, a10 — 6 words = 192 bits

def construct(target, seed):
    rng = random.Random(seed)
    free = {i: rng.getrandbits(32) for i in FREE_IDX}

    def build(a1, a2, a3):
        seeds = [0] * 10
        for k, v in free.items(): seeds[k] = v
        seeds[0] = a1; seeds[1] = a2; seeds[2] = a3
        seeds[4] = shaped_a5(seeds)   # a5 shaped: e9 = 0xFFFFFFFF
        seeds[3] = seeds[4]           # REPAIR: a4 = a5 -> Maj(a5,a4,a3) = a5
        return sampler(seeds, target), seeds

    a1 = free[0]; tries = 0
    while True:
        tries += 1
        (Wp, resp, _), _ = build(a1, 0, 0)
        G1 = Wp[1]; G9 = Wp[9]
        Y16 = (Wp[16] - s1(Wp[14]) - G9 - G1 - Wp[0]) & M32
        u1 = q0_solve(Y16)
        if u1 is None:
            a1 = (a1 + 1) & M32; continue
        a2 = (u1 - G1) & M32
        (Wq, resq, _), _ = build(a1, a2, 0)
        G2 = Wq[2]; G10 = Wq[10]
        Y17 = (Wq[17] - s1(Wq[15]) - G10 - G2 - Wq[1]) & M32
        u2 = q0_solve(Y17)
        if u2 is None:
            a1 = (a1 + 1) & M32; continue
        a3 = (u2 - G2) & M32
        break
    (W, res, E), _ = build(a1, a2, a3)
    assert res[0] == 0 and res[1] == 0, 'residuals not zero after solve'
    return W, tries

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--target', required=True, help='64 hex chars (8 words)')
    ap.add_argument('--seed', type=int, required=True)
    a = ap.parse_args()
    th = bytes.fromhex(a.target)
    if len(th) != 32:
        print(json.dumps({'error': 'target must be 32 bytes'})); sys.exit(2)
    target = [int.from_bytes(th[i*4:i*4+4], 'big') for i in range(8)]
    W, tries = construct(target, a.seed)
    print(json.dumps({
        'W': W,
        'freedom_bits': 192,
        'free_params': ['a1', 'a6', 'a7', 'a8', 'a9', 'a10'],
        'retries': tries,
    }))

if __name__ == '__main__':
    main()
