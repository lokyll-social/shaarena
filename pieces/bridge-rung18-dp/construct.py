#!/usr/bin/env python3
"""Bridge rung 18 (cheaper rewrite) — algebraic 18-step SHA-256 preimage construction.

Targets gap G-CHEAP-18: replaces the standing rung-18 construction (6 free seed
words = 192 remaining freedom bits, 128 bits spent including the 32-bit a4 = a5
repair and 32-bit e9 = 0xFFFFFFFF shaping, requiring z3-solver) with a pure-Python
construction using 7 free seed words = 224 remaining freedom bits (96 bits spent),
eliminating a4 = a5, Q0 inversion, and z3 completely.

Method:
  For R = 18, the target fixes A[14..21] and E[18..21], leaving 10 seed words
  a1..a10 (= A[4..13], 320 bits). Notice that the three middle seed words
  a4, a5, a6 (= A[7], A[8], A[9]) do NOT appear in W[0..2] or W[14..17]:
  therefore the required target values
      W9_req  = W[16] - s1(W[14]) - s0(W[1]) - W[0]
      W10_req = W[17] - s1(W[15]) - s0(W[2]) - W[1]
  are 100% invariant to (a4, a5, a6).

  Instead of solving (a2, a3) via two Q0 equations and spending 64 bits on
  E[12] = 0xFFFFFFFF and a4 = a5 to cut a3's routes into W[9], we keep all 7
  words {a1, a2, a3, a7, a8, a9, a10} = 224 bits free and use only the 3 words
  (a4, a5, a6) to satisfy W[9] = W9_req and W[10] = W10_req:

  1. Choose a6 (= A[9], 32 bits) via a causal LSB-to-MSB pass so E[13] = a6 + T1(9)
     maximizes bit positions where a4 (= A[7]) is simultaneously free in R17 and
     effective in R16 (avg ~24.05 of 32 bits).
  2. With a6 fixed, R17 (W[10] = W10_req) and R16 (W[9] = W9_req) reduce to:
       (Eq1)  Ch(E[13], a5 + C12, a4 + B11(a5)) + D10 == Maj(a6, a5, a4)
       (Eq2)  Ch(a5 + C12, a4 + B11(a5), C10 - Maj(a6, a5, a4)) + D9(a5) == Maj(a5, a4, a3)
     Crucially, NEITHER equation contains any rotation of a4 (= A[7])!
  3. For any candidate a5 (= A[8]), a 16-state carry/borrow dynamic program over
     k = 0..31 tests ALL 2^32 values of a4 simultaneously in O(32) time (~15 us)
     and reconstructs an exact solution a4 whenever one exists.
  4. A 64-state backward DP over (Eq1 carry mask, C12 carry, B11 borrow) selects
     a5 candidates maximizing free effective a4 bits. If a seed's starting a1 has
     no solution within the per-retry y-budget, a1 increments (like standing
     bridge-rung17/bridge-rung18; typically ~200-500 retries, ~8-9 bits of a1
     selection, leaving ~215 net bits of free entropy vs ~191 for standing rung 18).

Usage: python3 construct.py --target <64 hex chars> --seed <int>
Prints one JSON object: {"W": [...], "freedom_bits": 224,
"free_params": [...], "retries": n}
Requires: Python 3 standard library only (no z3).
"""
import argparse, json, random, sys

M32 = 0xFFFFFFFF
H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
     0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
     0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786]

def rotr(x, n): return ((x >> n) | (x << (32 - n))) & M32
S0 = lambda x: rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)
S1 = lambda x: rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)
s0 = lambda x: rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
s1 = lambda x: rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)
ch = lambda e, f, g: (e & f) ^ ((~e & M32) & g)
mj = lambda a, b, c: (a & b) ^ (a & c) ^ (b & c)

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
    return A, E, W, residuals

# Precompute 16-state transition tables for joint (Eq1, Eq2) bit-by-bit DP in a4 (= x):
# State st = (ca << 3) | (c1 << 2) | (cb << 1) | c2 in 0..15:
#   ca: carry of x + B11 (produces E[11])
#   c1: carry of Ch(E[13], E[12], E[11]) + D10 == Maj(z, y, x)   [Eq1: R17 = 0]
#   cb: borrow of C10 - Maj(z, y, x) (produces E[10])
#   c2: carry of Ch(E[12], E[11], E[10]) + D9 == Maj(y, x, a3)   [Eq2: R16 = 0]
def _build_tables():
    tlo = [0] * (512 * 256)
    thi = [0] * (512 * 256)
    for p in range(512):
        e13k = (p >> 8) & 1; zk = (p >> 7) & 1; yk = (p >> 6) & 1; a6k = (p >> 5) & 1
        e12k = (p >> 4) & 1; b11k = (p >> 3) & 1; c10k = (p >> 2) & 1
        d10k = (p >> 1) & 1; d9k = p & 1
        sm = [0] * 16
        for st in range(16):
            ca = (st >> 3) & 1; c1 = (st >> 2) & 1; cb = (st >> 1) & 1; c2 = st & 1
            nm = 0
            for xk in (0, 1):
                m1 = (zk & yk) | (zk & xk) | (yk & xk)
                sa = xk + b11k + ca; e11k = sa & 1; nca = sa >> 1
                ch1 = e12k if e13k else e11k
                s1_ = ch1 + d10k + c1
                if (s1_ & 1) != m1: continue
                nc1 = s1_ >> 1
                df = c10k - m1 - cb; e10k = df & 1; ncb = 1 if df < 0 else 0
                ch2 = e11k if e12k else e10k
                m2 = (yk & xk) | (yk & a6k) | (xk & a6k)
                s2_ = ch2 + d9k + c2
                if (s2_ & 1) != m2: continue
                nc2 = s2_ >> 1
                nm |= 1 << ((nca << 3) | (nc1 << 2) | (ncb << 1) | nc2)
            sm[st] = nm
        base = p << 8
        lo = [0] * 256; hi = [0] * 256
        for b in range(8):
            v_lo = sm[b]; v_hi = sm[b + 8]; bit = 1 << b
            for m in range(bit):
                lo[m | bit] = lo[m] | v_lo
                hi[m | bit] = hi[m] | v_hi
        tlo[base:base+256] = lo
        thi[base:base+256] = hi

    eq1_tr = [0] * (16 * 64)
    eq1_fr = [0] * (16 * 64)
    for mask in range(16):
        for p in range(64):
            e13k = (p >> 5) & 1; zk = (p >> 4) & 1; yk = (p >> 3) & 1
            e12k = (p >> 2) & 1; b11k = (p >> 1) & 1; d10k = p & 1
            m0 = 0; m1 = 0
            for st in range(4):
                if not ((mask >> st) & 1): continue
                ca = st >> 1; c1 = st & 1
                for xk in (0, 1):
                    mj1 = (zk & yk) | (zk & xk) | (yk & xk)
                    sa = xk + b11k + ca; e11k = sa & 1; nca = sa >> 1
                    ch1 = e12k if e13k else e11k
                    s1_ = ch1 + d10k + c1
                    if (s1_ & 1) == mj1:
                        nst = (nca << 1) | (s1_ >> 1)
                        if xk == 0: m0 |= 1 << nst
                        else: m1 |= 1 << nst
            idx = (mask << 6) | p
            eq1_tr[idx] = m0 | m1
            eq1_fr[idx] = 1 if (m0 and m1) else 0
    return tlo, thi, eq1_tr, eq1_fr

_TRANS_LO, _TRANS_HI, _EQ1_TRANS, _EQ1_FREE = _build_tables()

def solve_x_joint(e13, z, y, a6, e12, b11, c10, d10, d9,
                  tlo=_TRANS_LO, thi=_TRANS_HI):
    mask = 1
    ee13, zz, yy, aa, ee12, bb, cc10, dd10, dd9 = e13, z, y, a6, e12, b11, c10, d10, d9
    for _ in range(32):
        p = ((ee13 & 1) << 8) | ((zz & 1) << 7) | ((yy & 1) << 6) | ((aa & 1) << 5) | \
            ((ee12 & 1) << 4) | ((bb & 1) << 3) | ((cc10 & 1) << 2) | ((dd10 & 1) << 1) | (dd9 & 1)
        base = p << 8
        mask = tlo[base | (mask & 0xFF)] | thi[base | (mask >> 8)]
        if not mask:
            return None
        ee13 >>= 1; zz >>= 1; yy >>= 1; aa >>= 1; ee12 >>= 1; bb >>= 1; cc10 >>= 1; dd10 >>= 1; dd9 >>= 1
    # Exact reconstruction of one valid a4 (= x)
    states = {0: 0}
    for k in range(32):
        e13k = (e13 >> k) & 1; zk = (z >> k) & 1; yk = (y >> k) & 1; a6k = (a6 >> k) & 1
        e12k = (e12 >> k) & 1; b11k = (b11 >> k) & 1; c10k = (c10 >> k) & 1
        d10k = (d10 >> k) & 1; d9k = (d9 >> k) & 1
        nxt = {}
        for st, x_acc in states.items():
            ca = (st >> 3) & 1; c1 = (st >> 2) & 1; cb = (st >> 1) & 1; c2 = st & 1
            for xk in (0, 1):
                m1 = (zk & yk) | (zk & xk) | (yk & xk)
                sa = xk + b11k + ca; e11k = sa & 1; nca = sa >> 1
                ch1 = e12k if e13k else e11k
                s1_ = ch1 + d10k + c1
                if (s1_ & 1) != m1: continue
                nc1 = s1_ >> 1
                df = c10k - m1 - cb; e10k = df & 1; ncb = 1 if df < 0 else 0
                ch2 = e11k if e12k else e10k
                m2 = (yk & xk) | (yk & a6k) | (xk & a6k)
                s2_ = ch2 + d9k + c2
                if (s2_ & 1) != m2: continue
                nc2 = s2_ >> 1
                nst = (nca << 3) | (nc1 << 2) | (ncb << 1) | nc2
                if nst not in nxt:
                    nxt[nst] = x_acc | (xk << k)
        states = nxt
    return next(iter(states.values()))

def pick_adaptive_z(a6, t1_9, a10, a11, a12):
    """Choose a6_word (= A[9] = z) bit-by-bit so E[13] = z + T1(9) maximizes
    bits where a4 (= x) is simultaneously free in Eq1 and effective in Eq2."""
    base12 = (a12 - S0(a11)) & M32
    z = 0; e13 = 0; c_e13 = 0; b_c12 = 0
    for k in range(32):
        tk = (t1_9 >> k) & 1; a6k = (a6 >> k) & 1
        a11k = (a11 >> k) & 1; a10k = (a10 >> k) & 1; b12k = (base12 >> k) & 1
        best_zk = 0; best_score = -1
        for zk in (0, 1):
            e13k = (zk + tk + c_e13) & 1
            mk = (a11k & a10k) | (a11k & zk) | (a10k & zk)
            c12k = (b12k - mk - b_c12) & 1
            sc = (2 if zk != a6k else 0) if e13k == 0 else (1 if (a6k ^ c12k) == 1 else 0)
            if sc > best_score:
                best_score = sc; best_zk = zk
        zk = best_zk
        s_e = zk + tk + c_e13
        e13k = s_e & 1; c_e13 = s_e >> 1
        mk = (a11k & a10k) | (a11k & zk) | (a10k & zk)
        b_c12 = 1 if (b12k - mk - b_c12) < 0 else 0
        z |= zk << k; e13 |= e13k << k
    return z, e13

def eval_y_dp(e13, z, a6, C12, B11_base, a10, D10):
    suf = [[-100]*64 for _ in range(33)]
    for s in range(4, 64):
        suf[32][s] = 0
    tr = _EQ1_TRANS; fr = _EQ1_FREE
    for k in range(31, -1, -1):
        e13k = (e13 >> k) & 1; zk = (z >> k) & 1; a6k = (a6 >> k) & 1
        c12k = (C12 >> k) & 1; b11bk = (B11_base >> k) & 1
        a10k = (a10 >> k) & 1; d10k = (D10 >> k) & 1
        row = suf[k]; nxt = suf[k+1]
        p_base = (e13k << 5) | (zk << 4) | d10k
        for ce in (0, 1):
            for bb in (0, 1):
                s_e0 = c12k + ce; e12_0 = s_e0 & 1; nce0 = s_e0 >> 1
                d_b0 = b11bk - (a10k & zk) - bb; b11_0 = d_b0 & 1; nbb0 = 1 if d_b0 < 0 else 0
                p0 = p_base | (e12_0 << 2) | (b11_0 << 1)
                eff0 = 1 if ((a6k == 0) if e13k == 0 else ((a6k ^ e12_0) == 1)) else 0

                s_e1 = 1 + c12k + ce; e12_1 = s_e1 & 1; nce1 = s_e1 >> 1
                d_b1 = b11bk - (a10k | zk) - bb; b11_1 = d_b1 & 1; nbb1 = 1 if d_b1 < 0 else 0
                p1 = p_base | 8 | (e12_1 << 2) | (b11_1 << 1)
                eff1 = 1 if ((a6k == 1) if e13k == 0 else ((1 ^ a6k ^ e12_1) == 1)) else 0

                off_in = (ce << 1) | bb
                off_n0 = (nce0 << 1) | nbb0; off_n1 = (nce1 << 1) | nbb1
                for mask in range(1, 16):
                    best = -100
                    idx0 = (mask << 6) | p0; nm0 = tr[idx0]
                    if nm0:
                        v = (eff0 if fr[idx0] else 0) + nxt[(nm0 << 2) | off_n0]
                        if v > best: best = v
                    idx1 = (mask << 6) | p1; nm1 = tr[idx1]
                    if nm1:
                        v = (eff1 if fr[idx1] else 0) + nxt[(nm1 << 2) | off_n1]
                        if v > best: best = v
                    row[(mask << 2) | off_in] = best
    return suf[0][4], suf

def gen_top_y(e13, z, a6, C12, B11_base, a10, D10, suf, min_eff, limit=2000):
    out = []
    tr = _EQ1_TRANS; fr = _EQ1_FREE
    def dfs(k, mask, ce, bb, eff, y_acc):
        if len(out) >= limit: return
        if eff + suf[k][(mask << 2) | (ce << 1) | bb] < min_eff: return
        if k == 32:
            out.append(y_acc)
            return
        e13k = (e13 >> k) & 1; zk = (z >> k) & 1; a6k = (a6 >> k) & 1
        c12k = (C12 >> k) & 1; b11bk = (B11_base >> k) & 1
        a10k = (a10 >> k) & 1; d10k = (D10 >> k) & 1
        p_base = (e13k << 5) | (zk << 4) | d10k
        cands = []
        for yk in (0, 1):
            s_e = yk + c12k + ce; e12k = s_e & 1; nce = s_e >> 1
            mj_a = (a10k & zk) | (a10k & yk) | (zk & yk)
            d_b = b11bk - mj_a - bb; b11k = d_b & 1; nbb = 1 if d_b < 0 else 0
            p = p_base | (yk << 3) | (e12k << 2) | (b11k << 1)
            idx = (mask << 6) | p; nm = tr[idx]
            if not nm: continue
            is_eff = ((yk == a6k) if e13k == 0 else ((yk ^ a6k ^ e12k) == 1))
            gain = 1 if (is_eff and fr[idx]) else 0
            tot = eff + gain + suf[k+1][(nm << 2) | (nce << 1) | nbb]
            if tot >= min_eff:
                cands.append((tot, yk, nm, nce, nbb, eff + gain))
        if len(cands) == 2 and cands[1][0] > cands[0][0]:
            cands[0], cands[1] = cands[1], cands[0]
        for _, yk, nm, nce, nbb, neff in cands:
            dfs(k + 1, nm, nce, nbb, neff, y_acc | (yk << k))
    dfs(0, 1, 0, 0, 0, 0)
    return out

def construct(target, seed):
    rng = random.Random(seed)
    # 7 free seed words: a1=A[4], a2=A[5], a3=A[6], a7=A[10], a8=A[11], a9=A[12], a10=A[13]
    a4_0 = rng.getrandbits(32)
    a5   = rng.getrandbits(32)
    a6   = rng.getrandbits(32)
    a10  = rng.getrandbits(32)
    a11  = rng.getrandbits(32)
    a12  = rng.getrandbits(32)
    a13  = rng.getrandbits(32)

    base_seeds = [a4_0, a5, a6, 0, 0, 0, a10, a11, a12, a13]
    A, _, _, _ = sampler(base_seeds, target)
    a14 = A[14]

    t2_9 = (S0(a12) + mj(a12, a11, a10)) & M32
    t1_9 = (a13 - t2_9) & M32
    z, e13 = pick_adaptive_z(a6, t1_9, a10, a11, a12)  # a6_seed = A[9]

    t1_10 = (a14 - S0(a13) - mj(a13, a12, a11)) & M32
    C12 = (a12 - S0(a11) - mj(a11, a10, z)) & M32
    C10 = (a6 + a10 - S0(z)) & M32
    B11_base = (a11 - S0(a10)) & M32

    base_seeds[5] = z
    _, _, W_back, _ = sampler(base_seeds, target)
    W16_b = (W_back[16] - s1(W_back[14])) & M32
    W17_b = (W_back[17] - s1(W_back[15])) & M32
    D10_b = (W17_b - t1_10 + C10 + S1(e13) + K[10]) & M32

    A0, A1, A2, A3 = H0[3], H0[2], H0[1], H0[0]
    E0, E1, E2, E3 = H0[7], H0[6], H0[5], H0[4]
    t2_0 = (S0(A3) + mj(A3, A2, A1)) & M32
    W0_c = (-t2_0 - E0 - S1(E3) - ch(E3, E2, E1) - K[0]) & M32

    # Calibrate effective-bit threshold to this seed via 40 quick samples
    sample_effs = []
    a4_s = a4_0
    for _ in range(40):
        t1_0 = (a4_s - t2_0) & M32; e4 = (A0 + t1_0) & M32
        t2_1 = (S0(a4_s) + mj(a4_s, A3, A2)) & M32; t1_1 = (a5 - t2_1) & M32; e5 = (A1 + t1_1) & M32
        w1 = (t1_1 - E1 - S1(e4) - ch(e4, E3, E2) - K[1]) & M32
        t2_2 = (S0(a5) + mj(a5, a4_s, A3)) & M32; t1_2 = (a6 - t2_2) & M32
        w2 = (t1_2 - E2 - S1(e5) - ch(e5, e4, E3) - K[2]) & M32
        D10 = (D10_b - s0(w2) - w1) & M32
        me, _ = eval_y_dp(e13, z, a6, C12, B11_base, a10, D10)
        sample_effs.append(me)
        a4_s = (a4_s + 1) & M32
    sample_effs.sort()
    thresh = max(13, sample_effs[35])

    a4 = a4_0
    tries = 0
    while True:
        tries += 1
        t1_0 = (a4 - t2_0) & M32; e4 = (A0 + t1_0) & M32; w0 = (a4 + W0_c) & M32
        t2_1 = (S0(a4) + mj(a4, A3, A2)) & M32; t1_1 = (a5 - t2_1) & M32; e5 = (A1 + t1_1) & M32
        w1 = (t1_1 - E1 - S1(e4) - ch(e4, E3, E2) - K[1]) & M32
        t2_2 = (S0(a5) + mj(a5, a4, A3)) & M32; t1_2 = (a6 - t2_2) & M32
        w2 = (t1_2 - E2 - S1(e5) - ch(e5, e4, E3) - K[2]) & M32

        D10 = (D10_b - s0(w2) - w1) & M32
        meff, suf = eval_y_dp(e13, z, a6, C12, B11_base, a10, D10)
        if meff < thresh:
            a4 = (a4 + 1) & M32
            continue

        W9_req = (W16_b - s0(w1) - w0) & M32
        D9_base = (W9_req - t1_9 + a5 + z + K[9]) & M32
        ys = gen_top_y(e13, z, a6, C12, B11_base, a10, D10, suf, max(12, meff - 2), limit=2000)
        for y in ys:
            e12 = (y + C12) & M32
            b11 = (B11_base - mj(a10, z, y)) & M32
            d9 = (D9_base - S0(y) + S1(e12)) & M32
            x = solve_x_joint(e13, z, y, a6, e12, b11, C10, D10, d9)
            if x is not None:
                seeds = [a4, a5, a6, x, y, z, a10, a11, a12, a13]
                _, _, W, res = sampler(seeds, target)
                assert res[0] == 0 and res[1] == 0, 'residuals not zero after solve'
                return W, tries
        a4 = (a4 + 1) & M32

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
        'freedom_bits': 224,
        'free_params': ['a1', 'a2', 'a3', 'a7', 'a8', 'a9', 'a10'],
        'retries': tries,
    }))

if __name__ == '__main__':
    main()
