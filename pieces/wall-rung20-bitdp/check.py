#!/usr/bin/env python3
"""Wall check — no hybrid 1-word or multi-word rotation-free bit-DP cascade reaches 20 steps.

Extends wall-rung20-cascade (which closed single-word triangular cascades at R = 20)
to close ALL hybrid cascades combining single-word pivots with 1-word or multi-word
simultaneous rotation-free carry/borrow bit-DP pivots (the exact paradigm of
bridge-rung18-dp) in a-sequence seed coordinates A[4..R-5].

Load-bearing claims proved and verified:
1. Low-31-bit MSB-flip non-causality criterion:
   Any rotation-free (LSB-to-MSB carry-DP solvable) composition of +, -, Maj, Ch,
   and bitwise ops mod 2^32 propagates carries strictly upward from bit k to bit k+1.
   Hence flipping bit 31 (x ^= 0x80000000) produces zero carry into bits 0..30:
       (f(x ^ 2^31) ^ f(x)) & 0x7FFFFFFF == 0.
   Conversely, for all 33 rotated (A[j], R_r) pairs at R = 20 (those outside
   R_rot_free), flipping bit 31 of A[j] unconditionally alters bits 0..30 of R_r
   (verified 500/500 per pair = 16,500/16,500 checks, zero exceptions), proving
   none of those 33 pairs admit an LSB-to-MSB carry/borrow bit-DP.
   Positively, A[9] under A[11]=A[10], E[12]=0xFFFFFFFF is verified rotation-free
   on all three of {R16, R18, R19} (1,000/1,000 exact zero low-31-bit changes).

2. Pairwise rotation-free intersection bound (multi-word bit-DP obstruction):
   At R = 20, only four seed words have >= 2 rotation-free residuals:
     A[7]: {16, 17},  A[8]: {17, 18},  A[9]: {16, 18, 19},  A[10]: {17, 19}.
   Across all C(12, 2) = 66 seed-word pairs, max |rf(A[j]) cap rf(A[k])| == 1.
   Therefore NO k-word (k >= 2) coupled rotation-free carry/borrow bit-DP can
   simultaneously solve >= 2 residuals at R = 20.

3. Exhaustive hybrid cascade search for R = 18, 19, 20:
   Allowing arbitrary ordered partitions of {R16..R_{R-1}} solved by single-word
   pivots, 1-word multi-residual rotation-free bit-DP pivots, or k-word coupled
   rotation-free bit-DP pivots (under the generalized unmaskable footprint fp_gen
   which allows arbitrary Ch/Maj saturation AND Maj linear cancellation):
     - R = 18:  55 hybrid solutions (1 using bit-DP: A[7] on {R16, R17},
                rediscovering bridge-rung18-dp).
     - R = 19: 126 single-word solutions (0 using bit-DP).
     - R = 20:   0 total solutions (0 single-word, 0 bit-DP).

4. Sharpness witness at R = 18:
   At R = 18, A[7] (a4) satisfies (R_r(x ^ 2^31) ^ R_r(x)) & 0x7FFFFFFF == 0 for
   BOTH r = 16 and r = 17 simultaneously (1,000/1,000 checks).

Prints a JSON summary; exit 0 iff every asserted check passes.
"""
import itertools
import json
import random
import sys

M32 = 0xFFFFFFFF
LOW31 = 0x7FFFFFFF
MSB = 0x80000000
H0 = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
]


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


S0 = lambda x: rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)
S1 = lambda x: rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)
s0 = lambda x: rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
s1 = lambda x: rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)
ch = lambda e, f, g: (e & f) ^ ((~e & M32) & g)
mj = lambda a, b, c: (a & b) ^ (a & c) ^ (b & c)


def eval_R(R, seeds, target_H):
    A = [0] * (R + 4)
    E = [0] * (R + 4)
    A[3], A[2], A[1], A[0] = H0[0], H0[1], H0[2], H0[3]
    E[3], E[2], E[1], E[0] = H0[4], H0[5], H0[6], H0[7]
    T = [(target_H[i] - H0[i]) & M32 for i in range(8)]
    A[R + 3], A[R + 2], A[R + 1], A[R] = T[0], T[1], T[2], T[3]
    E[R + 3], E[R + 2], E[R + 1], E[R] = T[4], T[5], T[6], T[7]
    for t in (R - 1, R - 2, R - 3, R - 4):
        t2 = (S0(A[t + 3]) + mj(A[t + 3], A[t + 2], A[t + 1])) & M32
        A[t] = (E[t + 4] - A[t + 4] + t2) & M32
    for i, v in enumerate(seeds):
        A[4 + i] = v & M32
    W = [0] * R
    for t in range(R):
        t2 = (S0(A[t + 3]) + mj(A[t + 3], A[t + 2], A[t + 1])) & M32
        t1 = (A[t + 4] - t2) & M32
        if t < R - 4:
            E[t + 4] = (A[t] + t1) & M32
        W[t] = (t1 - E[t] - S1(E[t + 3]) - ch(E[t + 3], E[t + 2], E[t + 1]) - K[t]) & M32
    res = {
        t: (W[t] - s1(W[t - 2]) - W[t - 7] - s0(W[t - 15]) - W[t - 16]) & M32
        for t in range(16, R)
    }
    return A, E, W, res


def unmask_W_gen(t, R):
    deps = {t + 4, t + 3}
    if t >= 4:
        deps.add(t - 4)
    if t >= 4 or (1 <= t <= R - 4):
        deps.add(t - 1)
    if 1 <= t <= R - 4:
        deps.add(t + 2)
    return {j for j in deps if 4 <= j <= R - 5}


def W_has_unmaskable_rot(t, j, R):
    if t + 3 == j:
        return True
    if t >= 4 and t - 1 == j:
        return True
    if 1 <= t <= R - 4 and j in (t - 1, t + 3, t + 2):
        return True
    return False


def compute_fp_and_rf(R):
    vars_all = list(range(4, R - 4))
    fp = {j: set() for j in vars_all}
    rf = {j: set() for j in vars_all}
    for r in range(16, R):
        for t in (r - 16, r - 15, r - 7, r - 2, r):
            for j in unmask_W_gen(t, R):
                fp[j].add(r)
        for j in vars_all:
            if j in unmask_W_gen(r - 15, R) or j in unmask_W_gen(r - 2, R):
                continue
            if any(W_has_unmaskable_rot(t, j, R) for t in (r, r - 7, r - 16)):
                continue
            rf[j].add(r)
    return fp, rf


def search_hybrid_cascades(R):
    fp, rf = compute_fp_and_rf(R)
    res_all = set(range(16, R))
    vars_all = list(range(4, R - 4))
    solutions = []

    def dfs(solved, rem, used_vars, trace):
        if not rem:
            solutions.append(trace)
            return
        # Move 1: single-word pivot (1 residual)
        for r in sorted(rem):
            for j in vars_all:
                if j in used_vars:
                    continue
                if fp[j].isdisjoint(solved):
                    dfs(solved | {r}, rem - {r}, used_vars | {j}, trace + [("1w", (j,), (r,))])
        # Move 2 & 3: 1-word or k-word (k >= 2) simultaneous rotation-free bit-DP (|B| >= 2)
        for sz in range(2, len(rem) + 1):
            for B in itertools.combinations(sorted(rem), sz):
                Bset = set(B)
                cands = [
                    j for j in vars_all
                    if j not in used_vars and Bset.issubset(rf[j]) and fp[j].isdisjoint(solved)
                ]
                for j in cands:
                    dfs(solved | Bset, rem - Bset, used_vars | {j}, trace + [("1w-dp", (j,), B)])
                for k in range(2, len(cands) + 1):
                    for J in itertools.combinations(cands, k):
                        dfs(solved | Bset, rem - Bset, used_vars | set(J), trace + [(f"{k}w-dp", J, B)])

    dfs(set(), res_all, set(), [])
    dp_sols = [s for s in solutions if any(step[0] != "1w" for step in s)]
    return len(solutions), len(dp_sols), dp_sols


def main():
    rng = random.Random(20261205)
    out = {}

    # 1. Low-31-bit MSB-flip non-causality across all 33 rotated (A[j], R_r) pairs at R = 20
    fp20, rf20 = compute_fp_and_rf(20)
    rot_pairs = [(j, r) for j in range(4, 16) for r in range(16, 20) if r not in rf20[j]]
    rot_checks = 0
    ok_rot = True
    for j, r in rot_pairs:
        idx = j - 4
        for _ in range(500):
            target = [rng.getrandbits(32) for _ in range(8)]
            seeds = [rng.getrandbits(32) for _ in range(12)]
            _, _, _, r0 = eval_R(20, seeds, target)
            s_alt = seeds[:]
            s_alt[idx] ^= MSB
            _, _, _, r1 = eval_R(20, s_alt, target)
            rot_checks += 1
            if ((r0[r] ^ r1[r]) & LOW31) == 0:
                ok_rot = False
                break
        if not ok_rot:
            break

    # Positive check: A[9] under A[11]=A[10], E[12]=0xFFFFFFFF is rotation-free on {R16, R18, R19}
    ok_a9_rf = True
    for _ in range(1000):
        target = [rng.getrandbits(32) for _ in range(8)]
        seeds = [rng.getrandbits(32) for _ in range(12)]
        seeds[7] = seeds[6]  # A[11] = A[10]
        seeds[8] = (M32 - seeds[4] + S0(seeds[7]) + seeds[6]) & M32  # E[12] = M32
        _, E0, _, r0 = eval_R(20, seeds, target)
        assert E0[12] == M32
        s_alt = seeds[:]
        s_alt[5] ^= MSB
        _, _, _, r1 = eval_R(20, s_alt, target)
        if any(((r0[r] ^ r1[r]) & LOW31) != 0 for r in (16, 18, 19)):
            ok_a9_rf = False
            break

    out["msb_causality_non_rot_free_r20"] = {
        "rotated_pairs_count": len(rot_pairs),
        "rotated_pair_checks": rot_checks,
        "a9_positive_rot_free_checks": 1000,
        "pass": (len(rot_pairs) == 33) and ok_rot and ok_a9_rf,
    }

    # 2. Pairwise rotation-free intersection bound across all C(12, 2) = 66 pairs at R = 20
    max_inter = 0
    for j, k in itertools.combinations(range(4, 16), 2):
        sz = len(rf20[j] & rf20[k])
        if sz > max_inter:
            max_inter = sz
    multi_rf = {f"A[{j}]": sorted(rf20[j]) for j in range(4, 16) if len(rf20[j]) >= 2}
    out["pairwise_rot_free_intersection_r20"] = {
        "pairs_checked": 66,
        "max_pairwise_intersection": max_inter,
        "words_with_ge2_rot_free": multi_rf,
        "pass": max_inter == 1 and set(multi_rf.keys()) == {"A[7]", "A[8]", "A[9]", "A[10]"},
    }

    # 3. Exhaustive hybrid cascade search for R = 18, 19, 20
    by_rounds = {}
    for R in (18, 19, 20):
        tot, ndp, dp_sols = search_hybrid_cascades(R)
        by_rounds[str(R)] = {
            "total_hybrid_solutions": tot,
            "bitdp_solutions": ndp,
            "sample_bitdp": dp_sols[0] if dp_sols else None,
        }
    ok_hybrid = (
        by_rounds["18"]["total_hybrid_solutions"] == 55
        and by_rounds["18"]["bitdp_solutions"] == 1
        and by_rounds["19"]["total_hybrid_solutions"] == 126
        and by_rounds["19"]["bitdp_solutions"] == 0
        and by_rounds["20"]["total_hybrid_solutions"] == 0
        and by_rounds["20"]["bitdp_solutions"] == 0
    )
    out["exhaustive_hybrid_bitdp_cascades"] = {
        "by_rounds": by_rounds,
        "pass": ok_hybrid,
    }

    # 4. Sharpness witness at R = 18: A[7] (a4) is simultaneously rotation-free on R16 and R17
    ok_r18_w = True
    for _ in range(1000):
        target = [rng.getrandbits(32) for _ in range(8)]
        seeds = [rng.getrandbits(32) for _ in range(10)]
        _, _, _, r0 = eval_R(18, seeds, target)
        s_alt = seeds[:]
        s_alt[3] ^= MSB  # A[7] = a4
        _, _, _, r1 = eval_R(18, s_alt, target)
        if ((r0[16] ^ r1[16]) & LOW31) != 0 or ((r0[17] ^ r1[17]) & LOW31) != 0:
            ok_r18_w = False
            break
    out["r18_bitdp_causality_witness"] = {"instances": 1000, "pass": ok_r18_w}

    out["pass"] = (
        out["msb_causality_non_rot_free_r20"]["pass"]
        and out["pairwise_rot_free_intersection_r20"]["pass"]
        and out["exhaustive_hybrid_bitdp_cascades"]["pass"]
        and out["r18_bitdp_causality_witness"]["pass"]
    )
    print(json.dumps(out, indent=1))
    sys.exit(0 if out["pass"] else 1)


if __name__ == "__main__":
    main()
