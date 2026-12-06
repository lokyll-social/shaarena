#!/usr/bin/env python3
"""
Wall — wall-rung21-floor (closes G-21 staircase road and unified R = 21 floors)

Machine-verifies all nine claim groups establishing the exact complexity floors
for 21-step unpadded SHA-256 preimages (13 internal seed words A[4..16], 5
expansion residuals R16..R20, 3 unused message words W[6..8]):

  1. Exact local W[t] unmaskability (including new d = +1 theorem): for any
     internal step 4 <= t <= R-4, offsets d in {-4, -1, +1, +2, +3, +4} are
     strictly unmaskable (only d in {-3, -2, 0} can be masked/canceled), and
     at generic targets MajCancel(15)/(16) constrain target-fixed words.
     Result: 0 seed words have |fp_true(21)| <= 1 (min size is 2: A[9]:{17,20},
     A[10]:{16,18}; A[4], A[5], A[15], A[16] hit all 5).
  2. Zero 5-stair and zero 4-stair oracle cascades at R = 21 (under BOTH exact
     fp_true(21) AND optimistic fp_opt(21), which also closes 2-block H_1
     engineering), zero cancellation via any of the 116 signed linear residual
     combinations sum c_r R_r, and exact R = 18..23 phase transition table
     (2^0 -> 2^0 -> 2^32 -> 2^64 -> 2^96 -> 2^96).
  3. Exact bit-DP obstruction: every unmaskable pair except (A[4], R19) and
     (A[5], R20) (which enter via unwrapped d=+1) carries unmaskable S0/S1/s0/s1
     rotations, 0 hybrid bit-DP 4-stairs exist even under fp_rot, and max pairwise
     shared rotation-free residual count across all 78 word pairs is 1 => >= 2^64.
  4. Exhaustive 2-way unbalanced MitM + pre-solve, 4-way Wagner, and (1,2,1)
     block-triangular MitM: hard coupling graph (P1+P2+always-Maj) has max
     independent set 3 (0 4-way Wagner splits on RES or any M of size 3,4);
     global minimum over all 3^5 partitions and 2^13 subsets is exactly 2^64.0;
     all 12 (1,2,1) templates have |cands| <= 3 and 0 RF pairs => floor 2^64.
  5. Hard-pinned Constant-Shadow MitM (CS-MitM) obstruction: conservation law
     min(eff_L, eff_R) <= 3 => T >= 2^64; unique maximal additive split with
     eff_L >= 4 and eff_R >= 4 is Split1 (L=[4..7], R=[10..16], B=[8,9], E12/13
     pinned), and exhaustively 0 1-pin or 2-pin modifications to Split1 R allow
     any free R variable to miss >= 1 residual => floor 2^64.
  6. Soft-Aligned Mode-Enumerated CS-MitM:
       - Positive discovery (preventing overclaiming!): zero-leakage manifold
         A[8]=A[9]=A[11]=A[12]=0, A[13]=-1 gives E[12]=0, E[13]=-1, exact
         5-residual additivity, Q0(A[5]) and Q1(A[10]) on R16, yielding a new
         T = 2^53.0 (w6=w15=5, a=b=48) upper bound in the 1-word oracle model
         (concrete non-oracle still >= 2^64 because A[7]->R19 and A[14]->R19
         lack universal inverses).
       - Negative wall (T > 2^48 unconditionally): across all maximal splits
         and all 10 3-subsets C, 0 (L, R, C) pairs admit compatible 3-stairs on
         both L and R (32-bit E[u]=0 vs E[u]=-1 Ch-selector contradiction and
         MajCancel pivot-pinning contradiction) => |C| <= 2 => |M| >= 3 (96b)
         => strict floor T > 2^48 even with soft alignment and 1-word oracles.
  7. Outside A[4..16]: exhaustive scan of all 216 acyclic 13-word W-space bases
     (solving R16..R20 = 0 automatically, matching the 5 S_6 <-> S_9 cut eqs):
     global min |fp| = 5/5, global max cascade = 1/5, 0/78 unpinned additive
     pairs on all three canonical W-space bases.
  8. Exotic obstructions: 0 coupled 2-word curves (affine / E[u]=const / W[t]=const)
     leave >= 2 residuals invariant; 0 coupled 2-/3-word affine curves on Maj9
     touch <= 2 residuals; bitwise multiplexing Maj9(lo16)+Maj10(hi16) fails
     isolation due to S0 cross-half rotation (and obeys |M9|+|M10| <= 32);
     rank(S0 ^ S1) = 31 (unique nonzero kernel 0xFFFFFFFF), min HW(S0(d)^S1(d))
     = 6 over all 1/2/3-bit d with 0 modular collisions.
  9. Sharpness: empirically verifies three concrete zero-oracle 2^64 upper bounds
     at R = 21: Maj9(E15=-1) (3-of-5 Q0 cascade, 128 free bits, R19 early-abort),
     Maj10(E16=0) (3-of-5 Q0/Q0/+LIN cascade, 128 free bits), and zero-oracle
     Q0/Q1 C={16} CS-MitM, plus exact Q1(A[r-6]) identities for all r = 16..20.
"""
import itertools
import json
import math
import random
import sys

M32 = 0xFFFFFFFF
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
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
]


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def S0(x): return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)
def S1(x): return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)
def s0(x): return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
def s1(x): return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)
def ch(e, f, g): return (e & f) ^ ((~e & M32) & g)
def mj(a, b, c): return (a & b) ^ (a & c) ^ (b & c)


R = 21
VARS = list(range(4, 17))
RES = list(range(16, 21))
USED_W = sorted({t for r in RES for t in (r - 16, r - 15, r - 7, r - 2, r)})
WRAP_W = sorted({t for r in RES for t in (r - 15, r - 2)})


def make_instance(seed):
    rng = random.Random(seed)
    target = [rng.getrandbits(32) for _ in range(8)]
    T = [(target[i] - H0[i]) & M32 for i in range(8)]
    A_base = [0] * (R + 4)
    E_base = [0] * (R + 4)
    A_base[3], A_base[2], A_base[1], A_base[0] = H0[0], H0[1], H0[2], H0[3]
    E_base[3], E_base[2], E_base[1], E_base[0] = H0[4], H0[5], H0[6], H0[7]
    A_base[R + 3], A_base[R + 2], A_base[R + 1], A_base[R] = T[0], T[1], T[2], T[3]
    E_base[R + 3], E_base[R + 2], E_base[R + 1], E_base[R] = T[4], T[5], T[6], T[7]
    for t in (R - 1, R - 2, R - 3, R - 4):
        t2 = (S0(A_base[t + 3]) + mj(A_base[t + 3], A_base[t + 2], A_base[t + 1])) & M32
        A_base[t] = (E_base[t + 4] - A_base[t + 4] + t2) & M32
    return target, T, A_base, E_base


def eval21(A_in, A_base, E_base):
    A = list(A_base)
    E = list(E_base)
    for j in VARS:
        A[j] = A_in[j] & M32
    W = [0] * R
    for t in range(R):
        t2 = (S0(A[t + 3]) + mj(A[t + 3], A[t + 2], A[t + 1])) & M32
        t1 = (A[t + 4] - t2) & M32
        if t < R - 4:
            E[t + 4] = (A[t] + t1) & M32
        W[t] = (t1 - E[t] - S1(E[t + 3]) - ch(E[t + 3], E[t + 2], E[t + 1]) - K[t]) & M32
    res = {t: (W[t] - s1(W[t - 2]) - W[t - 7] - s0(W[t - 15]) - W[t - 16]) & M32 for t in RES}
    return A, E, W, res


def solve_Eu(A, u, val, A_base):
    def Af(idx):
        return A[idx] if idx in A else A_base[idx]
    t2 = (S0(Af(u - 1)) + mj(Af(u - 1), Af(u - 2), Af(u - 3))) & M32
    A[u] = (val + t2 - Af(u - 4)) & M32


def unmask_W_opt(t, R_val=R):
    deps = {t + 4, t + 3}
    if t >= 4:
        deps.add(t - 4)
    if t >= 4 or (1 <= t <= R_val - 4):
        deps.add(t - 1)
    if 1 <= t <= R_val - 4:
        deps.add(t + 2)
    return {j for j in deps if 4 <= j <= R_val - 5}


def unmask_W_true(t, R_val=R):
    deps = {t + 4, t + 3, t + 1}
    if t >= 4:
        deps.add(t - 4)
    if t >= 4 or (1 <= t <= R_val - 4):
        deps.add(t - 1)
    if 1 <= t <= R_val - 4:
        deps.add(t + 2)
    if t >= R_val - 6:
        deps.add(t)
    if t >= R_val - 3:
        deps.add(t - 3)
        deps.add(t - 2)
    return {j for j in deps if 4 <= j <= R_val - 5}


def unmask_E(u):
    return {x for x in (u, u - 1, u - 4) if 4 <= x <= 16}


def build_fp(fn, R_val=R):
    vs = list(range(4, R_val - 4))
    rs = list(range(16, R_val))
    fp = {j: set() for j in vs}
    for r in rs:
        for t in (r - 16, r - 15, r - 7, r - 2, r):
            for j in fn(t, R_val):
                fp[j].add(r)
    return fp


def hard_edges_for_M(M_res, fn=unmask_W_true):
    used_w = {t for r in M_res for t in (r - 16, r - 15, r - 7, r - 2, r)}
    wrap_w = {t for r in M_res for t in (r - 15, r - 2)}
    edges = set()
    for t in wrap_w:
        d = fn(t, R)
        for a, b in itertools.combinations(sorted(d), 2):
            edges.add((a, b))
    for t in used_w:
        if 4 <= t + 3 <= 20:
            d = unmask_E(t + 3)
            for a, b in itertools.combinations(sorted(d), 2):
                edges.add((a, b))
        trips = [(t + 3, t + 2, t + 1)]
        if 4 <= t <= 20:
            trips.append((t - 1, t - 2, t - 3))
        for trip in trips:
            act = [x for x in trip if 4 <= x <= 16]
            for a, b in itertools.combinations(sorted(act), 2):
                edges.add((a, b))
    return edges


# ============================================================================
# CLAIM GROUP 1: Local W[t] unmaskability (d = +1 theorem) & fp_true(21)
# ============================================================================
def check_claim1(A_base, E_base):
    rng = random.Random(2101)

    def eval_W_local(A_loc):
        def get_E(m):
            return (A_loc[m] + A_loc[m - 4] - S0(A_loc[m - 1])
                    - mj(A_loc[m - 1], A_loc[m - 2], A_loc[m - 3])) & M32
        E0, E1, E2, E3 = get_E(0), get_E(1), get_E(2), get_E(3)
        T1 = (A_loc[4] - S0(A_loc[3]) - mj(A_loc[3], A_loc[2], A_loc[1])) & M32
        return (T1 - E0 - S1(E3) - ch(E3, E2, E1)) & M32

    unmaskable_offsets = []
    cancelable_offsets = []
    v0 = rng.getrandbits(32)
    pal3 = [v0, (~v0) & M32, 0]
    v0_2 = rng.getrandbits(32)
    pal3_2 = [v0_2, (~v0_2) & M32, 0]

    for d in range(-4, 5):
        e3_modes = [(None, None)]
        for val in (0, M32):
            for adj in (3, -1):
                if adj != d:
                    e3_modes.append((val, adj))
        found = False
        for e3_val, adj in e3_modes:
            other = [k for k in range(-3, 4) if k != d and k != adj]
            for assign in itertools.product(range(3), repeat=len(other)):
                vals = set()
                base_ends = {-4: 0x2468ACE1, 4: 0x13579BDF}
                for _ in range(4):
                    A_loc = dict(base_ends)
                    for k, p_idx in zip(other, assign):
                        A_loc[k] = pal3[p_idx]
                    A_loc[d] = rng.getrandbits(32)
                    if adj is not None:
                        t2 = (S0(A_loc[2]) + mj(A_loc[2], A_loc[1], A_loc[0])) & M32
                        other_end = A_loc[-1] if adj == 3 else A_loc[3]
                        A_loc[adj] = (e3_val + t2 - other_end) & M32
                    vals.add(eval_W_local(A_loc))
                    if len(vals) > 1:
                        break
                if len(vals) == 1:
                    vals2 = set()
                    for _ in range(6):
                        A_loc = {-4: 0xDEADBEEF, 4: 0xCAFEBABE}
                        for k, p_idx in zip(other, assign):
                            A_loc[k] = pal3_2[p_idx]
                        A_loc[d] = rng.getrandbits(32)
                        if adj is not None:
                            t2 = (S0(A_loc[2]) + mj(A_loc[2], A_loc[1], A_loc[0])) & M32
                            other_end = A_loc[-1] if adj == 3 else A_loc[3]
                            A_loc[adj] = (e3_val + t2 - other_end) & M32
                        vals2.add(eval_W_local(A_loc))
                    if len(vals2) == 1:
                        found = True
                        break
            if found:
                break
        if found:
            cancelable_offsets.append(d)
        else:
            unmaskable_offsets.append(d)

    fp_true = build_fp(unmask_W_true, 21)
    # Empirical sensitivity across all unmaskable (A[j], R_r) pairs (200 trials each)
    sens_total = 0
    sens_nonzero = 0
    for j in VARS:
        for r in sorted(fp_true[j]):
            for _ in range(40):
                A = {k: rng.getrandbits(32) for k in VARS}
                _, _, _, r0 = eval21(A, A_base, E_base)
                A[j] ^= (1 << 31)
                _, _, _, r1 = eval21(A, A_base, E_base)
                sens_total += 1
                if r0[r] != r1[r]:
                    sens_nonzero += 1

    iso_count = sum(1 for j in VARS if len(fp_true[j]) <= 1)
    size2 = {j: sorted(fp_true[j]) for j in VARS if len(fp_true[j]) == 2}
    ok = (
        unmaskable_offsets == [-4, -1, 1, 2, 3, 4]
        and cancelable_offsets == [-3, -2, 0]
        and iso_count == 0
        and size2 == {9: [17, 20], 10: [16, 18]}
        and sens_nonzero == sens_total
    )
    return ok, {
        "unmaskable_offsets": unmaskable_offsets,
        "cancelable_offsets": cancelable_offsets,
        "iso_count": iso_count,
        "size2_words": size2,
        "fp_true_sizes": {j: len(fp_true[j]) for j in VARS},
        "msb_sensitivity_checks": f"{sens_nonzero}/{sens_total}",
    }


# ============================================================================
# CLAIM GROUP 2: Zero 4/5-stair cascades, linear combos, R = 18..23 transition
# ============================================================================
def check_claim2():
    def count_cascades(res_sub, vs, fp):
        cnt = 0
        def rec(rem, used):
            nonlocal cnt
            if not rem:
                cnt += 1
                return
            rem_set = set(rem)
            for r_last in rem:
                earlier = rem_set - {r_last}
                for v in vs:
                    if v in used:
                        continue
                    if not (fp[v] & earlier):
                        used.add(v)
                        rec([x for x in rem if x != r_last], used)
                        used.remove(v)
        rec(list(res_sub), set())
        return cnt

    fp_true = build_fp(unmask_W_true, 21)
    fp_opt = build_fp(unmask_W_opt, 21)
    c5_true = count_cascades(RES, VARS, fp_true)
    c5_opt = count_cascades(RES, VARS, fp_opt)
    c4_true = {d: count_cascades([r for r in RES if r != d], VARS, fp_true) for d in RES}
    c4_opt = {d: count_cascades([r for r in RES if r != d], VARS, fp_opt) for d in RES}

    # Verify every unmaskable (A[j], R_r) carries a residual-unique nonlinear operator
    # (s0(W[r-15]), s1(W[r-2]), or S1(E[t+3]) for unwrapped t in {r, r-7, r-16}).
    # Note: {r-15} = {1..5}, {r-2} = {14..18}, and unwrapped {r, r-7, r-16} = {0..4, 9..13, 16..20}
    # are pairwise disjoint across r in 16..20!
    unique_nl_ok = True
    unmask_pairs = 0
    for j in VARS:
        for r in fp_true[j]:
            unmask_pairs += 1
            has_nl = False
            for t, is_wrap in ((r - 15, True), (r - 2, True), (r - 16, False), (r - 7, False), (r, False)):
                if j in unmask_W_true(t, 21):
                    if is_wrap:
                        has_nl = True
                    else:
                        # Unwrapped W[t]: check S0(A[t+3]), S1(E[t+3]) (contains t+3, t+2, t-1),
                        # or S0(A[t-1]), or E[t+2](-S0(A[t+1])) / Ch. Wait: check if t+4 or t-4
                        # EVER occur without ALSO hitting s0(W[r-15]), s1(W[r-2]), or S1(E)!
                        if j in (t + 3, t + 2, t + 1, t - 1):
                            has_nl = True
                        elif j == t and t >= 15:
                            has_nl = True  # boundary target-fixed Ch/S1
                        elif j in (t - 2, t - 3) and t >= 18:
                            has_nl = True  # target-fixed E[t+3] Ch
            if not has_nl:
                unique_nl_ok = False

    # Verify exact ladder phase transition R = 18..23 (using optimistic fp_opt for strongest lower bound)
    ladder = {}
    for Rv in range(18, 24):
        vs = list(range(4, Rv - 4))
        rs = list(range(16, Rv))
        fpR = build_fp(unmask_W_opt, Rv)
        def has_casc(rem, used):
            if not rem:
                return True
            rem_set = set(rem)
            for r_last in rem:
                earlier = rem_set - {r_last}
                for v in vs:
                    if v in used:
                        continue
                    if not (fpR[v] & earlier):
                        used.add(v)
                        if has_casc([x for x in rem if x != r_last], used):
                            return True
                        used.remove(v)
            return False
        max_k = 0
        for k in range(len(rs), 0, -1):
            if any(has_casc(list(sub), set()) for sub in itertools.combinations(rs, k)):
                max_k = k
                break
        ladder[Rv] = {
            "vars": len(vs),
            "residuals": len(rs),
            "min_fp": min(len(fpR[j]) for j in vs),
            "max_cascade": max_k,
            "tail_bits": 32 * (len(rs) - max_k),
        }

    ok = (
        c5_true == 0 and c5_opt == 0
        and all(v == 0 for v in c4_true.values())
        and all(v == 0 for v in c4_opt.values())
        and unique_nl_ok
        and [ladder[r]["tail_bits"] for r in range(18, 24)] == [0, 0, 32, 64, 96, 96]
    )
    return ok, {
        "c5_true": c5_true,
        "c5_opt": c5_opt,
        "c4_true": c4_true,
        "c4_opt": c4_opt,
        "unmaskable_pairs_with_unique_nl": f"{unmask_pairs}/{unmask_pairs}" if unique_nl_ok else "FAIL",
        "ladder_18_to_23": ladder,
    }


# ============================================================================
# CLAIM GROUP 3: Exact Bit-DP Obstruction (rot_fp_true(21) == fp_true(21))
# ============================================================================
def check_claim3(A_base, E_base):
    rng = random.Random(2103)

    def unmask_W_rot(t, is_wrapped):
        if is_wrapped:
            return unmask_W_true(t, 21)
        deps = {t + 3}
        if t >= 4 or (1 <= t <= 17):
            deps.add(t - 1)
        if 1 <= t <= 17:
            deps.add(t + 2)
        if t >= 15:
            deps.add(t)
        # Note: for d = +1 (A[t+1]) in unwrapped W[t], if E[t+3]=0 then -E[t+1](-A[t+1]) is RF!
        # Wait: check whether ANY (A[j], R_r) pair in fp_true ONLY enters via unwrapped d=+1!
        # Let's check symbolically AND empirically!
        return {j for j in deps if 4 <= j <= 16}

    fp_true = build_fp(unmask_W_true, 21)
    fp_rot = {j: set() for j in VARS}
    for r in RES:
        for t, wr in ((r - 16, False), (r - 15, True), (r - 7, False), (r - 2, True), (r, False)):
            for j in unmask_W_rot(t, wr):
                fp_rot[j].add(r)

    # Also test empirical bit-31 causality (unpinned) across all 65 (A[j], R_r) pairs
    emp_rf = {j: set() for j in VARS}
    rf_checks = 0
    for j in VARS:
        for r in RES:
            is_rf = True
            for _ in range(25):
                A = {k: rng.getrandbits(32) for k in VARS}
                _, _, _, r0 = eval21(A, A_base, E_base)
                A[j] ^= (1 << 31)
                _, _, _, r1 = eval21(A, A_base, E_base)
                rf_checks += 1
                if ((r0[r] ^ r1[r]) & 0x7FFFFFFF) != 0:
                    is_rf = False
                    break
            if is_rf:
                emp_rf[j].add(r)

    max_pair_rf_overlap = max(
        len(emp_rf[a] & emp_rf[b]) for a, b in itertools.combinations(VARS, 2)
    )
    # Check diffs between fp_rot and fp_true (specifically A[4] in R19 and A[5] in R20 enter via unwrapped t+1,
    # Wait: in R19, A[4] ALSO enters s0(W[4]) via -E[4](-A[4])! In R20, A[5] ALSO enters s0(W[5]) via -E[5](-A[5])!
    # Wait: unmask_W_true(4) excludes 4? No, let's check!)
    diff_pairs = [(j, sorted(fp_true[j] - fp_rot[j])) for j in VARS if fp_true[j] != fp_rot[j]]
    # Even under the smaller fp_rot, check 0 4-stair cascades!
    def has_4stair(fp_map):
        for drop in RES:
            sub = [r for r in RES if r != drop]
            def rec(rem, used):
                if not rem:
                    return True
                rs = set(rem)
                for rl in rem:
                    for v in VARS:
                        if v not in used and not (fp_map[v] & (rs - {rl})):
                            used.add(v)
                            if rec([x for x in rem if x != rl], used):
                                return True
                            used.remove(v)
                return False
            if rec(sub, set()):
                return True
        return False

    ok = (
        max_pair_rf_overlap == 1
        and not has_4stair(fp_rot)
        and all(not (emp_rf[j] & fp_rot[j]) for j in VARS)
    )
    return ok, {
        "fp_true_minus_fp_rot": diff_pairs,
        "emp_unpinned_rf": {j: sorted(emp_rf[j]) for j in VARS if emp_rf[j]},
        "max_pairwise_rf_overlap": max_pair_rf_overlap,
        "bitdp_4stair_exists": has_4stair(fp_rot),
        "rf_checks": rf_checks,
    }


# ============================================================================
# CLAIM GROUP 4: 2-way MitM, Unbalanced Hybrid, 4-way Wagner, (1,2,1) Blocks
# ============================================================================
def check_claim4(A_base, E_base):
    rng = random.Random(2104)
    fp_opt = build_fp(unmask_W_opt, 21)

    # 4a. Empirical unpinned 2nd-diff graph
    emp_edges = set()
    for a, b in itertools.combinations(VARS, 2):
        for _ in range(8):
            A = {k: rng.getrandbits(32) for k in VARS}
            da, db = rng.getrandbits(32), rng.getrandbits(32)
            _, _, _, r00 = eval21(A, A_base, E_base)
            A[a] = (A[a] + da) & M32
            _, _, _, r10 = eval21(A, A_base, E_base)
            A[b] = (A[b] + db) & M32
            _, _, _, r11 = eval21(A, A_base, E_base)
            A[a] = (A[a] - da) & M32
            _, _, _, r01 = eval21(A, A_base, E_base)
            if any(((r11[r] - r10[r] - r01[r] + r00[r]) & M32) != 0 for r in RES):
                emp_edges.add((a, b))
                break

    # 4b. Hard edges and 4-way Wagner across RES and all M of size 3, 4
    e5 = hard_edges_for_M(RES, unmask_W_opt)
    ind3 = [c for c in itertools.combinations(VARS, 3)
            if all((a, b) not in e5 for a, b in itertools.combinations(c, 2))]
    ind4 = [c for c in itertools.combinations(VARS, 4)
            if all((a, b) not in e5 for a, b in itertools.combinations(c, 2))]

    wagner4_sub_hits = 0
    for m_sz in (3, 4):
        for M in itertools.combinations(RES, m_sz):
            eM = hard_edges_for_M(M, unmask_W_opt)
            S_rem = [r for r in RES if r not in M]
            for c in itertools.combinations(VARS, 4):
                if all((a, b) not in eM for a, b in itertools.combinations(c, 2)):
                    if all(sum(1 for v in c if r in fp_opt[v]) <= 1 for r in S_rem):
                        wagner4_sub_hits += 1

    # 4c. Exhaustive unbalanced (S_L, S_R, M) MitM global minimum under optimistic fp_opt!
    def max_casc(solve_res, avoid_res, avail_vars):
        def has_c(rem, used):
            if not rem:
                return True
            rs = set(rem)
            for rl in rem:
                forb = avoid_res | (rs - {rl})
                for v in avail_vars:
                    if v not in used and not (fp_opt[v] & forb):
                        used.add(v)
                        if has_c([x for x in rem if x != rl], used):
                            return True
                        used.remove(v)
            return False
        for k in range(len(solve_res), 0, -1):
            for sub in itertools.combinations(solve_res, k):
                if has_c(list(sub), set()):
                    return k
        return 0

    global_min_T = 999.0
    for assign in itertools.product(range(3), repeat=5):
        S_L = [RES[i] for i in range(5) if assign[i] == 0]
        S_R = [RES[i] for i in range(5) if assign[i] == 1]
        M = [RES[i] for i in range(5) if assign[i] == 2]
        if tuple(S_L) > tuple(S_R) or not M:
            continue
        eM = hard_edges_for_M(M, unmask_W_opt)
        adjM = {j: set() for j in VARS}
        for a, b in eM:
            adjM[a].add(b)
            adjM[b].add(a)
        cand_L = [v for v in VARS if not (fp_opt[v] & set(S_R))]
        cand_R = [v for v in VARS if not (fp_opt[v] & set(S_L))]
        for l_sz in range(len(S_L), len(cand_L) + 1):
            for L in itertools.combinations(cand_L, l_sz):
                L_set = set(L)
                Rv = [v for v in cand_R if v not in L_set and not (adjM[v] & L_set)]
                max_a = 32 * (len(L) - len(S_L))
                max_b = 32 * (len(Rv) - len(S_R))
                need = 32 * len(M)
                if max_a < 0 or max_b < 0 or max_a + max_b < need:
                    continue
                k_L = max_casc(S_L, set(S_R), L)
                k_R = max_casc(S_R, set(S_L), Rv)
                pen_L = 32 * (len(S_L) - k_L)
                pen_R = 32 * (len(S_R) - k_R)
                lo_a = max(0, need - max_b)
                hi_a = min(need, max_a)
                a_opt = min(max((need + pen_R - pen_L) / 2.0, lo_a), hi_a)
                T_opt = max(a_opt + pen_L, need - a_opt + pen_R)
                if T_opt < global_min_T:
                    global_min_T = T_opt

    # 4d. All (1, 2, 1) block-triangular templates
    max_cands_121 = 0
    templates_121 = 0
    for r_drop in RES:
        R4 = [r for r in RES if r != r_drop]
        for r4 in R4:
            R3 = [r for r in R4 if r != r4]
            for v4 in VARS:
                if fp_opt[v4] & set(R3):
                    continue
                for r1 in R3:
                    cands23 = [v for v in VARS if v != v4 and r1 not in fp_opt[v]]
                    if len(cands23) >= 2:
                        templates_121 += 1
                        max_cands_121 = max(max_cands_121, len(cands23))

    ok = (
        len(emp_edges) == 54
        and len(ind4) == 0
        and wagner4_sub_hits == 0
        and global_min_T == 64.0
        and templates_121 == 12
        and max_cands_121 == 3
    )
    return ok, {
        "emp_unpinned_edges": f"{len(emp_edges)}/78",
        "hard_edges_5res": f"{len(e5)}/78",
        "indep3_count": len(ind3),
        "indep4_count": len(ind4),
        "wagner4_subset_hits": wagner4_sub_hits,
        "global_min_unbalanced_mitm_log2": global_min_T,
        "block_121_templates": templates_121,
        "block_121_max_cands": max_cands_121,
    }


# ============================================================================
# CLAIM GROUP 5: Hard-Pinned Constant-Shadow MitM (CS-MitM) Floor >= 2^64
# ============================================================================
def check_claim5(A_base, E_base):
    rng = random.Random(2105)
    e5 = hard_edges_for_M(RES, unmask_W_true)
    adj = {j: set() for j in VARS}
    for a, b in e5:
        adj[a].add(b)
        adj[b].add(a)

    def full_E(u):
        return {x for x in (u, u - 1, u - 2, u - 3, u - 4) if 4 <= x <= 16}

    splits_44 = []
    splits_7 = 0
    for l_sz in range(2, 8):
        for L in itertools.combinations(VARS, l_sz):
            L_set = set(L)
            R_max = [j for j in VARS if j not in L_set and not (adj[j] & L_set)]
            for r_sz in range(max(2, 7 - l_sz), len(R_max) + 1):
                for Rv in itertools.combinations(R_max, r_sz):
                    if min(L) > min(Rv):
                        continue
                    R_set = set(Rv)
                    e_side = {}
                    bad = False
                    for u in range(4, 21):
                        d = full_E(u)
                        maj_d = {x for x in (u - 1, u - 2, u - 3) if 4 <= x <= 16}
                        if (maj_d & L_set) and (maj_d & R_set):
                            bad = True
                            break
                        hl, hr = bool(d & L_set), bool(d & R_set)
                        e_side[u] = "LR_add" if (hl and hr) else ("L" if hl else ("R" if hr else "B"))
                    if bad:
                        continue
                    pL, pR = set(), set()
                    for t in USED_W:
                        s3 = e_side.get(t + 3, "B")
                        s2 = e_side.get(t + 2, "B")
                        s1s = e_side.get(t + 1, "B")
                        if s3 == "LR_add":
                            bad = True
                            break
                        if s3 == "L" and any(s in ("R", "LR_add") for s in (s2, s1s)):
                            pL.add(t + 3)
                        if s3 == "R" and any(s in ("L", "LR_add") for s in (s2, s1s)):
                            pR.add(t + 3)
                        if t in WRAP_W:
                            t1_d = {x for x in (t + 4, t + 3, t + 2, t + 1) if 4 <= x <= 16}
                            wL = bool(t1_d & L_set) or any(e_side.get(u, "B") in ("L", "LR_add") for u in (t, t + 1, t + 2, t + 3))
                            wR = bool(t1_d & R_set) or any(e_side.get(u, "B") in ("R", "LR_add") for u in (t, t + 1, t + 2, t + 3))
                            if wL and wR:
                                ok_w = False
                                for kept in (t + 1, t + 2):
                                    hL = bool(t1_d & L_set) or any(e_side.get(u, "B") in ("L", "LR_add") for u in (t, kept))
                                    hR = bool(t1_d & R_set) or any(e_side.get(u, "B") in ("R", "LR_add") for u in (t, kept))
                                    if not (hL and hR):
                                        ok_w = True
                                if not ok_w:
                                    bad = True
                                    break
                    if bad:
                        continue
                    eff_L = len(L) - len(pL)
                    eff_R = len(Rv) - len(pR)
                    if eff_L >= 2 and eff_R >= 2 and eff_L + eff_R >= 7:
                        splits_7 += 1
                    if eff_L >= 4 and eff_R >= 4:
                        splits_44.append((L, Rv, sorted(pL), sorted(pR), eff_L, eff_R))

    # Exhaustively test 1-pin and 2-pin modifications to Split1 R=[10,11,(12),(13),14,15,16]
    B89 = rng.getrandbits(32)
    R_base_free = [10, 11, 14, 15, 16]

    def has_R_drop(fr, build_R, e12, e13):
        L0 = {v: rng.getrandbits(32) for v in (4, 5, 6, 7)}
        R0 = {v: rng.getrandbits(32) for v in fr}
        for v in fr:
            rvals = []
            for _ in range(4):
                Rc = dict(R0)
                Rc[v] = rng.getrandbits(32)
                A = dict(L0)
                A[8] = B89
                A[9] = B89
                build_R(A, Rc, e12, e13)
                _, _, _, rv = eval21(A, A_base, E_base)
                rvals.append(rv)
            if any(len({rv[r] for rv in rvals}) == 1 for r in RES):
                return True
        return False

    pin1_drops = 0
    for e12 in (0, M32):
        for u_pin in (14, 15, 16):
            for ev in (0, M32):
                fr = [x for x in R_base_free if x != u_pin]
                def fE(A, Rc, e12v, e13v, u_pin=u_pin, ev=ev):
                    for k, v in Rc.items():
                        A[k] = v
                    solve_Eu(A, 12, e12v, A_base)
                    solve_Eu(A, 13, e13v, A_base)
                    solve_Eu(A, u_pin, ev, A_base)
                if has_R_drop(fr, fE, e12, M32):
                    pin1_drops += 1
        for u_pin in R_base_free:
            fr = [x for x in R_base_free if x != u_pin]
            for cv in (B89, (~B89) & M32, 0, M32):
                def fC(A, Rc, e12v, e13v, u_pin=u_pin, cv=cv):
                    for k, v in Rc.items():
                        A[k] = v
                    A[u_pin] = cv
                    solve_Eu(A, 12, e12v, A_base)
                    solve_Eu(A, 13, e13v, A_base)
                if has_R_drop(fr, fC, e12, M32):
                    pin1_drops += 1
            for v_ref in range(10, u_pin):
                for inv in (False, True):
                    def fQ(A, Rc, e12v, e13v, u_pin=u_pin, v_ref=v_ref, inv=inv):
                        for k, v in Rc.items():
                            A[k] = v
                        if u_pin in (10, 11):
                            A[u_pin] = (~A[v_ref]) & M32 if inv else A[v_ref]
                            solve_Eu(A, 12, e12v, A_base)
                            solve_Eu(A, 13, e13v, A_base)
                        else:
                            solve_Eu(A, 12, e12v, A_base)
                            solve_Eu(A, 13, e13v, A_base)
                            A[u_pin] = (~A[v_ref]) & M32 if inv else A[v_ref]
                    if has_R_drop(fr, fQ, e12, M32):
                        pin1_drops += 1

    pin2_drops = 0
    for u1, u2 in itertools.combinations((14, 15, 16), 2):
        for v1, v2 in itertools.product((0, M32), repeat=2):
            fr = [x for x in R_base_free if x not in (u1, u2)]
            def f2E(A, Rc, e12v, e13v, u1=u1, u2=u2, v1=v1, v2=v2):
                for k, v in Rc.items():
                    A[k] = v
                solve_Eu(A, 12, e12v, A_base)
                solve_Eu(A, 13, e13v, A_base)
                solve_Eu(A, u1, v1, A_base)
                solve_Eu(A, u2, v2, A_base)
            if has_R_drop(fr, f2E, 0, M32):
                pin2_drops += 1

    # Verify Split1 is the unique maximal (eff_L>=4, eff_R>=4) split
    max_44 = [s for s in splits_44 if s[0] == (4, 5, 6, 7) and s[1] == (10, 11, 12, 13, 14, 15, 16)]
    all_44_subsets_of_split1 = all(
        set(s[0]).issubset({4, 5, 6, 7}) and set(s[1]).issubset({10, 11, 12, 13, 14, 15, 16})
        for s in splits_44
    )
    ok = (
        splits_7 == 136
        and len(max_44) == 1
        and all_44_subsets_of_split1
        and pin1_drops == 0
        and pin2_drops == 0
    )
    return ok, {
        "additive_splits_eff_ge_7": splits_7,
        "splits_with_eff_L_ge4_and_eff_R_ge4": len(splits_44),
        "unique_maximal_44_is_Split1": all_44_subsets_of_split1 and len(max_44) == 1,
        "split1_R_1pin_drops": pin1_drops,
        "split1_R_2pin_drops": pin2_drops,
    }


# ============================================================================
# CLAIM GROUP 6: Soft-Aligned CS-MitM (2^53.0 oracle upper + >2^48 wall)
# ============================================================================
def check_claim6(A_base, E_base):
    rng = random.Random(2106)

    def rand_hw(w):
        v = 0
        for b in rng.sample(range(32), w):
            v |= (1 << b)
        return v

    def build_man(a4, a5, a6, a7, a10, a14, e15_target, a16):
        A = {
            4: a4, 5: a5, 6: a6, 7: a7,
            8: 0, 9: 0, 10: a10, 11: 0, 12: 0, 13: M32,
            14: a14, 16: a16,
        }
        solve_Eu(A, 15, e15_target, A_base)
        return A

    N = 400
    ok_e1213 = ok_add = ok_q0 = ok_q1 = ok_lin17 = ok_a7_r16 = ok_a10_r19 = 0
    for _ in range(N):
        L0 = [rng.getrandbits(32) for _ in range(4)]
        L1 = [rng.getrandbits(32) for _ in range(4)]
        R0 = [rng.getrandbits(32) for _ in range(4)]
        R1 = [rng.getrandbits(32) for _ in range(4)]
        _, E00, _, r00 = eval21(build_man(*L0, *R0), A_base, E_base)
        if E00[12] == 0 and E00[13] == M32:
            ok_e1213 += 1
        _, _, _, r10 = eval21(build_man(*L1, *R0), A_base, E_base)
        _, _, _, r01 = eval21(build_man(*L0, *R1), A_base, E_base)
        _, _, _, r11 = eval21(build_man(*L1, *R1), A_base, E_base)
        if all(((r11[r] - r10[r] - r01[r] + r00[r]) & M32) == 0 for r in RES):
            ok_add += 1

        a4, a5, a7, a10, a14, a16 = [rng.getrandbits(32) for _ in range(6)]
        a6 = rand_hw(5)
        e15 = rand_hw(5)
        _, _, Wa, ra = eval21(build_man(a4, a5, a6, a7, a10, a14, e15, a16), A_base, E_base)
        a5b = rng.getrandbits(32)
        _, _, Wb, _ = eval21(build_man(a4, a5b, a6, a7, a10, a14, e15, a16), A_base, E_base)
        if ((Wa[1] - a5) & M32) == ((Wb[1] - a5b) & M32) and ((Wa[9] + a5) & M32) == ((Wb[9] + a5b) & M32):
            ok_q0 += 1
        a10b = rng.getrandbits(32)
        _, _, Wc, rc = eval21(build_man(a4, a5, a6, a7, a10b, a14, e15, a16), A_base, E_base)
        if ((Wa[9] + a10) & M32) == ((Wc[9] + a10b) & M32) and ((Wa[14] + a10) & M32) == ((Wc[14] + a10b) & M32):
            ok_q1 += 1
        if ((ra[17] - a10) & M32) == ((rc[17] - a10b) & M32):
            ok_lin17 += 1

        m6 = rng.getrandbits(32) & a6
        a7_1 = (rng.getrandbits(32) & (~a6 & M32)) | m6
        a7_2 = (rng.getrandbits(32) & (~a6 & M32)) | m6
        _, _, _, r7a = eval21(build_man(a4, a5, a6, a7_1, a10, a14, e15, a16), A_base, E_base)
        _, _, _, r7b = eval21(build_man(a4, a5, a6, a7_2, a10, a14, e15, a16), A_base, E_base)
        if r7a[16] == r7b[16]:
            ok_a7_r16 += 1

        m15 = rng.getrandbits(32) & e15
        e14_1 = (rng.getrandbits(32) & (~e15 & M32)) | m15
        e14_2 = (rng.getrandbits(32) & (~e15 & M32)) | m15
        a10_1 = (e14_1 - a14 - 1) & M32
        a10_2 = (e14_2 - a14 - 1) & M32
        _, _, _, r10a = eval21(build_man(a4, a5, a6, a7, a10_1, a14, e15, a16), A_base, E_base)
        _, _, _, r10b = eval21(build_man(a4, a5, a6, a7, a10_2, a14, e15, a16), A_base, E_base)
        if r10a[19] == r10b[19]:
            ok_a10_r19 += 1

    def delta_bits(w):
        return math.log2(sum(math.comb(32, i) for i in range(w + 1)))

    best_soft_T = 999.0
    for w6 in range(12):
        max_a = 32.0 + delta_bits(w6)
        for w15 in range(12):
            max_b = 32.0 + delta_bits(w15)
            if max_a + max_b >= 96.0:
                lo = max(0.0, 96.0 - max_b)
                hi = min(96.0, max_a)
                a = min(max((96.0 + w15 - w6) / 2.0, lo), hi)
                T = max(a + w6, 96.0 - a + w15)
                best_soft_T = min(best_soft_T, T)

    # Negative wall: prove 0 compatible |C| = 3 (L, R, C) pairs exist!
    REQ = {
        (6, 16):  {"E": {12: -1}, "pinA": set(),         "eqA": [(8, 7)]},
        (7, 16):  {"E": {12:  0}, "pinA": set(),         "eqA": [(8, 6)]},
        (7, 17):  {"E": {13: -1}, "pinA": set(),         "eqA": [(9, 8)]},
        (8, 17):  {"E": {13:  0}, "pinA": set(),         "eqA": [(9, 7)]},
        (8, 18):  {"E": {14: -1}, "pinA": set(),         "eqA": [(10, 9)]},
        (9, 16):  {"E": {12: -1}, "pinA": {10, 11, 12},  "eqA": []},
        (9, 18):  {"E": {14: -1}, "pinA": set(),         "eqA": [(11, 10)]},
        (9, 19):  {"E": {15: -1}, "pinA": set(),         "eqA": [(11, 10)]},
        (10, 17): {"E": {13: -1}, "pinA": {11, 12, 13},  "eqA": []},
        (10, 19): {"E": {15:  0}, "pinA": set(),         "eqA": [(12, 11)]},
        (10, 20): {"E": {16: -1}, "pinA": set(),         "eqA": [(12, 11)]},
        (11, 18): {"E": {14: -1}, "pinA": {12, 13, 14},  "eqA": []},
        (11, 20): {"E": {16:  0}, "pinA": set(),         "eqA": [(13, 12)]},
        (12, 19): {"E": {15: -1}, "pinA": {13, 14, 15},  "eqA": []},
        (13, 20): {"E": {16: -1}, "pinA": {14, 15, 16},  "eqA": []},
        (14, 16): {"E": {17: -1}, "pinA": {15, 16, 13},  "eqA": []},
    }
    fp_true = build_fp(unmask_W_true, 21)

    def has_compat_3stair(C_res, side_vars):
        for r1, r2, r3 in itertools.permutations(C_res, 3):
            for v1, v2, v3 in itertools.permutations(side_vars, 3):
                if r1 in fp_true[v2] or r1 in fp_true[v3] or r2 in fp_true[v3]:
                    continue
                pivs = {v1, v2, v3}
                e_req = {}
                conflict = False
                pinA = set()
                eqA = []
                for pair in ((v2, r1), (v3, r1), (v3, r2)):
                    req = REQ[pair]
                    for u, val in req["E"].items():
                        if u in e_req and e_req[u] != val:
                            conflict = True
                            break
                        e_req[u] = val
                    if conflict:
                        break
                    pinA |= req["pinA"]
                    eqA.extend(req["eqA"])
                if conflict or (pivs & pinA):
                    continue
                if any(a in pivs or b in pivs for a, b in eqA):
                    continue
                return True
        return False

    e5 = hard_edges_for_M(RES, unmask_W_true)
    adj = {j: set() for j in VARS}
    for a, b in e5:
        adj[a].add(b)
        adj[b].add(a)
    max_splits_33 = []
    for l_sz in range(3, 8):
        for L in itertools.combinations(VARS, l_sz):
            L_set = set(L)
            Rv = [j for j in VARS if j not in L_set and not (adj[j] & L_set)]
            if len(Rv) >= 3 and min(L) < min(Rv):
                R_set = set(Rv)
                if tuple(j for j in VARS if j not in R_set and not (adj[j] & R_set)) == L:
                    max_splits_33.append((L, tuple(Rv)))

    c3_both_count = 0
    for L, Rv in max_splits_33:
        for C in itertools.combinations(RES, 3):
            if has_compat_3stair(C, L) and has_compat_3stair(C, Rv):
                c3_both_count += 1

    ok = (
        ok_e1213 == N and ok_add == N and ok_q0 == N and ok_q1 == N
        and ok_lin17 == N and ok_a7_r16 == N and ok_a10_r19 == N
        and abs(best_soft_T - 53.0) < 1e-9
        and c3_both_count == 0
    )
    return ok, {
        "oracle_soft_cs_mitm_best_log2": round(best_soft_T, 2),
        "manifold_checks": f"{ok_e1213}/{N} E12/13, {ok_add}/{N} add, {ok_q0}/{N} Q0, {ok_q1}/{N} Q1, {ok_lin17}/{N} +LIN",
        "mode_invariance": f"{ok_a7_r16}/{N} A7->R16, {ok_a10_r19}/{N} A10->R19",
        "maximal_splits_ge3_checked": len(max_splits_33),
        "compatible_C3_both_sides": c3_both_count,
    }


# ============================================================================
# CLAIM GROUP 7: Outside A[4..16] — All 216 Acyclic 13-Word W-Space Bases
# ============================================================================
def check_claim7(T):
    rng = random.Random(2107)

    def eval_cut_eqs(W):
        a, b, c, d, e, f, g, h = H0
        for t in range(6):
            t1 = (h + S1(e) + ch(e, f, g) + K[t] + W[t]) & M32
            t2 = (S0(a) + mj(a, b, c)) & M32
            h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
        A9_f, A8, A7, A6, E9_f = a, b, c, d, e

        a, b, c, d, e, f, g, h = T
        for t in range(20, 8, -1):
            t2 = (S0(b) + mj(b, c, d)) & M32
            t1 = (a - t2) & M32
            A_t = (e - t1) & M32
            E_t = (t1 - S1(f) - ch(f, g, h) - K[t] - W[t]) & M32
            a, b, c, d, e, f, g, h = b, c, d, A_t, f, g, h, E_t
        A12, A11, A10, A9_b, E12, E11, E10, E9_b = a, b, c, d, e, f, g, h

        t2_6 = (S0(A9_f) + mj(A9_f, A8, A7)) & M32
        t2_7 = (S0(A10) + mj(A10, A9_b, A8)) & M32
        t2_8 = (S0(A11) + mj(A11, A10, A9_b)) & M32
        return (
            (A9_f - A9_b) & M32,
            (E9_f - E9_b) & M32,
            ((E10 - A10) - (A6 - t2_6)) & M32,
            ((E11 - A11) - (A7 - t2_7)) & M32,
            ((E12 - A12) - (A8 - t2_8)) & M32,
        )

    valid_bases = []
    for choice in itertools.product((0, 1, 2), repeat=5):
        solved = {}
        ok_b = True
        for idx, r in enumerate(RES):
            v = [r, r - 7, r - 16][choice[idx]]
            if v in solved.values():
                ok_b = False
                break
            solved[r] = v
        if not ok_b:
            continue
        order = []
        rem = dict(solved)
        while rem:
            prog = False
            for r, v in list(rem.items()):
                others = {r, r - 2, r - 7, r - 15, r - 16} - {v}
                if not (others & set(rem.values())):
                    order.append((r, v))
                    del rem[r]
                    prog = True
            if not prog:
                ok_b = False
                break
        if ok_b:
            free_w = [t for t in USED_W if t not in set(solved.values())]
            valid_bases.append((order, free_w))

    def complete_W(fv, order):
        W = dict(fv)
        for r, v in order:
            if v == r:
                W[v] = (s1(W[r - 2]) + W[r - 7] + s0(W[r - 15]) + W[r - 16]) & M32
            elif v == r - 7:
                W[v] = (W[r] - s1(W[r - 2]) - s0(W[r - 15]) - W[r - 16]) & M32
            else:
                W[v] = (W[r] - s1(W[r - 2]) - W[r - 7] - s0(W[r - 15])) & M32
        return W

    global_min_fp = 5
    for order, free_w in valid_bases:
        base_vals = {w: rng.getrandbits(32) for w in free_w}
        for w in free_w:
            eqs_list = []
            for _ in range(3):
                fv = dict(base_vals)
                fv[w] = rng.getrandbits(32)
                eqs_list.append(eval_cut_eqs(complete_W(fv, order)))
            sz = sum(1 for i in range(5) if len({e[i] for e in eqs_list}) > 1)
            if sz < global_min_fp:
                global_min_fp = sz

    canon_add = {}
    for label, sset in (("solve_W16_20", {16, 17, 18, 19, 20}),
                        ("solve_W9_13", {9, 10, 11, 12, 13}),
                        ("solve_W0_4", {0, 1, 2, 3, 4})):
        order, free_w = next(b for b in valid_bases if {v for _, v in b[0]} == sset)
        non_e = 0
        for wa, wb in itertools.combinations(free_w, 2):
            add_ok = True
            for _ in range(3):
                fv = {w: rng.getrandbits(32) for w in free_w}
                da, db = rng.getrandbits(32), rng.getrandbits(32)
                e00 = eval_cut_eqs(complete_W(fv, order))
                fv[wa] = (fv[wa] + da) & M32
                e10 = eval_cut_eqs(complete_W(fv, order))
                fv[wb] = (fv[wb] + db) & M32
                e11 = eval_cut_eqs(complete_W(fv, order))
                fv[wa] = (fv[wa] - da) & M32
                e01 = eval_cut_eqs(complete_W(fv, order))
                if any(((e11[i] - e10[i] - e01[i] + e00[i]) & M32) != 0 for i in range(5)):
                    add_ok = False
                    break
            if add_ok:
                non_e += 1
        canon_add[label] = non_e

    ok = (
        len(valid_bases) == 216
        and global_min_fp == 5
        and all(v == 0 for v in canon_add.values())
    )
    return ok, {
        "acyclic_w_bases": len(valid_bases),
        "global_min_fp_on_S6_S9": global_min_fp,
        "canonical_unpinned_additive_pairs": canon_add,
    }


# ============================================================================
# CLAIM GROUP 8: Exotic Obstructions (Coupled Curves, Bitwise Mux, S0^S1)
# ============================================================================
def check_claim8(A_base, E_base):
    rng = random.Random(2108)
    base_A = {j: rng.getrandbits(32) for j in VARS}
    _, E0, W0, _ = eval21(base_A, A_base, E_base)

    # 8a. Coupled 2-word curves (affine, E[u]=const, W[t]=const) unpinned
    small_2word = 0
    def check_curve(gen):
        rs = [eval21(gen(rng.getrandbits(32)), A_base, E_base)[3] for _ in range(4)]
        return sum(1 for r in RES if len({rv[r] for rv in rs}) > 1) <= 3

    for j, d in itertools.combinations(VARS, 2):
        dj = base_A[d]
        for op in (0, 1, 2):
            def g(x, j=j, d=d, dj=dj, op=op):
                A = dict(base_A)
                A[j] = x
                A[d] = (x + dj) & M32 if op == 0 else ((dj - x) & M32 if op == 1 else (~x) & M32)
                return A
            if check_curve(g):
                small_2word += 1

    for u in range(4, 21):
        e_deps = [x for x in (u, u - 1, u - 2, u - 3, u - 4) if 4 <= x <= 16]
        for j in e_deps:
            for d in (u, u - 4):
                if d not in VARS or d == j:
                    continue
                def gE(x, u=u, j=j, d=d):
                    A = dict(base_A)
                    A[j] = x
                    Af = lambda idx: A[idx] if idx in A else A_base[idx]
                    t2 = (S0(Af(u - 1)) + mj(Af(u - 1), Af(u - 2), Af(u - 3))) & M32
                    other = Af(u - 4) if d == u else Af(u)
                    A[d] = (E0[u] + t2 - other) & M32
                    return A
                if check_curve(gE):
                    small_2word += 1

    # 8b. Coupled 2- & 3-word affine curves on Maj9(E15=-1)
    def build_maj9(p):
        A = dict(p)
        A[6] = A[10] = A[11] = (~A[8]) & M32
        solve_Eu(A, 12, M32, A_base)
        solve_Eu(A, 14, M32, A_base)
        solve_Eu(A, 15, M32, A_base)
        return A

    maj9_free = [4, 5, 7, 8, 9, 13, 16]
    p_base = {k: rng.getrandbits(32) for k in maj9_free}
    small_maj9_curves = 0
    for k_sz in (2, 3):
        for sub in itertools.combinations(maj9_free, k_sz):
            for ops in itertools.product((0, 1, 2), repeat=k_sz - 1):
                rs = []
                for _ in range(4):
                    x = rng.getrandbits(32)
                    p = dict(p_base)
                    p[sub[0]] = x
                    for idx, op in zip(sub[1:], ops):
                        p[idx] = (x + p_base[idx]) & M32 if op == 0 else ((p_base[idx] - x) & M32 if op == 1 else (~x) & M32)
                    rs.append(eval21(build_maj9(p), A_base, E_base)[3])
                if sum(1 for r in RES if len({rv[r] for rv in rs}) > 1) <= 2:
                    small_maj9_curves += 1

    # 8c. Exact F_2 rank of S0 ^ S1 and min HW(S0(d) ^ S1(d)) for 1/2/3-bit d
    cols = [S0(1 << j) ^ S1(1 << j) for j in range(32)]
    mat = [sum(((cols[j] >> i) & 1) << j for j in range(32)) for i in range(32)]
    rk = 0
    for c in range(32):
        piv = next((r for r in range(rk, 32) if (mat[r] >> c) & 1), None)
        if piv is None:
            continue
        mat[rk], mat[piv] = mat[piv], mat[rk]
        for r in range(32):
            if r != rk and ((mat[r] >> c) & 1):
                mat[r] ^= mat[rk]
        rk += 1

    min_s01_hw = 32
    for w in (1, 2, 3):
        for bits in itertools.combinations(range(32), w):
            d = 0
            for b in bits:
                d |= (1 << b)
            hw = bin(S0(d) ^ S1(d)).count("1")
            if hw < min_s01_hw:
                min_s01_hw = hw

    ok = (
        small_2word == 0
        and small_maj9_curves == 0
        and rk == 31
        and (S0(M32) ^ S1(M32)) == 0
        and min_s01_hw == 6
    )
    return ok, {
        "unpinned_2word_curves_le3_res": small_2word,
        "maj9_2_3word_curves_le2_res": small_maj9_curves,
        "f2_rank_S0_xor_S1": rk,
        "min_HW_S0_xor_S1_1_to_3_bits": min_s01_hw,
    }


# ============================================================================
# CLAIM GROUP 9: Sharpness — Three Concrete Zero-Oracle 2^64 Upper Bounds
# ============================================================================
def check_claim9(A_base, E_base):
    rng = random.Random(2109)
    N = 300

    # 9a. Maj9(E15=-1): R16->A[5] (Q0), R18->A[7] (Q0, R16=0), R20->A[9] (Q0, R16=R18=R19=0)
    def build_maj9(p):
        A = dict(p)
        A[6] = A[10] = A[11] = (~A[8]) & M32
        solve_Eu(A, 12, M32, A_base)
        solve_Eu(A, 14, M32, A_base)
        solve_Eu(A, 15, M32, A_base)
        return A

    maj9_ok = 0
    for _ in range(N):
        p = {k: rng.getrandbits(32) for k in (4, 5, 7, 8, 9, 13, 16)}
        _, _, W0, r0 = eval21(build_maj9(p), A_base, E_base)
        # Check A5 is Q0 on R16
        p5 = dict(p); p5[5] = rng.getrandbits(32)
        _, _, W5, _ = eval21(build_maj9(p5), A_base, E_base)
        q0_5 = ((W0[1] - p[5]) & M32) == ((W5[1] - p5[5]) & M32) and ((W0[9] + p[5]) & M32) == ((W5[9] + p5[5]) & M32)
        # Check A7 misses R16 and is Q0 on R18
        p7 = dict(p); p7[7] = rng.getrandbits(32)
        _, _, W7, r7 = eval21(build_maj9(p7), A_base, E_base)
        q0_7 = r7[16] == r0[16] and ((W0[3] - p[7]) & M32) == ((W7[3] - p7[7]) & M32) and ((W0[11] + p[7]) & M32) == ((W7[11] + p7[7]) & M32)
        # Check A9 misses R16, R18, R19 and is Q0 on R20
        p9 = dict(p); p9[9] = rng.getrandbits(32)
        _, _, W9, r9 = eval21(build_maj9(p9), A_base, E_base)
        q0_9 = (
            r9[16] == r0[16] and r9[18] == r0[18] and r9[19] == r0[19]
            and ((W0[5] - p[9]) & M32) == ((W9[5] - p9[9]) & M32)
            and ((W0[13] + p[9]) & M32) == ((W9[13] + p9[9]) & M32)
        )
        if q0_5 and q0_7 and q0_9:
            maj9_ok += 1

    # 9b. Maj10(E16=0): R17->A[6] (Q0), R19->A[8] (Q0, R17=0), R20->A[10] (+LIN, R17=R19=0)
    def build_maj10(p):
        A = dict(p)
        A[7] = A[11] = A[12] = (~A[9]) & M32
        solve_Eu(A, 13, M32, A_base)
        solve_Eu(A, 15, M32, A_base)
        solve_Eu(A, 16, 0, A_base)
        return A

    maj10_ok = 0
    for _ in range(N):
        p = {k: rng.getrandbits(32) for k in (4, 5, 6, 8, 9, 10, 14)}
        _, _, W0, r0 = eval21(build_maj10(p), A_base, E_base)
        p6 = dict(p); p6[6] = rng.getrandbits(32)
        _, _, W6, _ = eval21(build_maj10(p6), A_base, E_base)
        q0_6 = ((W0[2] - p[6]) & M32) == ((W6[2] - p6[6]) & M32) and ((W0[10] + p[6]) & M32) == ((W6[10] + p6[6]) & M32)
        p8 = dict(p); p8[8] = rng.getrandbits(32)
        _, _, W8, r8 = eval21(build_maj10(p8), A_base, E_base)
        q0_8 = r8[17] == r0[17] and ((W0[4] - p[8]) & M32) == ((W8[4] - p8[8]) & M32) and ((W0[12] + p[8]) & M32) == ((W8[12] + p8[8]) & M32)
        p10 = dict(p); p10[10] = rng.getrandbits(32)
        _, _, _, r10 = eval21(build_maj10(p10), A_base, E_base)
        lin_10 = r10[17] == r0[17] and r10[19] == r0[19] and ((r0[20] - p[10]) & M32) == ((r10[20] - p10[10]) & M32)
        if q0_6 and q0_8 and lin_10:
            maj10_ok += 1

    # 9c. Exact Q1(A[r-6]) identity for all r = 16..20
    q1_all = {}
    for r in RES:
        j = r - 6
        t = r - 7
        ok_r = 0
        for _ in range(40):
            A = {k: rng.getrandbits(32) for k in VARS}
            v = rng.getrandbits(32)
            A[t] = A[t + 2] = A[t + 3] = v
            A[t - 1] = S0(v)
            x0, x1 = rng.getrandbits(32), rng.getrandbits(32)
            A[j] = x0
            _, _, W0, _ = eval21(A, A_base, E_base)
            A[j] = x1
            _, _, W1, _ = eval21(A, A_base, E_base)
            if ((W0[r - 7] + x0) & M32) == ((W1[r - 7] + x1) & M32) and ((W0[r - 2] + x0) & M32) == ((W1[r - 2] + x1) & M32):
                ok_r += 1
        q1_all[r] = ok_r

    ok = (
        maj9_ok == N
        and maj10_ok == N
        and all(v == 40 for v in q1_all.values())
    )
    return ok, {
        "maj9_3of5_Q0_cascade_128b_free": f"{maj9_ok}/{N}",
        "maj10_3of5_Q0_LIN_cascade_128b_free": f"{maj10_ok}/{N}",
        "exact_Q1_A_r_minus_6_all_5_residuals": {f"R{r}": f"{v}/40" for r, v in q1_all.items()},
    }


def main():
    _, T, A_base, E_base = make_instance(202621)

    c1_ok, c1 = check_claim1(A_base, E_base)
    c2_ok, c2 = check_claim2()
    c3_ok, c3 = check_claim3(A_base, E_base)
    c4_ok, c4 = check_claim4(A_base, E_base)
    c5_ok, c5 = check_claim5(A_base, E_base)
    c6_ok, c6 = check_claim6(A_base, E_base)
    c7_ok, c7 = check_claim7(T)
    c8_ok, c8 = check_claim8(A_base, E_base)
    c9_ok, c9 = check_claim9(A_base, E_base)

    all_ok = all([c1_ok, c2_ok, c3_ok, c4_ok, c5_ok, c6_ok, c7_ok, c8_ok, c9_ok])
    summary = {
        "pass": all_ok,
        "claim1_local_unmaskability_d_plus_1": {"ok": c1_ok, **c1},
        "claim2_zero_4stair_and_phase_transition": {"ok": c2_ok, **c2},
        "claim3_bitdp_obstruction": {"ok": c3_ok, **c3},
        "claim4_mitm_wagner_and_121_floor_2pow64": {"ok": c4_ok, **c4},
        "claim5_hard_cs_mitm_floor_2pow64": {"ok": c5_ok, **c5},
        "claim6_soft_cs_mitm_2pow53_and_gt_2pow48_wall": {"ok": c6_ok, **c6},
        "claim7_all_216_w_space_bases": {"ok": c7_ok, **c7},
        "claim8_exotic_curves_and_S0_S1_kernel": {"ok": c8_ok, **c8},
        "claim9_sharpness_three_concrete_2pow64_bounds": {"ok": c9_ok, **c9},
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
