#!/usr/bin/env python3
"""
DE-TWO-BIT-XOR-01 -- exact + measured XOR-difference diffusion of a
TWO-bit message disturbance in a single word of SHA-256 (hash mode,
standard IV). Follow-up to DE-SINGLE-BIT-XOR-01: does flipping two bits
in the same word buy a longer horizon than one bit?

Family: single block, standard IV, identical chaining input, state
difference exactly zero before step s, and
    dW_t = 0 for t != s,   dW_s = 2^b1 + 2^b2  (exactly two bits,
    0 <= b1 < b2 <= 31; C(32,2) = 496 pairs),
i.e. the two schedules differ only in two bits of one message word.
All differences are XOR differences.

Computations:
  A. EXACT word-activity (zero-forcing) propagation for every s in
     0..63. Zero-forcing sees only zero vs nonzero dW_s, so this table
     is structurally identical to the single-bit case; it is recomputed
     here so this unit stands alone.
  B1. MEASURED bit-level diffusion, ensemble E1 (state at step s from
     running a uniform random block from the standard IV), for ALL 496
     pairs at s = 8, N_B1 trials per pair; offsets 0..8.
  B2. MEASURED bit-level diffusion, ensemble E1, for the two
     a-priori-promising pair classes -- adjacent bits (b, b+1) and
     pairs involving bit 31 -- at s in {0, 8, 16}, N_B2 trials per
     (s, pair); offsets 0..8.
  C. MEASURED modal-pattern concentration, ensemble E2 (uniform random
     state at step s, pair run forward on both paths): the slowest-
     diffusing pairs from B1 (by mean HW at offset 3) plus the special
     candidates (30,31) and (0,31), at s = 8, N_C trials; exact state
     differences counted after steps s, s+1, s+2, s+3.

Deterministic: fixed seeds, stdlib only. Reruns byte-identically.
Environment overrides for smoke tests: DE3_NB1, DE3_NB2, DE3_NC.
"""

import math
import os
import random
import sys
from collections import Counter

M = 0xFFFFFFFF

K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

H0 = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

PAIRS = [(b1, b2) for b1 in range(32) for b2 in range(b1 + 1, 32)]
OFFSETS = list(range(0, 9))  # steps s .. s+8


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M


def step(state, w, k):
    a, b, c, d, e, f, g, h = state
    s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
    ch = (e & f) ^ ((~e & M) & g)
    t1 = (h + s1 + ch + k + w) & M
    s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
    mj = (a & b) ^ (a & c) ^ (b & c)
    t2 = (s0 + mj) & M
    return ((t1 + t2) & M, a, b, c, (d + t1) & M, e, f, g)


def schedule(block16):
    w = list(block16)
    for t in range(16, 64):
        x = w[t - 15]
        s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
        y = w[t - 2]
        s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & M)
    return w


def sha256_abc_check():
    msg = bytearray(b"abc")
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += (24).to_bytes(8, "big")
    block = [int.from_bytes(msg[i:i + 4], "big") for i in range(0, 64, 4)]
    w = schedule(block)
    st = tuple(H0)
    for t in range(64):
        st = step(st, w[t], K[t])
    out = tuple((x + y) & M for x, y in zip(st, H0))
    digest = "".join("%08x" % x for x in out)
    expect = ("ba7816bf8f01cfea414140de5dae2223b00361a396177a"
              "9cb410ff61f20015ad")
    return digest == expect


def hw(x):
    return x.bit_count()


# ---------------------------------------------------------------- Part A
def activity_table():
    res = {}
    for s in range(64):
        act = [0] * 8
        pats = []
        first8 = None
        for t in range(s, 64):
            a, b, c, d, e, f, g, h = act
            wa = 1 if t == s else 0
            t1 = 1 if (h or e or f or g or wa) else 0
            t2 = 1 if (a or b or c) else 0
            na = 1 if (t1 or t2) else 0
            ne = 1 if (d or t1) else 0
            act = [na, a, b, c, ne, e, f, g]
            pats.append("".join(str(x) for x in act))
            if first8 is None and all(act):
                first8 = t
        res[s] = (pats, first8)
    return res


# ---------------------------------------------------------------- Parts B
def run_e1(s, mask, n, seed):
    """Ensemble E1 for one (s, mask): returns acc per offset
    [hw_sum, allnz_count, zero_count, n]."""
    rng = random.Random(seed)
    acc = [[0, 0, 0, 0] for _ in OFFSETS]
    for _ in range(n):
        block = [rng.getrandbits(32) for _ in range(16)]
        w = schedule(block)
        sta = tuple(H0)
        for t in range(s):
            sta = step(sta, w[t], K[t])
        stb = sta
        for off, t in enumerate(range(s, s + 9)):
            wa = w[t]
            wb = (wa ^ mask) if t == s else wa
            sta = step(sta, wa, K[t])
            stb = step(stb, wb, K[t])
            tot = 0
            allnz = 1
            for x, y in zip(sta, stb):
                dd = x ^ y
                tot += hw(dd)
                if dd == 0:
                    allnz = 0
            a = acc[off]
            a[0] += tot
            a[1] += allnz
            if tot == 0:
                a[2] += 1
            a[3] += 1
    return acc


def diffusion_step(acc):
    for off in OFFSETS:
        hw_sum, allnz, _zero, n = acc[off]
        if hw_sum / n >= 64.0 and allnz / n >= 0.99:
            return off
    return None


def pair_class(pair):
    b1, b2 = pair
    if b2 == 31:
        return "bit31"
    if b2 == b1 + 1:
        return "adjacent"
    return "other"


NB1 = int(os.environ.get("DE3_NB1", "1024"))
NB2 = int(os.environ.get("DE3_NB2", "2048"))
NC = int(os.environ.get("DE3_NC", str(1 << 20)))


def part_b1():
    """All 496 pairs at s = 8. Returns dict pair -> acc."""
    rng_master = random.Random(20261201)
    res = {}
    for pair in PAIRS:
        mask = (1 << pair[0]) | (1 << pair[1])
        res[pair] = run_e1(8, mask, NB1, rng_master.getrandbits(64))
    return res


def part_b2():
    """Promising classes at s in {0, 8, 16}. Returns dict (s, pair) -> acc."""
    rng_master = random.Random(20261202)
    cand = [p for p in PAIRS if pair_class(p) in ("adjacent", "bit31")]
    res = {}
    for s in (0, 8, 16):
        for pair in cand:
            mask = (1 << pair[0]) | (1 << pair[1])
            res[(s, pair)] = run_e1(s, mask, NB2, rng_master.getrandbits(64))
    return res, cand


# ---------------------------------------------------------------- Part C
def part_c(cases):
    """Ensemble E2 at s = 8 for the given pairs. Returns list of
    (pair, rows) with rows = (off, modal_pattern, modal_count, n)."""
    out = []
    for pair in cases:
        mask = (1 << pair[0]) | (1 << pair[1])
        rng = random.Random(888000 + 100 * pair[0] + pair[1])
        counters = [Counter() for _ in range(4)]
        for _ in range(NC):
            sta = tuple(rng.getrandbits(32) for _ in range(8))
            stb = sta
            for off, t in enumerate(range(8, 12)):
                wa = rng.getrandbits(32)
                wb = (wa ^ mask) if off == 0 else wa
                sta = step(sta, wa, K[t])
                stb = step(stb, wb, K[t])
                counters[off][tuple(x ^ y for x, y in zip(sta, stb))] += 1
        rows = []
        for off in range(4):
            pat, cnt = counters[off].most_common(1)[0]
            rows.append((off, pat, cnt, NC))
        out.append((pair, rows))
    return out


def fmt_pat(pat):
    return " ".join("%08x" % x for x in pat)


def mean_hw(acc, off):
    return acc[off][0] / acc[off][3]


def main():
    print("DE-TWO-BIT-XOR-01 -- two-bit XOR disturbance diffusion")
    print("=" * 72)
    ok = sha256_abc_check()
    print('Compression function validated on FIPS SHA-256("abc") vector: %s'
          % ("PASS" if ok else "FAIL"))
    if not ok:
        sys.exit(1)

    print()
    print("PART A -- exact word-activity propagation (zero-forcing, XOR-safe)")
    print("-" * 72)
    act = activity_table()
    bad = []
    for s in range(64):
        _pats, first8 = act[s]
        if s <= 60 and first8 != s + 3:
            bad.append(s)
    print("Zero-forcing sees only whether dW_s is zero or nonzero, so for")
    print("ANY nonzero dW_s -- one bit, two bits, or a full word -- the")
    print("activity table is the same. First step with all 8 state words")
    print("ACTIVE at offset 3 for all s <= 60:",
          "YES" if not bad else ("NO: %s" % bad))
    print("Pattern after steps s..s+3 (every s): 10001000 -> 11001100 ->")
    print("  11101110 -> 11111111. (s = 61, 62, 63 reach only 6, 4, 2")
    print("   active output words before the block ends.)")
    print("Word level therefore gives two bits NO extra horizon: sparsity")
    print("is dead at offset 3 exactly, as for one bit. Any two-bit")
    print("advantage would have to be bit-level (concentration), which")
    print("Parts B and C measure.")

    print()
    print("PART B1 -- measured bit diffusion, ALL 496 pairs at s = 8,")
    print("ensemble E1 (state evolved from the standard IV on a uniform")
    print("random block), N = %d trials per pair; offsets are steps s+off." % NB1)
    print("HW = Hamming weight of the 256-bit state XOR difference")
    print("(an unrelated pair averages ~= 128).")
    print("-" * 72)
    b1 = part_b1()
    # Rank pairs: slowest diffusion = lowest mean HW at offset 3,
    # tie-break offset 2, then the pair itself.
    ranked = sorted(PAIRS, key=lambda p: (mean_hw(b1[p], 3),
                                          mean_hw(b1[p], 2), p))
    ds = {p: diffusion_step(b1[p]) for p in PAIRS}
    from collections import Counter as C2
    dcount = C2(ds[p] for p in PAIRS)
    print("Diffusion step D(pair) at s = 8 (first offset with mean HW")
    print(">= 64 AND all-8-words-nonzero in >= 99% of trials):")
    for d in sorted(dcount, key=lambda x: (x is None, x)):
        print("  D = %s : %d pairs" % (d, dcount[d]))
    total_zero = sum(b1[p][off][2] for p in PAIRS for off in OFFSETS)
    total_obs = len(PAIRS) * NB1 * len(OFFSETS)
    print("Trials whose state difference returned to exactly zero at any")
    print("measured step: %d of %d (pair, trial, step) observations."
          % (total_zero, total_obs))
    print()
    print("Mean HW by pair class at s = 8 (min over pairs in class):")
    for cls in ("adjacent", "bit31", "other"):
        members = [p for p in PAIRS if pair_class(p) == cls]
        cells = []
        for off in (0, 1, 2, 3, 4, 8):
            cells.append(min(mean_hw(b1[p], off) for p in members))
        print("  %-8s (%3d pairs): %s"
              % (cls, len(members), " ".join("%6.1f" % c for c in cells)))
    print("  (columns: offsets 0, 1, 2, 3, 4, 8)")
    print()
    print("The 20 slowest-diffusing pairs at s = 8 (by mean HW at")
    print("offset 3, tie-break offset 2):")
    print("  pair        dW mask    | HW@1   HW@2   HW@3   HW@4   HW@8 | D")
    for p in ranked[:20]:
        mask = (1 << p[0]) | (1 << p[1])
        print("  (%2d,%2d)    %08x | %6.1f %6.1f %6.1f %6.1f %6.1f | %s"
              % (p[0], p[1], mask, mean_hw(b1[p], 1), mean_hw(b1[p], 2),
                 mean_hw(b1[p], 3), mean_hw(b1[p], 4), mean_hw(b1[p], 8),
                 ds[p]))
    print()
    print("Full table, all 496 pairs at s = 8 (D, mean HW at offsets")
    print("2 and 3), sorted by (D desc, HW@3 asc, pair):")
    full = sorted(PAIRS, key=lambda p: (-(ds[p] if ds[p] is not None else 99),
                                        mean_hw(b1[p], 3), p))
    line = []
    for p in full:
        line.append("(%d,%d):D%s/%.0f/%.0f"
                    % (p[0], p[1], ds[p], mean_hw(b1[p], 2),
                       mean_hw(b1[p], 3)))
        if len(line) == 3:
            print("  " + "  ".join("%-24s" % x for x in line))
            line = []
    if line:
        print("  " + "  ".join("%-24s" % x for x in line))

    print()
    print("PART B2 -- promising classes at larger N, s in {0, 8, 16},")
    print("ensemble E1, N = %d trials per (s, pair). Classes: adjacent" % NB2)
    print("bits (b, b+1) and pairs involving bit 31 (61 pairs total).")
    print("-" * 72)
    b2, cand = part_b2()
    worst = 0
    for s in (0, 8, 16):
        cells = {}
        for off in (0, 1, 2, 3, 4, 8):
            cells[off] = min(mean_hw(b2[(s, p)], off) for p in cand)
        dmax = max(diffusion_step(b2[(s, p)]) for p in cand)
        worst = max(worst, dmax)
        slowest = min(cand, key=lambda p: (mean_hw(b2[(s, p)], 3),
                                           mean_hw(b2[(s, p)], 2), p))
        print("  s = %2d: min mean HW at offsets 0,1,2,3,4,8 = %s"
              % (s, " ".join("%6.1f" % cells[o] for o in (0, 1, 2, 3, 4, 8))))
        print("         max D over the 61 pairs = %d; slowest pair = "
              "(%d,%d) (HW@3 = %.1f)"
              % (dmax, slowest[0], slowest[1], mean_hw(b2[(s, slowest)], 3)))
    z2 = sum(b2[k][off][2] for k in b2 for off in OFFSETS)
    print("Zero-state returns in Part B2: %d. Worst D over all (s, pair)"
          % z2)
    print("in the promising classes: offset %d." % worst)

    print()
    print("PART C -- modal exact-pattern concentration, ensemble E2")
    print("(uniform random state at step s, pair run forward on both")
    print("paths), s = 8, N = %d trials per case. Cases: the 4 slowest-" % NC)
    print("diffusing pairs from Part B1 plus the special candidates")
    print("(30,31) and (0,31) if not already included (max 6 cases).")
    print("-" * 72)
    cases = list(ranked[:4])
    for special in ((30, 31), (0, 31)):
        if special not in cases:
            cases.append(special)
    cases = cases[:6]
    for (pair, rows) in part_c(cases):
        mask = (1 << pair[0]) | (1 << pair[1])
        print("Case s = 8, pair (%d,%d) (dW = %08x):" % (pair[0], pair[1], mask))
        for (off, pat, cnt, n) in rows:
            lg = math.log2(cnt / n) if cnt else float("-inf")
            print("  after step %2d: modal count %d / %d  (2^%.2f)"
                  % (8 + off, cnt, n, lg))
            print("    modal pattern: %s" % fmt_pat(pat))

    print()
    print("END OF OUTPUT")


if __name__ == "__main__":
    main()
