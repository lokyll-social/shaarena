#!/usr/bin/env python3
"""
DE-SINGLE-BIT-XOR-01 -- exact + measured XOR-difference diffusion of a
single-bit message disturbance in SHA-256 (hash mode, standard IV).

Family (see DEAD-END-2.md): single block, standard IV, identical chaining
input, state difference exactly zero before step s, and
    dW_t = 0 for t != s,   dW_s = 2^b  (exactly one bit, b in 0..31),
i.e. the two schedules differ only in one bit of one message word.
All differences are XOR differences (the semantics of the arena's
house-a trail segments).

Three computations:
  A. EXACT word-activity (zero-forcing) propagation for every s in 0..63:
     INACTIVE at a word proves the XOR difference there is exactly 0 for
     every pair in the family; ACTIVE means no structural zero-forcing.
  B. MEASURED bit-level diffusion, ensemble E1 (state at step s obtained
     by running a uniform random message block from the standard IV):
     for every s in 0..24 and every bit b, N_B trials; per step offset
     0..8 we record the mean Hamming weight of the 256-bit state XOR
     difference, the fraction of trials with all 8 state words nonzero,
     and the fraction with state difference exactly zero.
  C. MEASURED modal-pattern concentration, ensemble E2 (uniform random
     state at step s and uniform random schedule words; the pair is
     produced by actually running both paths forward from step s --
     house-a-001's ensemble; house-a-002 instead sampled entering pairs
     uniformly with the stated XOR difference, an ensemble difference
     discussed in DEAD-END-2.md sec. 2): for representative (s, b),
     N_C trials; the exact
     256-bit state difference after steps s, s+1, s+2 is counted and the
     modal (most frequent) pattern's frequency reported. A usable XOR
     trail needs such a modal pattern with non-negligible probability.

Deterministic: fixed seeds, stdlib only. Reruns byte-identically.
Environment overrides for smoke tests: DE2_NB, DE2_NC (trial counts).
"""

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
    # SHA-256("abc") from scratch, FIPS 180-4 example.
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
    """Exact word-activity propagation. Returns dict s -> (patterns,
    first step index (absolute) at which all 8 words are ACTIVE, or None).
    Activity rules are sound for zero-forcing under XOR semantics:
    a word's XOR difference is forced 0 iff every difference feeding it
    is 0 (XOR/rot/shift are linear; Ch/Maj vanish if all inputs vanish;
    a sum's XOR difference is 0 if all addend differences are 0)."""
    res = {}
    for s in range(64):
        act = [0] * 8  # a..h activity before step s: all zero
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


# ---------------------------------------------------------------- Part B
NB = int(os.environ.get("DE2_NB", "1024"))
OFFSETS = list(range(0, 9))  # steps s .. s+8


def part_b():
    """Returns rows: for each s in 0..24, aggregated over all 32 bits:
    per offset: mean HW (averaged over bits and trials), min over bits of
    mean HW, fraction of (bit,trial) with all 8 words nonzero (min over
    bits), zero-state count. Plus per-(s,b) diffusion step D(s,b):
    first offset where mean HW >= 64 AND all-nonzero fraction >= 0.99."""
    rng_master = random.Random(20261130)
    per_sb = {}   # (s,b) -> list per offset of [hw_sum, allnz, zero, n]
    for s in range(0, 25):
        for b in range(32):
            rng = random.Random(rng_master.getrandbits(64))
            acc = [[0, 0, 0, 0] for _ in OFFSETS]
            bit = 1 << b
            for _ in range(NB):
                block = [rng.getrandbits(32) for _ in range(16)]
                w = schedule(block)
                sta = tuple(H0)
                for t in range(s):
                    sta = step(sta, w[t], K[t])
                stb = sta
                for off, t in enumerate(range(s, s + 9)):
                    wa = w[t]
                    wb = (wa ^ bit) if t == s else wa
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
            per_sb[(s, b)] = acc
    return per_sb


def diffusion_step(acc):
    for off in OFFSETS:
        hw_sum, allnz, _zero, n = acc[off]
        if hw_sum / n >= 64.0 and allnz / n >= 0.99:
            return off
    return None


# ---------------------------------------------------------------- Part C
NC = int(os.environ.get("DE2_NC", str(1 << 20)))
CASES = [(8, 31, 1 << 21), (0, 0, NC), (16, 15, NC), (24, 7, NC)]


def part_c():
    """Ensemble E2: uniform random state at step s, uniform random W.
    Count exact state differences after steps s, s+1, s+2; report modal
    pattern and its count for each offset."""
    out = []
    for (s, b, n) in CASES:
        rng = random.Random(777000 + 1000 * s + b)
        bit = 1 << b
        counters = [Counter(), Counter(), Counter()]
        for _ in range(n):
            sta = tuple(rng.getrandbits(32) for _ in range(8))
            stb = sta
            for off, t in enumerate(range(s, s + 3)):
                wa = rng.getrandbits(32)
                wb = (wa ^ bit) if off == 0 else wa
                sta = step(sta, wa, K[t])
                stb = step(stb, wb, K[t])
                counters[off][tuple(x ^ y for x, y in zip(sta, stb))] += 1
        rows = []
        for off in range(3):
            pat, cnt = counters[off].most_common(1)[0]
            rows.append((off, pat, cnt, n))
        out.append((s, b, rows))
    return out


def fmt_pat(pat):
    return " ".join("%08x" % x for x in pat)


def main():
    print("DE-SINGLE-BIT-XOR-01 -- single-bit XOR disturbance diffusion")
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
    print("Injection step s : first step with all 8 state words ACTIVE")
    bad = []
    for s in range(64):
        pats, first8 = act[s]
        if s <= 24 or s in (32, 48, 60, 61, 62, 63):
            print("  s = %2d : %s" % (s, ("step %d (offset %d)"
                                          % (first8, first8 - s))
                                     if first8 is not None else "never"))
        if s <= 60 and first8 != s + 3:
            bad.append(s)
    print("Pattern after steps s..s+3 (every s): 10001000 -> 11001100 ->")
    print("  11101110 -> 11111111; first-8/8 at offset 3 for all s <= 60:",
          "YES" if not bad else ("NO: %s" % bad))
    print("  (s = 61, 62, 63 reach only 6, 4, 2 active output words: the")
    print("   disturbance has not finished spreading when the block ends.)")

    print()
    print("PART B -- measured bit diffusion, ensemble E1 (state evolved")
    print("from the standard IV on a uniform random block), N = %d trials" % NB)
    print("per (s, bit); offsets are steps s+off. HW = Hamming weight of")
    print("the 256-bit state XOR difference (random pair ~= 128).")
    print("-" * 72)
    per_sb = part_b()
    print(" s | mean HW at offsets 0..4, 8 (min over bits) | "
          "max D(s,b) | zero-state trials")
    worst_d = 0
    total_zero = 0
    total_trials = 0
    for s in range(0, 25):
        cells = []
        for off in (0, 1, 2, 3, 4, 8):
            means = [per_sb[(s, b)][off][0] / per_sb[(s, b)][off][3]
                     for b in range(32)]
            cells.append(min(means))
        ds = [diffusion_step(per_sb[(s, b)]) for b in range(32)]
        dmax = max(d for d in ds if d is not None)
        worst_d = max(worst_d, dmax)
        z = sum(per_sb[(s, b)][off][2] for b in range(32) for off in OFFSETS)
        total_zero += z
        total_trials += 32 * NB * len(OFFSETS)
        print(" %2d | %s | %d | %d"
              % (s, " ".join("%6.1f" % c for c in cells), dmax, z))
    print("D(s,b) = first offset with mean HW >= 64 AND all-8-words-")
    print("nonzero in >= 99%% of trials. Worst D over s in 0..24, all")
    print("bits: offset %d. Trials whose state difference returned to" % worst_d)
    print("exactly zero at any measured step: %d of %d (bit, trial, step)"
          % (total_zero, total_trials))
    print("observations.")

    print()
    print("PART C -- modal exact-pattern concentration, ensemble E2")
    print("(uniform random state at step s, pair run forward on both")
    print("paths; cf. house-a-001/002 -- ensemble note in DEAD-END-2.md).")
    print("A trail segment needs one exact output difference with usable")
    print("probability; the modal frequency is that probability's ceiling.")
    print("-" * 72)
    for (s, b, rows) in part_c():
        print("Case s = %d, bit %d (dW = %08x):" % (s, b, 1 << b))
        for (off, pat, cnt, n) in rows:
            import math
            lg = math.log2(cnt / n) if cnt else float("-inf")
            print("  after step %2d: modal count %d / %d  (2^%.2f)"
                  % (s + off, cnt, n, lg))
            print("    modal pattern: %s" % fmt_pat(pat))

    print()
    print("END OF OUTPUT")


if __name__ == "__main__":
    main()
