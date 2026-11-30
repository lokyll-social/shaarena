#!/usr/bin/env python3
"""
SHA Arena house dead-end computation DE-LATE-SINGLE-WORD-01.

Family under test (defined exactly in DEAD-END.md):
  Single-block SHA-256 compression, standard IV, identical chaining input
  for both members of the pair. At the message-schedule level the pair
  satisfies
      dW_t = 0  for all t != s,   dW_s != 0,
  for one fixed injection step s in [20, 63]. No difference is injected at
  any other step, and no local collision precedes step s (the state
  difference is exactly zero before step s).

This script performs an EXACT activity (zero-forcing) propagation of the
difference pattern through steps s..63 of the SHA-256 compression function
(FIPS 180-4), plus an empirical soundness spot-check against a real
implementation of the compression function.

Activity model (deterministic, and SOUND for zero-forcing):
  Each 32-bit word carries one bit: ACTIVE (its difference is not forced
  to zero) or INACTIVE (its difference is exactly zero for EVERY pair in
  the family). Propagation rules:
    - XOR / rotation / shift (Sigma, sigma): output ACTIVE iff input ACTIVE
      (these are XOR-linear, so XOR-difference propagates exactly).
    - Ch / Maj: output INACTIVE iff ALL input differences are zero,
      else ACTIVE.
    - Addition mod 2^32: output INACTIVE iff ALL addend differences are
      zero, else ACTIVE (a nonzero addend difference can cancel in a
      specific instance, but is never forced to zero by the structure).
  Therefore: wherever this computation says INACTIVE, the true difference
  is exactly 0 for every pair in the family. Wherever it says ACTIVE, no
  structural cancellation exists -- the difference can only vanish by an
  exact numerical coincidence in a modular addition.

An "active addition" is one modular addition (of the 7 in each step:
4 building T1, 1 building T2, 1 forming a, 1 forming e) that receives at
least one ACTIVE input. Partial-sum activity is the OR of the activities
of all terms included so far, matching the code below literally.

Reproduce:  python3 late_single_word_diffusion.py
Deterministic: the only randomness is a fixed-seed spot-check whose
assertions must hold for ANY sample; the printed table is exact.
"""

import random

MASK = 0xFFFFFFFF

K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK


# ---------------------------------------------------------------------------
# Real SHA-256 compression function (for the soundness spot-check only)
# ---------------------------------------------------------------------------

def expand(words16):
    W = list(words16) + [0] * 48
    for t in range(16, 64):
        s0 = rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >> 3)
        s1 = rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >> 10)
        W[t] = (W[t - 16] + s0 + W[t - 7] + s1) & MASK
    return W


def compress_states(W, iv):
    """Return the list of states (a..h) after each of the 64 steps."""
    a, b, c, d, e, f, g, h = iv
    states = []
    for t in range(64):
        S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ ((~e & MASK) & g)
        T1 = (h + S1 + ch + K[t] + W[t]) & MASK
        S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        T2 = (S0 + maj) & MASK
        h, g, f, e, d, c, b, a = g, f, e, (d + T1) & MASK, c, b, a, (T1 + T2) & MASK
        states.append((a, b, c, d, e, f, g, h))
    return states


def sha256_selftest():
    """Validate expand/compress against the known SHA-256('abc') digest."""
    msg = bytearray(b"abc")
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += (24).to_bytes(8, "big")
    words = [int.from_bytes(msg[i:i + 4], "big") for i in range(0, 64, 4)]
    W = expand(words)
    st = compress_states(W, IV)[-1]
    digest = b"".join(((x + y) & MASK).to_bytes(4, "big")
                      for x, y in zip(st, IV)).hex()
    assert digest == ("ba7816bf8f01cfea414140de5dae2223"
                      "b00361a396177a9cb410ff61f20015ad"), digest
    return digest


# ---------------------------------------------------------------------------
# Exact activity propagation
# ---------------------------------------------------------------------------

def activity_run(s):
    """
    Propagate the activity pattern for injection step s.
    Returns dict with per-step data for steps s..63.
    State activity is a list of 8 booleans in a..h order, taken AFTER
    the step completes.
    """
    act = [False] * 8  # a b c d e f g h, before step 0
    rows = []
    total_active_additions = 0
    first_full_step = None
    for t in range(64):
        w_act = (t == s)
        a, b, c, d, e, f, g, h = act
        n_active_add = 0

        # T1 = h + S1(e) + Ch(e,f,g) + K[t] + W[t]   (4 additions)
        s1_act = e
        ch_act = e or f or g
        acc = h
        if acc or s1_act:
            n_active_add += 1
        acc = acc or s1_act
        if acc or ch_act:
            n_active_add += 1
        acc = acc or ch_act
        if acc or False:  # + K[t]: constant, difference exactly zero
            n_active_add += 1
        acc = acc or False
        if acc or w_act:
            n_active_add += 1
        t1_act = acc or w_act

        # T2 = S0(a) + Maj(a,b,c)   (1 addition)
        s0_act = a
        maj_act = a or b or c
        if s0_act or maj_act:
            n_active_add += 1
        t2_act = s0_act or maj_act

        # a_new = T1 + T2 ; e_new = d + T1   (2 additions)
        if t1_act or t2_act:
            n_active_add += 1
        a_new_act = t1_act or t2_act
        if d or t1_act:
            n_active_add += 1
        e_new_act = d or t1_act

        act = [a_new_act, a, b, c, e_new_act, e, f, g]
        if t >= s:
            total_active_additions += n_active_add
            n_active = sum(act)
            if n_active == 8 and first_full_step is None:
                first_full_step = t
            rows.append((t, n_active, n_active_add, "".join(
                "1" if x else "0" for x in act)))
    return {
        "rows": rows,
        "first_full_step": first_full_step,
        "active_additions": total_active_additions,
        "output_active_words": sum(act),
        "output_pattern": "".join("1" if x else "0" for x in act),
    }


def activity_pattern_upto(s, upto_step):
    """Activity pattern (a..h bitstring) after step `upto_step`, for the
    spot-check. Recomputed independently of the table code path above by
    truncating the same propagation."""
    act = [False] * 8
    for t in range(upto_step + 1):
        w_act = (t == s)
        a, b, c, d, e, f, g, h = act
        s1_act = e
        ch_act = e or f or g
        t1_act = h or s1_act or ch_act or w_act
        s0_act = a
        maj_act = a or b or c
        t2_act = s0_act or maj_act
        act = [t1_act or t2_act, a, b, c, d or t1_act, e, f, g]
    return act


# ---------------------------------------------------------------------------
# Empirical soundness spot-check
# ---------------------------------------------------------------------------

def spot_check(trials_per_s=200, seed=20261130):
    """
    For random base blocks and random nonzero XOR differences dW_s applied
    directly to the schedule (compression-function level, as the family is
    defined), verify at EVERY step: wherever the activity pattern says
    INACTIVE, the true XOR difference of that state word is exactly 0.
    Also count how often the final state difference is zero (a collision
    of the compression function before feed-forward; feed-forward adds the
    same chaining value to both sides, so its difference equals the state
    difference).
    """
    rng = random.Random(seed)
    checked_words = 0
    violations = 0
    zero_outputs = 0
    total_trials = 0
    for s in (20, 32, 48, 63):
        for _ in range(trials_per_s):
            words16 = [rng.getrandbits(32) for _ in range(16)]
            W = expand(words16)
            W2 = list(W)
            W2[s] ^= rng.getrandbits(32) | 1  # guaranteed nonzero dW_s
            st1 = compress_states(W, IV)
            st2 = compress_states(W2, IV)
            total_trials += 1
            for t in range(64):
                pat = activity_pattern_upto(s, t)
                for i in range(8):
                    if not pat[i]:
                        checked_words += 1
                        if (st1[t][i] ^ st2[t][i]) != 0:
                            violations += 1
            if all((x ^ y) == 0 for x, y in zip(st1[-1], st2[-1])):
                zero_outputs += 1
    return checked_words, violations, zero_outputs, total_trials


def main():
    digest = sha256_selftest()
    print("SHA-256 self-test (digest of 'abc'): %s  [OK]" % digest)
    print()
    print("Family: dW_t = 0 for t != s, dW_s != 0, standard IV, single block,")
    print("state difference exactly zero before step s. Activity bits are in")
    print("a..h order, taken AFTER the step. An addition is 'active' if at")
    print("least one of its two inputs is active (7 additions per step).")
    print()
    hdr = ("  s | steps | first step | active words | active additions |"
           " tail word-")
    print(hdr)
    print("    | left  | with 8/8   | at output    | in steps s..63   |"
          " cancellations")
    print("----+-------+------------+--------------+------------------+"
          "---------------")
    summary = {}
    for s in range(20, 64):
        r = activity_run(s)
        summary[s] = r
        ff = r["first_full_step"]
        ff_str = str(ff) if ff is not None else "never"
        print("%3d | %5d | %10s | %12d | %16d | %13d"
              % (s, 64 - s, ff_str, r["output_active_words"],
                 r["active_additions"], r["output_active_words"]))
    print()
    print("Detail, s = 20 (pattern after each step, a..h):")
    for (t, n_active, n_add, pat) in summary[20]["rows"]:
        print("  step %2d: active=%d additions=%d pattern=%s"
              % (t, n_active, n_add, pat))
    print()
    print("Detail, s = 63 (pattern after each step, a..h):")
    for (t, n_active, n_add, pat) in summary[63]["rows"]:
        print("  step %2d: active=%d additions=%d pattern=%s"
              % (t, n_active, n_add, pat))
    print()
    cw, viol, zo, tt = spot_check()
    print("Soundness spot-check: %d trials, %d inactive-word predictions"
          % (tt, cw))
    print("checked against the real compression function, violations: %d" % viol)
    print("Trials ending in a zero state difference: %d of %d" % (zo, tt))
    print()
    print("Reading of the numbers (see DEAD-END.md for the bounded claim):")
    print(" - For every s in [20,63], the output difference is structurally")
    print("   nonzero: at least 2 of the 8 output words are ACTIVE, and for")
    print("   s <= 60 all 8 output words are ACTIVE (pattern 11111111);")
    print("   s = 61, 62, 63 leave 6, 4, 2 output words ACTIVE.")
    print(" - Each ACTIVE output word is a full 32-bit word whose difference")
    print("   can vanish only by exact numerical cancellation in a modular")
    print("   addition -- it is not forced to zero by any structure in the")
    print("   family. The family's only difference freedom is the 32 bits")
    print("   of dW_s.")


if __name__ == "__main__":
    main()
