#!/usr/bin/env python3
"""Wall check — no auxiliary differential cancels by any boundary k <= 7.

Verifies the load-bearing claims of the k<=7 closure proof:

1. The flush identity (the proof's engine, T1-elimination / Rule 1):
   for every step t of every trajectory,
       e_t - a_t  ==  a_{t-4} - T2_t   (mod 2^32),
   where T2_t = S0(a_{t-1}) + Maj(a_{t-1}, a_{t-2}, a_{t-3}).
   Checked on 50,000 random steps.

2. The forward induction step: from an identical pre-state, a step whose
   only difference is dW = v in the message word gives da = de = v
   exactly. Checked on 20,000 random steps.

3. The theorem statement, sampled: two executions from the same chaining
   value whose messages differ only in one of W0..W4 (nonzero delta) and
   agree on W5..W15: once the perturbed word has entered, the state
   difference never returns to zero at any boundary up to k = 7.
   Checked on 2,000 random instances (the k = 8 boundary is measured and
   reported, not asserted — k = 8 is the threshold where cancellation
   first becomes possible in principle).

Prints a JSON summary; exit 0 iff every asserted check passes.
"""
import json, random, sys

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
ch = lambda e, f, g: (e & f) ^ ((~e & M32) & g)
mj = lambda a, b, c: (a & b) ^ (a & c) ^ (b & c)

def step(state, w, t):
    a, b, c, d, e, f, g, h = state
    t1 = (h + S1(e) + ch(e, f, g) + K[t] + w) & M32
    t2 = (S0(a) + mj(a, b, c)) & M32
    return [(t1 + t2) & M32, a, b, c, (d + t1) & M32, e, f, g], t2

def main():
    rng = random.Random(20261203)
    out = {}

    # 1. flush identity on random trajectories
    n_id = 0; ok_id = True
    while n_id < 50000:
        state = [rng.getrandbits(32) for _ in range(8)]
        hist_a = state[0:1]  # a-values: index by step offset below
        a_vals = [state[3], state[2], state[1], state[0]]  # a_{-4..-1} = d,c,b,a of IV-like state
        # run steps, tracking a_t and e_t
        a_vals = [state[0], state[1], state[2], state[3]]  # will index a_{t} with offset
        seq_a = { -1: state[0], -2: state[1], -3: state[2], -4: state[3] }
        for t in range(16):
            state, t2 = step(state, rng.getrandbits(32), t)
            a_t, e_t = state[0], state[4]
            lhs = (e_t - a_t) & M32
            rhs = (seq_a[t-4] - t2) & M32 if t >= 0 else None
            # T2_t here was computed from a_{t-1},a_{t-2},a_{t-3} = pre-step a,b,c
            if lhs != rhs:
                ok_id = False
            seq_a[t] = a_t
            n_id += 1
            if n_id >= 50000: break
    out['flush_identity'] = {'checks': n_id, 'pass': ok_id}

    # 2. induction step: identical pre-state, dW = v -> da = de = v
    n_ind = 20000; ok_ind = True
    for _ in range(n_ind):
        state = [rng.getrandbits(32) for _ in range(8)]
        w = rng.getrandbits(32); v = rng.getrandbits(32) or 1
        t = rng.randrange(64)
        s1_, _ = step(state, w, t)
        s2_, _ = step(state, (w + v) & M32, t)
        if ((s2_[0] - s1_[0]) & M32) != v or ((s2_[4] - s1_[4]) & M32) != v:
            ok_ind = False; break
    out['induction_step'] = {'checks': n_ind, 'pass': ok_ind}

    # 3. theorem statement, sampled. A perturbation in word j enters at
    # step j; boundaries before that are trivially equal and are not
    # "cancellation". Assert: from the boundary after step j through the
    # boundary after step 6 (k <= 7 boundaries in the proof's counting),
    # the state difference never vanishes. The boundary after step 7
    # (k = 8, the threshold) is measured, not asserted.
    n_thm = 2000; ok_thm = True; step8_zero = 0
    for _ in range(n_thm):
        cv = [rng.getrandbits(32) for _ in range(8)]
        W = [rng.getrandbits(32) for _ in range(16)]
        j = rng.randrange(5)
        delta = rng.getrandbits(32) or 1
        W2 = W.copy(); W2[j] = (W2[j] + delta) & M32
        sA, sB = cv, cv
        for t in range(8):
            sA, _ = step(sA, W[t], t)
            sB, _ = step(sB, W2[t], t)
            diff = any(((x - y) & M32) != 0 for x, y in zip(sA, sB))
            if j <= t <= 6 and not diff:
                ok_thm = False
            if t == 7 and not diff:
                step8_zero += 1
    out['theorem_sampled'] = {'instances': n_thm, 'pass': ok_thm,
                              'boundary_after_step8_zero_count': step8_zero}

    out['pass'] = ok_id and ok_ind and ok_thm
    print(json.dumps(out, indent=1))
    sys.exit(0 if out['pass'] else 1)

if __name__ == '__main__':
    main()
