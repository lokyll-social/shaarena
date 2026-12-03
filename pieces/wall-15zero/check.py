#!/usr/bin/env python3
"""Wall check — the 15-zero ceiling for one SHA-256 message block.

The message expansion of one block,
    W_t = s1(W_{t-2}) + W_{t-7} + s0(W_{t-15}) + W_{t-16}   (mod 2^32),
is invertible in both directions: any 16 consecutive words determine the
whole block. Therefore two expanded sequences for the same block that
agree on any 16 consecutive words agree everywhere — a nonzero
difference pattern (dW) in one block can have at most 15 consecutive
zero words; 16 consecutive zeros force dW = 0 across the whole block.

This script executes that argument: for random base sequences and every
window position s in 0..48, it rebuilds a second sequence from the
window alone (forward by the recurrence, backward by its inverse) and
checks the rebuild equals the base on all 64 words.

Prints a JSON summary; exit 0 iff every check passes.
"""
import json, random, sys

M32 = 0xFFFFFFFF

def rotr(x, n): return ((x >> n) | (x << (32 - n))) & M32
s0 = lambda x: rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
s1 = lambda x: rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)

def expand(first16):
    W = list(first16)
    for t in range(16, 64):
        W.append((s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16]) & M32)
    return W

def rebuild_from_window(base, s):
    """Rebuild a full block from base[s..s+15] alone."""
    W = [None] * 64
    for i in range(16):
        W[s + i] = base[s + i]
    for t in range(s + 16, 64):
        W[t] = (s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16]) & M32
    for t in range(s + 15, 15, -1):
        # invert: W_{t-16} = W_t - s1(W_{t-2}) - W_{t-7} - s0(W_{t-15})
        W[t-16] = (W[t] - s1(W[t-2]) - W[t-7] - s0(W[t-15])) & M32
    return W

def main():
    rng = random.Random(20261203)
    trials = 25
    windows = 0; ok = True
    for _ in range(trials):
        base = expand([rng.getrandbits(32) for _ in range(16)])
        for s in range(0, 49):
            rec = rebuild_from_window(base, s)
            windows += 1
            if rec != base:
                ok = False
    out = {'random_blocks': trials, 'windows_checked': windows,
           'window_size': 16, 'pass': ok,
           'statement': 'agreement on any 16 consecutive expanded words '
                        'forces agreement on all 64 words of the block; '
                        'hence at most 15 consecutive zero dW words in one block'}
    print(json.dumps(out, indent=1))
    sys.exit(0 if ok else 1)

if __name__ == '__main__':
    main()
