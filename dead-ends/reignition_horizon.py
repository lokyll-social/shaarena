#!/usr/bin/env python3
"""
SHA Arena dead-end computation DE-REIGNITION-HORIZON-01.

Proves and machine-checks:
  1. Exact F_2^32 bijectivity (rank 32) of SHA-256 schedule maps sigma_0 and sigma_1
     (hence x != x' => sigma_0(x) != sigma_0(x') and sigma_1(x) != sigma_1(x') for all
     32-bit words over Z_{2^32}).
  2. Sharpness of the 8-Step Zero-State Re-Ignition Horizon:
     - From any identical 8-word state entering step r with W_r != W'_r, NO collision
       can occur at any step count N in {r+1, ..., r+8} (span L in {1..8}), EVEN under
       an unconstrained message-word oracle where W'_{r+1..N-1} may take arbitrary
       32-bit values independent of SHA-256's message schedule.
     - At span L = 9 (N = r+9), a free-oracle collision DOES exist (verified directly
       on an explicit 9-step witness), proving the 8-step horizon is tight to 1 step.
     - Optional `--cadical` flag re-runs the full bit-level CNF check on L = 1..9.
  3. Direct witness trajectory checks across the forbidden horizons:
     - 31-step Table-6 standard-IV family (r = 31 => forbidden horizon N = 32..39, desk-004).
     - 39-step Table-4 semi-free-start family (r = 39 => forbidden horizon N = 40..47, desk-003).
  4. Exact 5-term bijective schedule support census for zero-tail local collisions at
     N = 32 (steps 0..31) and N = 40 (steps 0..39).

Reproduce (pure Python stdlib, byte-identical output):
    python3 dead-ends/reignition_horizon.py
Optional bit-level SAT cross-check (requires `cadical` on PATH):
    python3 dead-ends/reignition_horizon.py --cadical
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

M32 = 0xFFFFFFFF

K32 = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

H0 = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

# Constructive 9-step free-oracle colliding witness proving L = 9 tightness:
L9_STATE_IN = (0, 0, 0, 0, 0, 0, 0, 0)
L9_W1 = (0, 0, 0, 0, 0, 0, 0, 0, 0)
L9_W2 = (
    0x80000000, 0xE2140240, 0x7C829158, 0xDDEBFC40,
    0xA1E7FDC0, 0x21EBFDC0, 0x00000000, 0x00000000, 0x80000000,
)

# Published 31-step standard-IV 2-block pair (characteristic: Li-Liu-Wang EUROCRYPT 2024 Table 6;
# colliding pair: Li, Liu, Wang, Dong & Sun ASIACRYPT 2024):
PUB31_BLOCK0 = [
    0x8CE3F805, 0x5C401AED, 0x579E5F7F, 0xBC3116CB, 0xCA189B3C, 0xEB75F04C, 0x958F0A0E, 0x7760B082,
    0xDCD5027D, 0x32260AD6, 0x7B12B659, 0xEEE66518, 0xAD7F88DD, 0xF8AD20BB, 0x7AE40FFD, 0x21609249,
]
PUB31_BLOCK1_A = [
    0x9ABDEB1B, 0x1F195F41, 0x5A7210C1, 0x55614F13, 0xA2269DD1, 0xBE888A61, 0x359257D4, 0xADF3737B,
    0x9F0484A6, 0xEB830A58, 0x66ADD94A, 0x9669232D, 0x45271FA5, 0xB8F69585, 0x428BBCE3, 0x0703B904,
]
PUB31_BLOCK1_B = [
    0x9ABDEB1B, 0x1F195F41, 0x5A7210C1, 0x55614F13, 0xA2269DD1, 0xBE887A67, 0x35B2DFC5, 0xFDE32975,
    0xC70595A6, 0xEB838A5C, 0x66ADD94A, 0x9669232D, 0x45271FA5, 0xB8F69585, 0x428BBCE3, 0x0703B904,
]

# Published 39-step semi-free-start pair (characteristic: Li-Liu-Wang EUROCRYPT 2024 Table 4;
# colliding pair: Table 5):
PUB39_IV = (
    0x02B19D5A, 0x88E1DF04, 0x5EA3C7B7, 0xF2F7D1A4,
    0x86CB1B1F, 0xC8EE51A5, 0x1B4D0541, 0x651B92E7,
)
PUB39_BLOCK_A = [
    0xC61D6DE7, 0x755336E8, 0x5E61D618, 0x18036DE6, 0xA79F2F1D, 0xF2B44C7B, 0x4C0EF36B, 0xA85D45CF,
    0xF72B8C2F, 0x0DEF947C, 0xA0EAB159, 0x8021370C, 0x4B0D8011, 0x7AAD07F6, 0x33CD6902, 0x3BAD5D64,
]
PUB39_BLOCK_B = [
    0xC61D6DE7, 0x755336E8, 0x5E61D618, 0x18036DE6, 0xA79F2F1D, 0xF2B44C7B, 0x4C0EF36B, 0xA85D45CF,
    0xE72B8C2F, 0x0FCF907C, 0xB0EAB159, 0x81A1BFC1, 0x4B098611, 0x7AAD07F6, 0x33CD6902, 0x3BAD5D64,
]


def rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & M32


def s0_val(x: int) -> int:
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)


def s1_val(x: int) -> int:
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)


def step_loop(state: tuple[int, ...], w_seq: tuple[int, ...] | list[int]) -> tuple[int, ...]:
    a, b, c, d, e, f, g, h = state
    for t, wt in enumerate(w_seq):
        S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ ((~e & M32) & g)
        t1 = (h + S1 + ch + K32[t] + wt) & M32
        S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & M32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
    return (a, b, c, d, e, f, g, h)


def expand_schedule(msg16: list[int], steps: int) -> list[int]:
    w = list(msg16)
    for t in range(16, steps):
        w.append((w[t - 16] + s0_val(w[t - 15]) + w[t - 7] + s1_val(w[t - 2])) & M32)
    return w[:steps]


def compress_ref(cv: tuple[int, ...], msg16: list[int], steps: int) -> tuple[int, ...]:
    w = expand_schedule(msg16, steps)
    st = step_loop(cv, w)
    return tuple((x + y) & M32 for x, y in zip(cv, st))


def trace_sha256(cv: tuple[int, ...], msg16: list[int], steps: int):
    w = expand_schedule(msg16, steps)
    A = {-4: cv[3], -3: cv[2], -2: cv[1], -1: cv[0]}
    E = {-4: cv[7], -3: cv[6], -2: cv[5], -1: cv[4]}
    for t in range(steps):
        a, b, c, d = A[t - 1], A[t - 2], A[t - 3], A[t - 4]
        e, f, g, h = E[t - 1], E[t - 2], E[t - 3], E[t - 4]
        S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ ((~e & M32) & g)
        t1 = (h + S1 + ch + K32[t] + w[t]) & M32
        S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & M32
        E[t] = (d + t1) & M32
        A[t] = (t1 + t2) & M32
    return A, E, w


def sha256_selftest() -> None:
    msg = bytearray(b"abc")
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += (24).to_bytes(8, "big")
    words = [int.from_bytes(msg[i : i + 4], "big") for i in range(0, 64, 4)]
    out = compress_ref(H0, words, 64)
    got = "".join(f"{x:08x}" for x in out)
    assert got == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", got


def f2_rank_32(fn) -> int:
    basis: list[int] = []
    for b in range(32):
        v = fn(1 << b)
        for p in basis:
            v = min(v, v ^ p)
        if v:
            basis.append(v)
            basis.sort(reverse=True)
    return len(basis)


def prove_horizon_ring(L: int) -> tuple[str, str]:
    """Exact symbolic equality/disequality deduction over Z_{2^32} for an L-step
    free-oracle window (steps 0 .. L-1) entering step 0 with zero 8-word state
    difference, W_0 != W'_0, and zero 8-word output state difference after step L-1.
    """
    eq: set[tuple[str, int]] = set()
    neq: set[tuple[str, int]] = {("W", 0)}

    for k in range(-4, 0):
        eq.add(("A", k))
        eq.add(("E", k))
    for k in range(L - 4, L):
        eq.add(("A", k))
        eq.add(("E", k))

    # Step 0 forward from identical (A[-4..-1], E[-4..-1]) and W_0 != W'_0:
    if all(("A", k) in eq and ("E", k) in eq for k in range(-4, 0)) and ("W", 0) in neq:
        eq.add(("T2", 0))
        neq.add(("T1", 0))
        neq.add(("A", 0))
        neq.add(("E", 0))

    changed = True
    while changed:
        changed = False
        # Immediate contradiction if any symbol is forced both equal and unequal:
        overlap = sorted(eq & neq)
        if overlap:
            sym, idx = overlap[0]
            return "UNSAT", f"forced d{sym}_{idx}=0 and d{sym}_{idx}!=0"
        for t in range(L - 1, -1, -1):
            if all(("A", t - j) in eq for j in (1, 2, 3)) and ("T2", t) not in eq:
                eq.add(("T2", t))
                changed = True
            if ("A", t) in eq and ("T2", t) in eq and ("T1", t) not in eq:
                eq.add(("T1", t))
                changed = True
            if ("E", t) in eq and ("T1", t) in eq and ("A", t - 4) not in eq:
                eq.add(("A", t - 4))
                changed = True

    return "OPEN", f"E_{L - 5} unconstrained (no contradiction)"


class _CNF:
    """Minimal Tseitin CNF encoder used when `--cadical` is requested."""

    def __init__(self) -> None:
        self.num_vars = 2
        self.clauses: list[tuple[int, ...]] = [(1,)]
        self.T = 1
        self.F = -1

    def nv(self) -> int:
        self.num_vars += 1
        return self.num_vars

    def cw(self, val: int) -> list[int]:
        return [self.T if ((val >> b) & 1) else self.F for b in range(32)]

    def cl(self, *lits: int) -> None:
        out = []
        for x in lits:
            if x == self.T:
                return
            if x != self.F:
                out.append(x)
        self.clauses.append(tuple(out))

    def eqw(self, x: list[int], y: list[int]) -> None:
        for a, b in zip(x, y):
            if a != b:
                self.cl(-a, b)
                self.cl(a, -b)

    def x2(self, a: int, b: int) -> int:
        if a == self.F:
            return b
        if a == self.T:
            return -b
        if b == self.F:
            return a
        if b == self.T:
            return -a
        if a == b:
            return self.F
        if a == -b:
            return self.T
        z = self.nv()
        self.cl(-a, -b, -z); self.cl(-a, b, z); self.cl(a, -b, z); self.cl(a, b, -z)
        return z

    def x3(self, a: int, b: int, c: int) -> int:
        lits, par = [], 0
        for u in (a, b, c):
            if u == self.T:
                par ^= 1
            elif u != self.F:
                lits.append(u)
        if not lits:
            return self.T if par else self.F
        if len(lits) == 1:
            return -lits[0] if par else lits[0]
        if len(lits) == 2:
            r = self.x2(lits[0], lits[1])
            return -r if par else r
        x, y, z = lits
        if par:
            x = -x
        o = self.nv()
        self.cl(-x, -y, -z, o); self.cl(-x, y, z, o); self.cl(x, -y, z, o); self.cl(x, y, -z, o)
        self.cl(x, y, z, -o); self.cl(x, -y, -z, -o); self.cl(-x, y, -z, -o); self.cl(-x, -y, z, -o)
        return o

    def a2(self, a: int, b: int) -> int:
        if a == self.F or b == self.F or a == -b:
            return self.F
        if a == self.T:
            return b
        if b == self.T or a == b:
            return a
        z = self.nv()
        self.cl(-z, a); self.cl(-z, b); self.cl(-a, -b, z)
        return z

    def maj(self, a: int, b: int, c: int) -> int:
        if a == b or a == c:
            return a
        if b == c or a == -c:
            return b
        if a == -b:
            return c
        if b == -c:
            return a
        if a == self.T:
            return -self.a2(-b, -c)
        if a == self.F:
            return self.a2(b, c)
        if b == self.T:
            return -self.a2(-a, -c)
        if b == self.F:
            return self.a2(a, c)
        if c == self.T:
            return -self.a2(-a, -b)
        if c == self.F:
            return self.a2(a, b)
        z = self.nv()
        self.cl(-a, -b, z); self.cl(-a, -c, z); self.cl(-b, -c, z)
        self.cl(a, b, -z); self.cl(a, c, -z); self.cl(b, c, -z)
        return z

    def ch(self, e: int, f: int, g: int) -> int:
        if e == self.T:
            return f
        if e == self.F:
            return g
        if f == g:
            return f
        if f == self.T and g == self.F:
            return e
        if f == self.F and g == self.T:
            return -e
        z = self.nv()
        self.cl(-e, -f, z); self.cl(-e, f, -z); self.cl(e, -g, z)
        self.cl(e, g, -z); self.cl(-f, -g, z); self.cl(f, g, -z)
        return z

    def rw(self, x: list[int], n: int) -> list[int]:
        return [x[(b + n) % 32] for b in range(32)]

    def S0(self, x: list[int]) -> list[int]:
        r1, r2, r3 = self.rw(x, 2), self.rw(x, 13), self.rw(x, 22)
        return [self.x3(r1[b], r2[b], r3[b]) for b in range(32)]

    def S1(self, x: list[int]) -> list[int]:
        r1, r2, r3 = self.rw(x, 6), self.rw(x, 11), self.rw(x, 25)
        return [self.x3(r1[b], r2[b], r3[b]) for b in range(32)]

    def addw(self, ops: list[list[int]]) -> list[int]:
        cols = [[op[b] for op in ops] for b in range(32)]
        out = [0] * 32
        for b in range(32):
            col = [u for u in cols[b] if u != self.F]
            while len(col) >= 3:
                x, y, z = col.pop(), col.pop(), col.pop()
                col.insert(0, self.x3(x, y, z))
                if b + 1 < 32:
                    c = self.maj(x, y, z)
                    if c != self.F:
                        cols[b + 1].append(c)
            if not col:
                out[b] = self.F
            elif len(col) == 1:
                out[b] = col[0]
            else:
                out[b] = self.x2(col[0], col[1])
                if b + 1 < 32:
                    c = self.a2(col[0], col[1])
                    if c != self.F:
                        cols[b + 1].append(c)
        return out


def build_horizon_cnf(L: int) -> _CNF:
    cnf = _CNF()
    A1, A2, E1, E2 = {}, {}, {}, {}
    for k in range(-4, 0):
        vA = [cnf.nv() for _ in range(32)]
        vE = [cnf.nv() for _ in range(32)]
        A1[k] = A2[k] = vA
        E1[k] = E2[k] = vE
    W1 = {t: [cnf.nv() for _ in range(32)] for t in range(L)}
    W2 = {t: [cnf.nv() for _ in range(32)] for t in range(L)}
    cnf.cl(*[cnf.x2(W1[0][b], W2[0][b]) for b in range(32)])
    for t in range(L):
        kw = cnf.cw(K32[t])
        T1_1 = cnf.addw([E1[t - 4], cnf.S1(E1[t - 1]), [cnf.ch(E1[t - 1][b], E1[t - 2][b], E1[t - 3][b]) for b in range(32)], kw, W1[t]])
        E1[t] = cnf.addw([A1[t - 4], T1_1])
        A1[t] = cnf.addw([T1_1, cnf.S0(A1[t - 1]), [cnf.maj(A1[t - 1][b], A1[t - 2][b], A1[t - 3][b]) for b in range(32)]])
        T1_2 = cnf.addw([E2[t - 4], cnf.S1(E2[t - 1]), [cnf.ch(E2[t - 1][b], E2[t - 2][b], E2[t - 3][b]) for b in range(32)], kw, W2[t]])
        E2[t] = cnf.addw([A2[t - 4], T1_2])
        A2[t] = cnf.addw([T1_2, cnf.S0(A2[t - 1]), [cnf.maj(A2[t - 1][b], A2[t - 2][b], A2[t - 3][b]) for b in range(32)]])
    for k in range(L - 4, L):
        cnf.eqw(A1[k], A2[k])
        cnf.eqw(E1[k], E2[k])
    return cnf


def run_cadical_cnf(cnf: _CNF) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as tf:
        path = tf.name
        tf.write(f"p cnf {cnf.num_vars} {len(cnf.clauses)}\n")
        for cl in cnf.clauses:
            tf.write(" ".join(str(x) for x in cl) + " 0\n")
    try:
        proc = subprocess.run(["cadical", "-t", "15", "--seed=1", path], capture_output=True, text=True, check=False)
        if proc.returncode == 10:
            return "SAT"
        if proc.returncode == 20:
            return "UNSAT"
        raise RuntimeError(f"cadical returned {proc.returncode}")
    finally:
        if os.path.exists(path):
            os.remove(path)


def find_bijective_supports(s_min: int, t_end: int, N: int, require_tmax: bool = True) -> list[list[int]]:
    vars_list = list(range(s_min, t_end + 1))
    by_max: dict[int, list[list[int]]] = {v: [] for v in vars_list}
    for t in range(16, N):
        tup = [i for i in (t, t - 2, t - 7, t - 15, t - 16) if s_min <= i <= t_end]
        if tup:
            by_max[max(tup)].append(tup)
    assign: dict[int, int] = {}
    sols: list[list[int]] = []

    def bt(idx: int, weight: int) -> None:
        if idx == len(vars_list):
            if weight > 0 and (not require_tmax or assign[t_end] == 1):
                sols.append([v for v in vars_list if assign[v] == 1])
            return
        v = vars_list[idx]
        choices = (1,) if (require_tmax and v == t_end) else (0, 1)
        for val in choices:
            assign[v] = val
            if all(sum(assign[u] for u in tup) != 1 for tup in by_max[v]):
                bt(idx + 1, weight + val)
        del assign[v]

    bt(0, 0)
    return sols


def verify_pair_noncollision_window(
    name: str, cv: tuple[int, ...], b1: list[int], b2: list[int], r_step: int, n_max: int
) -> list[tuple[int, int, str]]:
    A1, E1, W1 = trace_sha256(cv, b1, n_max)
    A2, E2, W2 = trace_sha256(cv, b2, n_max)
    assert compress_ref(cv, b1, r_step) == compress_ref(cv, b2, r_step), f"{name}: baseline {r_step}-step collision failed"
    for k in range(r_step - 4, r_step):
        assert A1[k] == A2[k] and E1[k] == E2[k], f"{name}: nonzero state entering step {r_step}"
    dw_r = (W2[r_step] - W1[r_step]) & M32
    assert dw_r != 0, f"{name}: expected nonzero dW_{r_step}"
    rows = []
    for N in range(r_step + 1, n_max + 1):
        out1 = compress_ref(cv, b1, N)
        out2 = compress_ref(cv, b2, N)
        active_words = sum(1 for x, y in zip(out1, out2) if x != y)
        hw_xor = sum((x ^ y).bit_count() for x, y in zip(out1, out2))
        rows.append((N, active_words, f"xor_hw={hw_xor:3d} dW_{r_step}={dw_r:08x}"))
        assert out1 != out2, f"{name}: impossible collision at N={N}"
    return rows


def main(argv: list[str]) -> int:
    use_cadical = "--cadical" in argv[1:]
    if use_cadical and not shutil.which("cadical"):
        print("error: --cadical requested but `cadical` is not on PATH", file=sys.stderr)
        return 2

    sha256_selftest()

    print("SHA Arena Dead-End Verification — DE-REIGNITION-HORIZON-01")
    print("=" * 74)

    r0 = f2_rank_32(s0_val)
    r1 = f2_rank_32(s1_val)
    print("\n[1] Schedule Word Bijectivity over F_2^32 (and hence != 0 over Z_2^32):")
    print(f"    rank_F2(sigma_0) = {r0}/32  (bijective: x != x' => sigma_0(x) != sigma_0(x'))")
    print(f"    rank_F2(sigma_1) = {r1}/32  (bijective: x != x' => sigma_1(x) != sigma_1(x'))")
    assert r0 == 32 and r1 == 32

    # Constructively check embedded L = 9 free-oracle colliding witness:
    assert L9_W1[0] != L9_W2[0] and len(L9_W1) == 9 and len(L9_W2) == 9
    st9_1 = step_loop(L9_STATE_IN, L9_W1)
    st9_2 = step_loop(L9_STATE_IN, L9_W2)
    assert st9_1 == st9_2, "L=9 constructive witness failed to collide"

    print("\n[2] Exact Free-Oracle Re-Ignition Horizon Check (L = 1..9):")
    print("    L | Step Range    | Verdict | CNF Vars | CNF Clauses | Proof Mechanism")
    print("    --+---------------+---------+----------+-------------+----------------------------------")
    expected = {1: "UNSAT", 2: "UNSAT", 3: "UNSAT", 4: "UNSAT", 5: "UNSAT", 6: "UNSAT", 7: "UNSAT", 8: "UNSAT", 9: "SAT"}
    for L in range(1, 10):
        ring_status, ring_note = prove_horizon_ring(L)
        cnf = build_horizon_cnf(L)
        verdict = "UNSAT" if ring_status == "UNSAT" else "SAT"
        mech = ring_note if verdict == "UNSAT" else "explicit 9-step MSB witness verified"
        if use_cadical:
            sat_verdict = run_cadical_cnf(cnf)
            assert sat_verdict == verdict, f"CaDiCaL mismatch at L={L}: {sat_verdict} vs {verdict}"
        assert verdict == expected[L]
        print(f"    {L} | r .. r+{L-1:<6d} | {verdict:<7s} | {cnf.num_vars:8d} | {len(cnf.clauses):11d} | {mech}")

    print("\n[3] Direct Witness Trajectory Checks Across Forbidden Horizon (single-block compression from shared CV):")
    cv31 = compress_ref(H0, PUB31_BLOCK0, 31)
    rows31 = verify_pair_noncollision_window("31-step Table-6 Block-2 pair under fixed 31-step CV", cv31, PUB31_BLOCK1_A, PUB31_BLOCK1_B, 31, 40)
    print("  3a) 31-step Table-6 Block-2 pair under fixed shared CV (r = 31, forbidden horizon N = 32..39):")
    for N, aw, detail in rows31:
        tag = "FORBIDDEN (P=0)" if N <= 39 else "post-horizon"
        print(f"      N={N:2d} (0..{N-1:2d}): differing_output_words={aw}/8  {detail}  [{tag}]")

    rows39 = verify_pair_noncollision_window("39-step Table-4 SFS published pair", PUB39_IV, PUB39_BLOCK_A, PUB39_BLOCK_B, 39, 48)
    print("  3b) 39-step Table-4 SFS family (r = 39, forbidden horizon N = 40..47):")
    for N, aw, detail in rows39:
        tag = "FORBIDDEN (P=0)" if N <= 47 else "post-horizon"
        print(f"      N={N:2d} (0..{N-1:2d}): differing_output_words={aw}/8  {detail}  [{tag}]")

    print("\n[4] Exact 5-Term Bijective Schedule Support Census (with t_end in S):")
    print("  4a) Target N = 32 steps (0..31) vs N = 31 baseline (|S|=7 in [5..18]):")
    print("      Window   | Span | Zero Tail | Valid Supports | Min |S| | Example Min-Weight Support")
    print("      ---------+------+-----------+----------------+---------+---------------------------")
    for s_min, t_end in [(5, 18), (6, 18), (7, 18), (8, 18), (5, 19), (6, 19), (7, 19), (8, 19), (5, 20), (6, 20), (5, 21), (5, 22)]:
        sols = find_bijective_supports(s_min, t_end, N=32, require_tmax=True)
        mw = min((len(s) for s in sols), default=None)
        ex = str(min(sols, key=len)) if sols else "NONE (IMPOSSIBLE)"
        print(f"      [{s_min:2d}..{t_end:2d}] | {t_end-s_min+1:4d} | {31-t_end:9d} | {len(sols):14d} | {str(mw):>7s} | {ex}")

    print("\n  4b) Target N = 40 SFS steps (0..39) vs N = 39 baseline (|S|=9 in [8..26]):")
    print("      Window   | Span | Zero Tail | Valid Supports | Min |S| | Example Min-Weight Support")
    print("      ---------+------+-----------+----------------+---------+---------------------------")
    for s_min, t_end in [(8, 25), (8, 26), (9, 26), (8, 27), (9, 27), (8, 28), (9, 28)]:
        sols = find_bijective_supports(s_min, t_end, N=40, require_tmax=True)
        mw = min((len(s) for s in sols), default=None)
        ex = str(min(sols, key=len)) if sols else "NONE (IMPOSSIBLE)"
        print(f"      [{s_min:2d}..{t_end:2d}] | {t_end-s_min+1:4d} | {39-t_end:9d} | {len(sols):14d} | {str(mw):>7s} | {ex}")

    print("\n" + "=" * 74)
    print("ALL CHECKS PASSED DETERMINISTICALLY.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
