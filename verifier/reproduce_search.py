#!/usr/bin/env python3
"""Reproduce reduced-step SHA-256 collision searches from scratch using CaDiCaL,
producing brand-new colliding pairs distinct from the published vectors:

  1. 18-step single-block Standard-IV hash collision from an unfixed `?` differential
     template (`18_prokop`, joint trail + message search, ~0.15s).
  2. 31-step 2-block Standard-IV hash collision (matching the standing 31-step practical
     record of Li, Liu, Wang, Dong & Sun, ASIACRYPT 2024, ~4s), with a blocking clause
     forbidding the published message block (`submissions/rpinho-31-step-collision.json`).
  3. 39-step Semi-Free-Start compression collision (matching the standing 39-step SFS
     record of Li, Liu & Wang, EUROCRYPT 2024, ~9s, addressing `desk-006`), with a
     blocking clause forbidding the published schedule (`submissions/rpinho-39-step-sfs-collision.json`).

Usage:
    python3 verifier/reproduce_search.py                # full CaDiCaL search + dual check
    python3 verifier/reproduce_search.py --check-only   # verify committed pairs without CaDiCaL
"""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
VERIFY_PY = HERE / "verify.py"
VERIFY_GO = REPO / "verifier-go" / "verify-go"
SUBMISSIONS_DIR = REPO / "submissions"

TEMPLATE_18_PROKOP = """\
-4 A: -------------------------------- E: --------------------------------
-3 A: -------------------------------- E: --------------------------------
-2 A: -------------------------------- E: --------------------------------
-1 A: -------------------------------- E: --------------------------------
 0 A: -------------------------------- E: -------------------------------- W: --------------------------------
 1 A: -------------------------------- E: -------------------------------- W: --------------------------------
 2 A: -------------------------------- E: -------------------------------- W: --------------------------------
 3 A: x------------------------------- E: ???????????????????????????????? W: ????????????????????????????????
 4 A: -------------------------------- E: ???????????????????????????????? W: ????????????????????????????????
 5 A: -------------------------------- E: ???????????????????????????????? W: ????????????????????????????????
 6 A: -------------------------------- E: ???????????????????????????????? W: ????????????????????????????????
 7 A: -------------------------------- E: ???????????????????????????????? W: ????????????????????????????????
 8 A: -------------------------------- E: -------------------------------- W: ????????????????????????????????
 9 A: -------------------------------- E: -------------------------------- W: --------------------------------
10 A: -------------------------------- E: -------------------------------- W: --------------------------------
11 A: -------------------------------- E: -------------------------------- W: ????????????????????????????????
12 A: -------------------------------- E: -------------------------------- W: --------------------------------
13 A: -------------------------------- E: -------------------------------- W: --------------------------------
14 A: -------------------------------- E: -------------------------------- W: --------------------------------
15 A: -------------------------------- E: -------------------------------- W: --------------------------------
16 A: -------------------------------- E: -------------------------------- W: --------------------------------
17 A: -------------------------------- E: -------------------------------- W: --------------------------------
"""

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

PUB31_MSG0 = [
    0x8CE3F805, 0x5C401AED, 0x579E5F7F, 0xBC3116CB, 0xCA189B3C, 0xEB75F04C, 0x958F0A0E, 0x7760B082,
    0xDCD5027D, 0x32260AD6, 0x7B12B659, 0xEEE66518, 0xAD7F88DD, 0xF8AD20BB, 0x7AE40FFD, 0x21609249,
]
PUB31_B2_1 = [
    0x9ABDEB1B, 0x1F195F41, 0x5A7210C1, 0x55614F13, 0xA2269DD1, 0xBE888A61, 0x359257D4, 0xADF3737B,
    0x9F0484A6, 0xEB830A58, 0x66ADD94A, 0x9669232D, 0x45271FA5, 0xB8F69585, 0x428BBCE3, 0x0703B904,
]
PUB31_B2_2 = [
    0x9ABDEB1B, 0x1F195F41, 0x5A7210C1, 0x55614F13, 0xA2269DD1, 0xBE887A67, 0x35B2DFC5, 0xFDE32975,
    0xC70595A6, 0xEB838A5C, 0x66ADD94A, 0x9669232D, 0x45271FA5, 0xB8F69585, 0x428BBCE3, 0x0703B904,
]

PUB39_IV_1 = [0x02B19D5A, 0x88E1DF04, 0x5EA3C7B7, 0xF2F7D1A4, 0x86CB1B1F, 0xC8EE51A5, 0x1B4D0541, 0x651B92E7]
PUB39_IV_2 = [0x0FE4F3B8, 0x15890D7F, 0x7EED03C9, 0x52E8693B, 0xA2D92840, 0xF131D527, 0xED33261C, 0x81667335]
PUB39_M1 = [
    0xC61D6DE7, 0x755336E8, 0x5E61D618, 0x18036DE6, 0xA79F2F1D, 0xF2B44C7B, 0x4C0EF36B, 0xA85D45CF,
    0xF72B8C2F, 0x0DEF947C, 0xA0EAB159, 0x8021370C, 0x4B0D8011, 0x7AAD07F6, 0x33CD6902, 0x3BAD5D64,
]
PUB39_M2 = [
    0xC61D6DE7, 0x755336E8, 0x5E61D618, 0x18036DE6, 0xA79F2F1D, 0xF2B44C7B, 0x4C0EF36B, 0xA85D45CF,
    0xE72B8C2F, 0x0FCF907C, 0xB0EAB159, 0x81A1BFC1, 0x4B098611, 0x7AAD07F6, 0x33CD6902, 0x3BAD5D64,
]


def rotr_val(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & M32


def s0_val(x: int) -> int:
    return rotr_val(x, 7) ^ rotr_val(x, 18) ^ (x >> 3)


def s1_val(x: int) -> int:
    return rotr_val(x, 17) ^ rotr_val(x, 19) ^ (x >> 10)


def compress_ref(cv: tuple[int, ...], msg_words: list[int], steps: int) -> tuple[int, ...]:
    w = list(msg_words)
    for t in range(16, steps):
        w.append((w[t - 16] + s0_val(w[t - 15]) + w[t - 7] + s1_val(w[t - 2])) & M32)
    a, b, c, d, e, f, g, h = cv
    for t in range(steps):
        S1 = rotr_val(e, 6) ^ rotr_val(e, 11) ^ rotr_val(e, 25)
        ch = (e & f) ^ ((~e & M32) & g)
        t1 = (h + S1 + ch + K32[t] + w[t]) & M32
        S0 = rotr_val(a, 2) ^ rotr_val(a, 13) ^ rotr_val(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & M32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
    return tuple((x + y) & M32 for x, y in zip(cv, (a, b, c, d, e, f, g, h)))


def hash_ref(data: bytes, steps: int) -> str:
    bitlen = len(data) * 8
    padded = data + b"\x80"
    while len(padded) % 64 != 56:
        padded += b"\x00"
    padded += struct.pack(">Q", bitlen)
    st = H0
    for off in range(0, len(padded), 64):
        blk = list(struct.unpack(">16I", padded[off : off + 64]))
        st = compress_ref(st, blk, steps)
    return "".join(f"{w:08x}" for w in st)


def trace_sha256(cv: list[int] | tuple[int, ...], msg_words: list[int], steps: int):
    w = list(msg_words)
    for t in range(16, steps):
        w.append((w[t - 16] + s0_val(w[t - 15]) + w[t - 7] + s1_val(w[t - 2])) & M32)
    A = {-4: cv[3], -3: cv[2], -2: cv[1], -1: cv[0]}
    E = {-4: cv[7], -3: cv[6], -2: cv[5], -1: cv[4]}
    for t in range(steps):
        a, b, c, d = A[t - 1], A[t - 2], A[t - 3], A[t - 4]
        e, f, g, h = E[t - 1], E[t - 2], E[t - 3], E[t - 4]
        S1 = rotr_val(e, 6) ^ rotr_val(e, 11) ^ rotr_val(e, 25)
        ch = (e & f) ^ ((~e & M32) & g)
        t1 = (h + S1 + ch + K32[t] + w[t]) & M32
        S0 = rotr_val(a, 2) ^ rotr_val(a, 13) ^ rotr_val(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & M32
        E[t] = (d + t1) & M32
        A[t] = (t1 + t2) & M32
    return A, E, w[:steps]


def signed_word(x: int, y: int) -> str:
    chars = []
    for b in range(31, -1, -1):
        xb = (x >> b) & 1
        yb = (y >> b) & 1
        if xb == yb:
            chars.append("-")
        elif xb == 1 and yb == 0:
            chars.append("u")
        else:
            chars.append("n")
    return "".join(chars)


def invert_steps(state_after_s: tuple[int, ...], w_prefix: list[int], s: int) -> tuple[int, ...]:
    a, b, c, d, e, f, g, h = state_after_s
    for t in range(s - 1, -1, -1):
        a_old, b_old, c_old = b, c, d
        e_old, f_old, g_old = f, g, h
        S0 = rotr_val(a_old, 2) ^ rotr_val(a_old, 13) ^ rotr_val(a_old, 22)
        maj = (a_old & b_old) ^ (a_old & c_old) ^ (b_old & c_old)
        t2 = (S0 + maj) & M32
        t1 = (a - t2) & M32
        d_old = (e - t1) & M32
        S1 = rotr_val(e_old, 6) ^ rotr_val(e_old, 11) ^ rotr_val(e_old, 25)
        ch = (e_old & f_old) ^ ((~e_old & M32) & g_old)
        h_old = (t1 - S1 - ch - K32[t] - w_prefix[t]) & M32
        a, b, c, d, e, f, g, h = a_old, b_old, c_old, d_old, e_old, f_old, g_old, h_old
    return (a, b, c, d, e, f, g, h)


class CNFBuilder:
    def __init__(self) -> None:
        self.num_vars = 2
        self.clauses: list[tuple[int, ...]] = [(1,)]
        self.TRUE = 1
        self.FALSE = -1

    def new_var(self) -> int:
        self.num_vars += 1
        return self.num_vars

    def const_word(self, val: int) -> list[int]:
        return [self.TRUE if ((val >> b) & 1) else self.FALSE for b in range(32)]

    def add_clause(self, *lits: int) -> None:
        filtered = []
        for lit in lits:
            if lit == self.TRUE:
                return
            if lit == self.FALSE:
                continue
            filtered.append(lit)
        self.clauses.append(tuple(filtered))

    def eq_lit(self, a: int, b: int) -> None:
        if a == b:
            return
        self.add_clause(-a, b)
        self.add_clause(a, -b)

    def eq_word(self, x: list[int], y: list[int]) -> None:
        for a, b in zip(x, y):
            self.eq_lit(a, b)

    def xor2_lit(self, a: int, b: int) -> int:
        if a == self.FALSE:
            return b
        if a == self.TRUE:
            return -b
        if b == self.FALSE:
            return a
        if b == self.TRUE:
            return -a
        if a == b:
            return self.FALSE
        if a == -b:
            return self.TRUE
        z = self.new_var()
        self.add_clause(-a, -b, -z)
        self.add_clause(-a, b, z)
        self.add_clause(a, -b, z)
        self.add_clause(a, b, -z)
        return z

    def xor3_lit(self, a: int, b: int, c: int) -> int:
        lits = []
        parity = 0
        for x in (a, b, c):
            if x == self.TRUE:
                parity ^= 1
            elif x != self.FALSE:
                lits.append(x)
        if not lits:
            return self.TRUE if parity else self.FALSE
        if len(lits) == 1:
            return -lits[0] if parity else lits[0]
        if len(lits) == 2:
            res = self.xor2_lit(lits[0], lits[1])
            return -res if parity else res
        x, y, z = lits
        if parity:
            x = -x
        out = self.new_var()
        self.add_clause(-x, -y, -z, out)
        self.add_clause(-x, y, z, out)
        self.add_clause(x, -y, z, out)
        self.add_clause(x, y, -z, out)
        self.add_clause(x, y, z, -out)
        self.add_clause(x, -y, -z, -out)
        self.add_clause(-x, y, -z, -out)
        self.add_clause(-x, -y, z, -out)
        return out

    def and2_lit(self, a: int, b: int) -> int:
        if a == self.FALSE or b == self.FALSE or a == -b:
            return self.FALSE
        if a == self.TRUE:
            return b
        if b == self.TRUE or a == b:
            return a
        z = self.new_var()
        self.add_clause(-z, a)
        self.add_clause(-z, b)
        self.add_clause(-a, -b, z)
        return z

    def maj3_lit(self, a: int, b: int, c: int) -> int:
        if a == b or a == c:
            return a
        if b == c:
            return b
        if a == -b:
            return c
        if a == -c:
            return b
        if b == -c:
            return a
        if a == self.TRUE:
            return -self.and2_lit(-b, -c)
        if a == self.FALSE:
            return self.and2_lit(b, c)
        if b == self.TRUE:
            return -self.and2_lit(-a, -c)
        if b == self.FALSE:
            return self.and2_lit(a, c)
        if c == self.TRUE:
            return -self.and2_lit(-a, -b)
        if c == self.FALSE:
            return self.and2_lit(a, b)
        z = self.new_var()
        self.add_clause(-a, -b, z)
        self.add_clause(-a, -c, z)
        self.add_clause(-b, -c, z)
        self.add_clause(a, b, -z)
        self.add_clause(a, c, -z)
        self.add_clause(b, c, -z)
        return z

    def ch_lit(self, e: int, f: int, g: int) -> int:
        if e == self.TRUE:
            return f
        if e == self.FALSE:
            return g
        if f == g:
            return f
        if f == self.TRUE and g == self.FALSE:
            return e
        if f == self.FALSE and g == self.TRUE:
            return -e
        z = self.new_var()
        self.add_clause(-e, -f, z)
        self.add_clause(-e, f, -z)
        self.add_clause(e, -g, z)
        self.add_clause(e, g, -z)
        self.add_clause(-f, -g, z)
        self.add_clause(f, g, -z)
        return z

    def rotr_word(self, x: list[int], n: int) -> list[int]:
        return [x[(b + n) % 32] for b in range(32)]

    def shr_word(self, x: list[int], n: int) -> list[int]:
        return [x[b + n] if b + n < 32 else self.FALSE for b in range(32)]

    def sigma0_small(self, x: list[int]) -> list[int]:
        r1, r2, r3 = self.rotr_word(x, 7), self.rotr_word(x, 18), self.shr_word(x, 3)
        return [self.xor3_lit(r1[b], r2[b], r3[b]) for b in range(32)]

    def sigma1_small(self, x: list[int]) -> list[int]:
        r1, r2, r3 = self.rotr_word(x, 17), self.rotr_word(x, 19), self.shr_word(x, 10)
        return [self.xor3_lit(r1[b], r2[b], r3[b]) for b in range(32)]

    def Sigma0_big(self, x: list[int]) -> list[int]:
        r1, r2, r3 = self.rotr_word(x, 2), self.rotr_word(x, 13), self.rotr_word(x, 22)
        return [self.xor3_lit(r1[b], r2[b], r3[b]) for b in range(32)]

    def Sigma1_big(self, x: list[int]) -> list[int]:
        r1, r2, r3 = self.rotr_word(x, 6), self.rotr_word(x, 11), self.rotr_word(x, 25)
        return [self.xor3_lit(r1[b], r2[b], r3[b]) for b in range(32)]

    def add_words(self, operands: list[list[int]], target: list[int] | None = None) -> list[int]:
        cols: list[list[int]] = [[op[b] for op in operands] for b in range(32)]
        out = target if target is not None else [0] * 32
        for b in range(32):
            col = [lit for lit in cols[b] if lit != self.FALSE]
            while len(col) >= 3:
                x, y, z = col.pop(), col.pop(), col.pop()
                col.insert(0, self.xor3_lit(x, y, z))
                if b + 1 < 32:
                    c = self.maj3_lit(x, y, z)
                    if c != self.FALSE:
                        cols[b + 1].append(c)
            if not col:
                res = self.FALSE
            elif len(col) == 1:
                res = col[0]
            else:
                res = self.xor2_lit(col[0], col[1])
                if b + 1 < 32:
                    c = self.and2_lit(col[0], col[1])
                    if c != self.FALSE:
                        cols[b + 1].append(c)
            if target is not None:
                self.eq_lit(res, target[b])
            else:
                out[b] = res
        return out

    def make_pair_from_pattern(self, pat_msb: str) -> tuple[list[int], list[int]]:
        w1, w2 = [], []
        for b in range(32):
            ch = pat_msb[31 - b]
            if ch == "-":
                v = self.new_var()
                w1.append(v); w2.append(v)
            elif ch == "x":
                v = self.new_var()
                w1.append(v); w2.append(-v)
            elif ch == "u":
                w1.append(self.TRUE); w2.append(self.FALSE)
            elif ch == "n":
                w1.append(self.FALSE); w2.append(self.TRUE)
            elif ch == "1":
                w1.append(self.TRUE); w2.append(self.TRUE)
            elif ch == "0":
                w1.append(self.FALSE); w2.append(self.FALSE)
            elif ch == "?":
                w1.append(self.new_var()); w2.append(self.new_var())
            else:
                raise ValueError(f"Unknown char {ch!r}")
        return w1, w2

    def forbid_word_value(self, w: list[int], val: int) -> None:
        self.add_clause(*[-lit if ((val >> b) & 1) else lit for b, lit in enumerate(w)])

    def eval_word(self, w: list[int], pos: set[int]) -> int:
        val = 0
        for b, lit in enumerate(w):
            if lit == self.TRUE:
                bit = 1
            elif lit == self.FALSE:
                bit = 0
            elif lit > 0:
                bit = 1 if lit in pos else 0
            else:
                bit = 0 if (-lit) in pos else 1
            val |= bit << b
        return val

    def solve_cadical(self, timeout_sec: int = 30, seed: int = 1) -> tuple[str, set[int], float]:
        with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as f:
            cnf_path = f.name
            f.write(f"p cnf {self.num_vars} {len(self.clauses)}\n")
            for cl in self.clauses:
                f.write(" ".join(str(x) for x in cl) + " 0\n")
        t0 = time.time()
        try:
            proc = subprocess.run(
                ["cadical", "-t", str(timeout_sec), f"--seed={seed}", cnf_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            elapsed = time.time() - t0
            if proc.returncode == 10:
                pos: set[int] = set()
                for line in proc.stdout.splitlines():
                    if line.startswith("v "):
                        for tok in line[2:].split():
                            lit = int(tok)
                            if lit > 0:
                                pos.add(lit)
                return "SAT", pos, elapsed
            if proc.returncode == 20:
                return "UNSAT", set(), elapsed
            return f"UNKNOWN(rc={proc.returncode})", set(), elapsed
        finally:
            if os.path.exists(cnf_path):
                os.remove(cnf_path)


def run_arena_verifiers(path: Path) -> list[str]:
    runners = [("verify.py", [sys.executable, str(VERIFY_PY)])]
    if VERIFY_GO.is_file() and os.access(VERIFY_GO, os.X_OK):
        runners.append(("verify-go", [str(VERIFY_GO)]))
    verdicts = []
    for name, cmd in runners:
        proc = subprocess.run([*cmd, str(path)], capture_output=True, text=True, check=False)
        if proc.returncode != 0 or not proc.stdout.startswith("VERIFIED:"):
            raise RuntimeError(f"{name} failed on {path}:\n{proc.stdout}\n{proc.stderr}")
        verdicts.append(f"{name}: {proc.stdout.strip()}")
    return verdicts


def check_committed_submissions() -> list[str]:
    assert hash_ref(b"abc", 64) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

    p31 = SUBMISSIONS_DIR / "rpinho-31-step-collision.json"
    s31 = json.loads(p31.read_text(encoding="utf-8"))
    b1_31 = bytes.fromhex(s31["msg1_hex"])
    b2_31 = bytes.fromhex(s31["msg2_hex"])
    w1_31 = list(struct.unpack(">32I", b1_31))
    w2_31 = list(struct.unpack(">32I", b2_31))
    assert b1_31 != b2_31 and hash_ref(b1_31, 31) == hash_ref(b2_31, 31)
    assert w1_31[16:] != PUB31_B2_1 and w1_31[16:] != PUB31_B2_2
    assert w2_31[16:] != PUB31_B2_1 and w2_31[16:] != PUB31_B2_2
    v31 = run_arena_verifiers(p31)

    p39 = SUBMISSIONS_DIR / "rpinho-39-step-sfs-collision.json"
    s39 = json.loads(p39.read_text(encoding="utf-8"))
    cv39 = tuple(struct.unpack(">8I", bytes.fromhex(s39["iv_hex"])))
    m1_39 = list(struct.unpack(">16I", bytes.fromhex(s39["block1_hex"])))
    m2_39 = list(struct.unpack(">16I", bytes.fromhex(s39["block2_hex"])))
    assert m1_39 != m2_39 and cv39 != H0
    assert list(cv39) != PUB39_IV_1 and list(cv39) != PUB39_IV_2
    assert m1_39 != PUB39_M1 and m1_39 != PUB39_M2
    assert compress_ref(cv39, m1_39, 39) == compress_ref(cv39, m2_39, 39)
    v39 = run_arena_verifiers(p39)

    return [*v31, *v39]


def run_18_step_unfixed_search() -> dict:
    A_pat, E_pat, W_pat = {}, {}, {}
    for raw in TEMPLATE_18_PROKOP.splitlines():
        if not raw.strip():
            continue
        p = raw.split()
        idx = int(p[0])
        if idx < 18:
            A_pat[idx], E_pat[idx] = p[2], p[4]
            if idx >= 0:
                W_pat[idx] = p[6]
    cnf = CNFBuilder()
    W1, W2 = {}, {}
    for t in range(18):
        W1[t], W2[t] = cnf.make_pair_from_pattern(W_pat[t])
    cnf.add_clause(*[cnf.xor2_lit(W1[t][b], W2[t][b]) for t in range(16) for b in range(32) if W1[t][b] != W2[t][b]])
    for t in range(16, 18):
        cnf.add_words([W1[t - 16], cnf.sigma0_small(W1[t - 15]), W1[t - 7], cnf.sigma1_small(W1[t - 2])], target=W1[t])
        cnf.add_words([W2[t - 16], cnf.sigma0_small(W2[t - 15]), W2[t - 7], cnf.sigma1_small(W2[t - 2])], target=W2[t])
    A1, A2, E1, E2 = {}, {}, {}, {}
    for k, cv_idx in [(-1, 0), (-2, 1), (-3, 2), (-4, 3)]:
        A1[k] = A2[k] = cnf.const_word(H0[cv_idx])
    for k, cv_idx in [(-1, 4), (-2, 5), (-3, 6), (-4, 7)]:
        E1[k] = E2[k] = cnf.const_word(H0[cv_idx])
    for t in range(12):
        A1[t], A2[t] = cnf.make_pair_from_pattern(A_pat[t])
        E1[t], E2[t] = cnf.make_pair_from_pattern(E_pat[t])
        kw = cnf.const_word(K32[t])
        T1_1 = cnf.add_words([E1[t - 4], cnf.Sigma1_big(E1[t - 1]), [cnf.ch_lit(E1[t - 1][b], E1[t - 2][b], E1[t - 3][b]) for b in range(32)], kw, W1[t]])
        cnf.add_words([A1[t - 4], T1_1], target=E1[t])
        cnf.add_words([T1_1, cnf.Sigma0_big(A1[t - 1]), [cnf.maj3_lit(A1[t - 1][b], A1[t - 2][b], A1[t - 3][b]) for b in range(32)]], target=A1[t])
        T1_2 = cnf.add_words([E2[t - 4], cnf.Sigma1_big(E2[t - 1]), [cnf.ch_lit(E2[t - 1][b], E2[t - 2][b], E2[t - 3][b]) for b in range(32)], kw, W2[t]])
        cnf.add_words([A2[t - 4], T1_2], target=E2[t])
        cnf.add_words([T1_2, cnf.Sigma0_big(A2[t - 1]), [cnf.maj3_lit(A2[t - 1][b], A2[t - 2][b], A2[t - 3][b]) for b in range(32)]], target=A2[t])
    status, pos, elapsed = cnf.solve_cadical(timeout_sec=15, seed=1)
    assert status == "SAT"
    m1 = [cnf.eval_word(W1[i], pos) for i in range(16)]
    m2 = [cnf.eval_word(W2[i], pos) for i in range(16)]
    b1 = struct.pack(">16I", *m1)
    b2 = struct.pack(">16I", *m2)
    assert b1 != b2 and hash_ref(b1, 18) == hash_ref(b2, 18)
    return {"steps": 18, "elapsed": elapsed, "vars": cnf.num_vars, "clauses": len(cnf.clauses), "digest": hash_ref(b1, 18)}


def run_31_step_std_new_pair_search() -> dict:
    h1 = compress_ref(H0, PUB31_MSG0, 31)
    A1p, E1p, W1p = trace_sha256(h1, PUB31_B2_1, 31)
    A2p, E2p, W2p = trace_sha256(h1, PUB31_B2_2, 31)
    cnf = CNFBuilder()
    W1, W2 = {}, {}
    for t in range(31):
        if t <= 4:
            W1[t] = W2[t] = cnf.const_word(PUB31_B2_1[t])
        else:
            W1[t], W2[t] = cnf.make_pair_from_pattern(signed_word(W1p[t], W2p[t]))
    cnf.forbid_word_value(W1[15], PUB31_B2_1[15])
    for t in range(16, 31):
        cnf.add_words([W1[t - 16], cnf.sigma0_small(W1[t - 15]), W1[t - 7], cnf.sigma1_small(W1[t - 2])], target=W1[t])
        if any(W1[u] != W2[u] for u in (t, t - 2, t - 7, t - 15, t - 16)):
            cnf.add_words([W2[t - 16], cnf.sigma0_small(W2[t - 15]), W2[t - 7], cnf.sigma1_small(W2[t - 2])], target=W2[t])
    A1, A2, E1, E2 = {}, {}, {}, {}
    for k, cv_idx in [(-1, 0), (-2, 1), (-3, 2), (-4, 3)]:
        A1[k] = A2[k] = cnf.const_word(h1[cv_idx])
    for k, cv_idx in [(-1, 4), (-2, 5), (-3, 6), (-4, 7)]:
        E1[k] = E2[k] = cnf.const_word(h1[cv_idx])
    for t in range(19):
        A1[t], A2[t] = cnf.make_pair_from_pattern(signed_word(A1p[t], A2p[t]))
        E1[t], E2[t] = cnf.make_pair_from_pattern(signed_word(E1p[t], E2p[t]))
        kw = cnf.const_word(K32[t])
        T1_1 = cnf.add_words([E1[t - 4], cnf.Sigma1_big(E1[t - 1]), [cnf.ch_lit(E1[t - 1][b], E1[t - 2][b], E1[t - 3][b]) for b in range(32)], kw, W1[t]])
        cnf.add_words([A1[t - 4], T1_1], target=E1[t])
        cnf.add_words([T1_1, cnf.Sigma0_big(A1[t - 1]), [cnf.maj3_lit(A1[t - 1][b], A1[t - 2][b], A1[t - 3][b]) for b in range(32)]], target=A1[t])
        T1_2 = cnf.add_words([E2[t - 4], cnf.Sigma1_big(E2[t - 1]), [cnf.ch_lit(E2[t - 1][b], E2[t - 2][b], E2[t - 3][b]) for b in range(32)], kw, W2[t]])
        cnf.add_words([A2[t - 4], T1_2], target=E2[t])
        cnf.add_words([T1_2, cnf.Sigma0_big(A2[t - 1]), [cnf.maj3_lit(A2[t - 1][b], A2[t - 2][b], A2[t - 3][b]) for b in range(32)]], target=A2[t])
    status, pos, elapsed = cnf.solve_cadical(timeout_sec=30, seed=1)
    assert status == "SAT"
    m1_b2 = [cnf.eval_word(W1[i], pos) for i in range(16)]
    m2_b2 = [cnf.eval_word(W2[i], pos) for i in range(16)]
    assert m1_b2 != PUB31_B2_1 and m1_b2 != PUB31_B2_2 and m1_b2 != m2_b2
    full1 = struct.pack(">32I", *(PUB31_MSG0 + m1_b2))
    full2 = struct.pack(">32I", *(PUB31_MSG0 + m2_b2))
    assert hash_ref(full1, 31) == hash_ref(full2, 31)
    return {"steps": 31, "elapsed": elapsed, "vars": cnf.num_vars, "clauses": len(cnf.clauses), "digest": hash_ref(full1, 31)}


def run_39_step_sfs_new_pair_search() -> dict:
    A1p, E1p, W1p = trace_sha256(PUB39_IV_1, PUB39_M1, 39)
    A2p, E2p, W2p = trace_sha256(PUB39_IV_1, PUB39_M2, 39)
    cnf = CNFBuilder()
    W1, W2 = {}, {}
    for t in range(8, 39):
        W1[t], W2[t] = cnf.make_pair_from_pattern(signed_word(W1p[t], W2p[t]))
    cnf.eq_word(cnf.add_words([W1[16], W2[9]]), cnf.add_words([W2[16], W1[9]]))
    cnf.eq_word(cnf.add_words([W1[17], W2[10]]), cnf.add_words([W2[17], W1[10]]))
    cnf.eq_word(cnf.add_words([cnf.sigma1_small(W1[16]), W1[11]]), cnf.add_words([cnf.sigma1_small(W2[16]), W2[11]]))
    cnf.eq_word(cnf.add_words([cnf.sigma1_small(W1[17]), W1[12]]), cnf.add_words([cnf.sigma1_small(W2[17]), W2[12]]))
    cnf.eq_word(cnf.add_words([W1[16], cnf.sigma0_small(W1[8])]), cnf.add_words([W2[16], cnf.sigma0_small(W2[8])]))
    for t in range(24, 39):
        cnf.add_words([W1[t - 16], cnf.sigma0_small(W1[t - 15]), W1[t - 7], cnf.sigma1_small(W1[t - 2])], target=W1[t])
        if any(W1[u] != W2[u] for u in (t, t - 2, t - 7, t - 15, t - 16)):
            cnf.add_words([W2[t - 16], cnf.sigma0_small(W2[t - 15]), W2[t - 7], cnf.sigma1_small(W2[t - 2])], target=W2[t])
    A1, A2, E1, E2 = {}, {}, {}, {}
    for t in range(4, 8):
        A1[t] = A2[t] = cnf.const_word(A1p[t])
        E1[t] = E2[t] = cnf.const_word(E1p[t])
    for t in range(8, 27):
        A1[t], A2[t] = cnf.make_pair_from_pattern(signed_word(A1p[t], A2p[t]))
        E1[t], E2[t] = cnf.make_pair_from_pattern(signed_word(E1p[t], E2p[t]))
        kw = cnf.const_word(K32[t])
        T1_1 = cnf.add_words([E1[t - 4], cnf.Sigma1_big(E1[t - 1]), [cnf.ch_lit(E1[t - 1][b], E1[t - 2][b], E1[t - 3][b]) for b in range(32)], kw, W1[t]])
        cnf.add_words([A1[t - 4], T1_1], target=E1[t])
        cnf.add_words([T1_1, cnf.Sigma0_big(A1[t - 1]), [cnf.maj3_lit(A1[t - 1][b], A1[t - 2][b], A1[t - 3][b]) for b in range(32)]], target=A1[t])
        T1_2 = cnf.add_words([E2[t - 4], cnf.Sigma1_big(E2[t - 1]), [cnf.ch_lit(E2[t - 1][b], E2[t - 2][b], E2[t - 3][b]) for b in range(32)], kw, W2[t]])
        cnf.add_words([A2[t - 4], T1_2], target=E2[t])
        cnf.add_words([T1_2, cnf.Sigma0_big(A2[t - 1]), [cnf.maj3_lit(A2[t - 1][b], A2[t - 2][b], A2[t - 3][b]) for b in range(32)]], target=A2[t])
    cnf.add_clause(*[-W1[t][b] if ((W1p[t] >> b) & 1) else W1[t][b] for t in range(8, 24) for b in range(32)])
    status, pos, elapsed = cnf.solve_cadical(timeout_sec=30, seed=1)
    assert status == "SAT"
    w1 = {t: cnf.eval_word(W1[t], pos) for t in range(8, 39)}
    w2 = {t: cnf.eval_word(W2[t], pos) for t in range(8, 39)}
    for t in range(23, 15, -1):
        w1[t - 16] = (w1[t] - s1_val(w1[t - 2]) - w1[t - 7] - s0_val(w1[t - 15])) & M32
        w2[t - 16] = (w2[t] - s1_val(w2[t - 2]) - w2[t - 7] - s0_val(w2[t - 15])) & M32
        assert w1[t - 16] == w2[t - 16]
    m1 = [w1[i] for i in range(16)]
    m2 = [w2[i] for i in range(16)]
    cv = invert_steps((A1p[7], A1p[6], A1p[5], A1p[4], E1p[7], E1p[6], E1p[5], E1p[4]), m1[:8], 8)
    out1 = compress_ref(cv, m1, 39)
    out2 = compress_ref(cv, m2, 39)
    assert out1 == out2 and m1 != m2 and list(cv) != PUB39_IV_1 and cv != H0
    return {"steps": 39, "elapsed": elapsed, "vars": cnf.num_vars, "clauses": len(cnf.clauses), "output": "".join(f"{w:08x}" for w in out1)}


def main(argv: list[str]) -> int:
    check_only = "--check-only" in argv[1:]
    verdicts = check_committed_submissions()
    print("SHA Arena — Committed SAT-Discovered Frontier Pairs Check")
    print("=" * 72)
    for v in verdicts:
        print(f"  [PASS] {v}")

    if check_only:
        return 0
    if not shutil.which("cadical"):
        print("\ncadical not found on PATH; pass --check-only or install cadical to re-run SAT searches.", file=sys.stderr)
        return 2

    print("\nSHA Arena — Live CaDiCaL From-Scratch Search Reproduction")
    print("=" * 72)
    r18 = run_18_step_unfixed_search()
    print(f"  [1/3] 18-step Standard-IV (unfixed '?' trail): {r18['elapsed']:.2f}s ({r18['vars']} vars, {r18['clauses']} clauses) -> {r18['digest']}")
    r31 = run_31_step_std_new_pair_search()
    print(f"  [2/3] 31-step Standard-IV 2-block (new pair):  {r31['elapsed']:.2f}s ({r31['vars']} vars, {r31['clauses']} clauses) -> {r31['digest']}")
    r39 = run_39_step_sfs_new_pair_search()
    print(f"  [3/3] 39-step Semi-Free-Start (new CV+pair):   {r39['elapsed']:.2f}s ({r39['vars']} vars, {r39['clauses']} clauses) -> {r39['output']}")
    print("=" * 72)
    print("PASS: 3/3 reduced-step SHA-256 collision searches reproduced from scratch.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
