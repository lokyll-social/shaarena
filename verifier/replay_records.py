#!/usr/bin/env python3
"""Replay every posted SHA Arena submission and every published practical
reduced-step SHA-256 collision record (standard-IV hash collision,
semi-free-start collision, and free-start truncated/SHA-224 collision).

Each record is verified independently:
  1. From scratch against FIPS 180-4 (self-contained reference implementation below).
  2. By invoking `verifier/verify.py` on a canonical SHA Arena submission JSON.
  3. By invoking `verifier-go/verify-go` automatically when built.

Usage:
    python3 verifier/replay_records.py [--json]
"""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_DIR = HERE.parent
VERIFY_PY = HERE / "verify.py"
VERIFY_GO = REPO_DIR / "verifier-go" / "verify-go"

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

H0_WORDS = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
H0_HEX = "".join(f"{w:08x}" for w in H0_WORDS)
M32 = 0xFFFFFFFF


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & M32


def ref_compress(chain: tuple[int, ...], block: bytes, steps: int) -> tuple[int, ...]:
    assert len(chain) == 8 and len(block) == 64 and 1 <= steps <= 64
    w = list(struct.unpack(">16I", block))
    for t in range(16, 64):
        s0 = _rotr(w[t - 15], 7) ^ _rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = _rotr(w[t - 2], 17) ^ _rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & M32)
    a, b, c, d, e, f, g, h = chain
    for t in range(steps):
        big_s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ ((~e & M32) & g)
        t1 = (h + big_s1 + ch + K32[t] + w[t]) & M32
        big_s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (big_s0 + maj) & M32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
    return tuple((x + y) & M32 for x, y in zip(chain, (a, b, c, d, e, f, g, h)))


def ref_hash(data: bytes, steps: int) -> bytes:
    bitlen = len(data) * 8
    padded = data + b"\x80"
    while len(padded) % 64 != 56:
        padded += b"\x00"
    padded += struct.pack(">Q", bitlen)
    state = H0_WORDS
    for off in range(0, len(padded), 64):
        state = ref_compress(state, padded[off : off + 64], steps)
    return struct.pack(">8I", *state)


def words_to_hex(words: list[int] | tuple[int, ...]) -> str:
    return "".join(f"{w:08x}" for w in words)


def prefix_eq(d1: bytes, d2: bytes, bits: int | None) -> bool:
    if bits is None or bits == 256:
        return d1 == d2
    v1 = int.from_bytes(d1, "big") >> (256 - bits)
    v2 = int.from_bytes(d2, "big") >> (256 - bits)
    return v1 == v2


def bit_diff(d1: bytes, d2: bytes) -> int:
    return (int.from_bytes(d1, "big") ^ int.from_bytes(d2, "big")).bit_count()


PUBLISHED_RECORDS = [
    {
        "id": "goldzweig2026-38-std-hash",
        "name": "Goldzweig (ePrint preprint, Table 5) — 38-step standard-IV hash collision",
        "source": "https://eprint.iacr.org/2026/2913",
        "expected_output_hex": "5b61bad37673bb3323d64bc4fad45b44a7e6bf048d787d6127ec259b12d0d63f",
        "submission": {
            "type": "collision",
            "mode": "hash",
            "iv_mode": "standard",
            "steps": 38,
            "msg1_hex": (
                "33ee28ac5f8ef994c787777c079d17e11198d1beb527c8554bfeff014ab53195"
                "1cf31bd2bbfc637e122da4f948e6e447d5a6b8b6ea9e7af5aac1aeabeeaceb0d"
                "bd07668b833fe88e689ffe8da52259da14b9855eee5138ba88355f4806d5cf5d"
                "161c50014c6b7d7e0e7eb888747559fc990a7af69dd8e59f57d7f6a3c0fbd03b"
            ),
            "msg2_hex": (
                "33ee28ac5f8ef994c787777c079d17e11198d1beb527c8554bfeff014ab53195"
                "1cf31bd2bbfc637e122da4f948e6e447d5a6b8b6ea9e7af5aac1aeabeeaceb0d"
                "bd07668b833fe88e689ffe8da52259da14b9855eee5138ba88355f4838b3d19d"
                "161c4ffd4c6b7d7e0e813888747559fc990a7af69dd8e59f57d7f6a3c0fbd03f"
            ),
        },
    },
    {
        "id": "li2026-36-std-hash",
        "name": "Li et al. (ePrint preprint, Table 2) — 36-step standard-IV hash collision",
        "source": "https://eprint.iacr.org/2026/1120",
        # Table 2 prints the state after two blocks. This digest includes FIPS padding.
        "expected_output_hex": "8d9e66ce99054955116d31541b6516677cdde6349d01d45c2067dc49561f8e39",
        "submission": {
            "type": "collision",
            "mode": "hash",
            "iv_mode": "standard",
            "steps": 36,
            "msg1_hex": (
                "d7c6ac053be3567b33c02b263a6dfd82ed46810e8dacae353e00458426d29992"
                "39cff6590acc22238e77b3b0cc7f4bba9ff3abea17606f86ce693676c3bc18aa"
                "09abc4250e8b812185808046fadb1bca394268e3b9dfbd34ae15684574169a81"
                "1ea03337a3210f1679b8201791059d1097294bab65ceec9c89c67ae2ac5eb7f9"
            ),
            "msg2_hex": (
                "d7c6ac053be3567b33c02b263a6dfd82ed46810e8dacae353e00458426d29992"
                "39cff6590acc22238e77b3b0cc7f4bba9ff3abea17606f86ce693676c3bc18aa"
                "09abc4250e8b812185808046fadb1bca394268e399dfbd34aa55604554169a81"
                "1fa123bda329031679b8201791059d1097294bab618ee49ca9c67ae2ac5eb7f9"
            ),
        },
    },
    {
        "id": "crypto2026-35-std-hash",
        "name": "Li, Liu, Wang & Shi (CRYPTO 2026, Table 3) — 35-step standard-IV hash collision",
        "source": "https://eprint.iacr.org/2026/1080",
        # Table 3 prints the state after two blocks. This digest includes FIPS padding.
        "expected_output_hex": "8b32c7f0ffa0e0f8a218eecb9470f7e0b0da05ccd061b20b37107cb618c51c5d",
        "submission": {
            "type": "collision",
            "mode": "hash",
            "iv_mode": "standard",
            "steps": 35,
            "msg1_hex": (
                "a8850273c0f4a5045d3ad7b56e5f5026535cc256e92ef7a5436f70df7d7e236a"
                "cadc14e8d59ac1916874f1ba6b83960df6dfe9de6a013df2f856b739237894e8"
                "c0008214ae65f3bfe93c006a5f195aa9a4d6cd0f21811cecea897317db9ec665"
                "6ec172185100da8a0912e57ba96b205445f2222c4d12f88ad2701ecc140976d1"
            ),
            "msg2_hex": (
                "a8850273c0f4a5045d3ad7b56e5f5026535cc256e92ef7a5436f70df7d7e236a"
                "cadc14e8d59ac1916874f1ba6b83960df6dfe9de6a013df2f856b739237894e8"
                "c0008214ae65f3bfe93c006a5f195aa984d6cd0f25c114ecca897317da9fd6ef"
                "6ec97e185100da8a0912e57ba96b205441b22a2c6d12f88ad2701ecc140976d1"
            ),
        },
    },
    {
        "id": "asiacrypt2024-31-std-hash",
        "name": "Li, Liu, Wang, Dong & Sun (ASIACRYPT 2024) — 31-step standard-IV hash collision",
        "source": "github.com/Peace9911/sha_2_attack/blob/main/verify_result/sha256_31_Collision.txt",
        "submission": {
            "type": "collision",
            "mode": "hash",
            "iv_mode": "standard",
            "steps": 31,
            "msg1_hex": words_to_hex([
                0x8CE3F805, 0x5C401AED, 0x579E5F7F, 0xBC3116CB, 0xCA189B3C, 0xEB75F04C, 0x958F0A0E, 0x7760B082,
                0xDCD5027D, 0x32260AD6, 0x7B12B659, 0xEEE66518, 0xAD7F88DD, 0xF8AD20BB, 0x7AE40FFD, 0x21609249,
                0x9ABDEB1B, 0x1F195F41, 0x5A7210C1, 0x55614F13, 0xA2269DD1, 0xBE888A61, 0x359257D4, 0xADF3737B,
                0x9F0484A6, 0xEB830A58, 0x66ADD94A, 0x9669232D, 0x45271FA5, 0xB8F69585, 0x428BBCE3, 0x0703B904,
            ]),
            "msg2_hex": words_to_hex([
                0x8CE3F805, 0x5C401AED, 0x579E5F7F, 0xBC3116CB, 0xCA189B3C, 0xEB75F04C, 0x958F0A0E, 0x7760B082,
                0xDCD5027D, 0x32260AD6, 0x7B12B659, 0xEEE66518, 0xAD7F88DD, 0xF8AD20BB, 0x7AE40FFD, 0x21609249,
                0x9ABDEB1B, 0x1F195F41, 0x5A7210C1, 0x55614F13, 0xA2269DD1, 0xBE887A67, 0x35B2DFC5, 0xFDE32975,
                0xC70595A6, 0xEB838A5C, 0x66ADD94A, 0x9669232D, 0x45271FA5, 0xB8F69585, 0x428BBCE3, 0x0703B904,
            ]),
        },
    },
    {
        "id": "li2026-39-sfs",
        "name": "Li et al. (ePrint preprint, Table 23) — 39-step semi-free-start collision",
        "source": "https://eprint.iacr.org/2026/1120",
        "expected_output_hex": "f42bbd820f057a39267fcb51e202bc2581e4ed41d74409dd3247beb6ec7ed559",
        "submission": {
            "type": "collision",
            "mode": "compression",
            "iv_mode": "semi_free_start",
            "steps": 39,
            "iv_hex": words_to_hex([
                0xB21E3E63, 0xD12DEEF2, 0x71A28861, 0x1C40A0D4,
                0x15BB07FB, 0xB326F54C, 0x020B80DD, 0x0E6446C1,
            ]),
            "block1_hex": words_to_hex([
                0x5EE50E16, 0xB5A4F02B, 0xA58B289E, 0xF713DE5D, 0x3B96D2DB, 0x215DA7E2, 0x3674669A, 0x2CA65D8D,
                0xE99C40E3, 0x172E9A20, 0x02E88746, 0x07021C8F, 0xE8C6E622, 0xB06304C1, 0x43660040, 0x4891771F,
            ]),
            "block2_hex": words_to_hex([
                0x5EE50E16, 0xB5A4F02B, 0xA58B289E, 0xF713DE5D, 0x3B96D2DB, 0x215DA7E2, 0x3674669A, 0x2CA65D8D,
                0xA99C40E3, 0x1FAE8A20, 0x42E88746, 0x01003FBB, 0xE8D6FE22, 0xB06304C1, 0x43660040, 0x4891771F,
            ]),
        },
    },
    {
        "id": "eurocrypt2024-39-sfs-pair1",
        "name": "Li, Liu & Wang (EUROCRYPT 2024, Table 5) — 39-step semi-free-start collision (pair 1)",
        "source": "github.com/Peace9911/sha_2_attack/blob/main/verify_result/sha256_39_SFS.txt",
        "expected_output_hex": "431cadcdce6893bbd6c9689a334854e83baae1ab038a195accf54a191c40606d",
        "submission": {
            "type": "collision",
            "mode": "compression",
            "iv_mode": "semi_free_start",
            "steps": 39,
            "iv_hex": words_to_hex([
                0x02B19D5A, 0x88E1DF04, 0x5EA3C7B7, 0xF2F7D1A4,
                0x86CB1B1F, 0xC8EE51A5, 0x1B4D0541, 0x651B92E7,
            ]),
            "block1_hex": words_to_hex([
                0xC61D6DE7, 0x755336E8, 0x5E61D618, 0x18036DE6, 0xA79F2F1D, 0xF2B44C7B, 0x4C0EF36B, 0xA85D45CF,
                0xF72B8C2F, 0x0DEF947C, 0xA0EAB159, 0x8021370C, 0x4B0D8011, 0x7AAD07F6, 0x33CD6902, 0x3BAD5D64,
            ]),
            "block2_hex": words_to_hex([
                0xC61D6DE7, 0x755336E8, 0x5E61D618, 0x18036DE6, 0xA79F2F1D, 0xF2B44C7B, 0x4C0EF36B, 0xA85D45CF,
                0xE72B8C2F, 0x0FCF907C, 0xB0EAB159, 0x81A1BFC1, 0x4B098611, 0x7AAD07F6, 0x33CD6902, 0x3BAD5D64,
            ]),
        },
    },
    {
        "id": "eurocrypt2024-39-sfs-pair2",
        "name": "Li, Liu & Wang (EUROCRYPT 2024) — 39-step semi-free-start collision (pair 2)",
        "source": "github.com/Peace9911/sha_2_attack/blob/main/verify_result/sha256_39_SFS_Q.txt",
        "submission": {
            "type": "collision",
            "mode": "compression",
            "iv_mode": "semi_free_start",
            "steps": 39,
            "iv_hex": words_to_hex([
                0x0FE4F3B8, 0x15890D7F, 0x7EED03C9, 0x52E8693B,
                0xA2D92840, 0xF131D527, 0xED33261C, 0x81667335,
            ]),
            "block1_hex": words_to_hex([
                0xE4E1915D, 0x6F676D82, 0x4163C515, 0x258D373A, 0x47D84DBB, 0x7060A323, 0x13D1CBF1, 0x12F7B38D,
                0x40EB6B7D, 0xB6792E66, 0x3BE7D70F, 0xA9AB483C, 0x47D646BE, 0xF846CCF3, 0x8253A11A, 0x38673C57,
            ]),
            "block2_hex": words_to_hex([
                0xE4E1915D, 0x6F676D82, 0x4163C515, 0x258D373A, 0x47D84DBB, 0x7060A323, 0x13D1CBF1, 0x12F7B38D,
                0x50EB6B7D, 0xB4592A66, 0x2BE7D70F, 0xA82BC0F1, 0x47D24CBE, 0xF846CCF3, 0x8253A11A, 0x38673C57,
            ]),
        },
    },
    {
        "id": "eurocrypt2024-31-sfs",
        "name": "Li, Liu & Wang (EUROCRYPT 2024) — 31-step semi-free-start collision",
        "source": "github.com/Peace9911/sha_2_attack/blob/main/verify_result/sha-256-31-sfs-collision.cpp",
        "submission": {
            "type": "collision",
            "mode": "compression",
            "iv_mode": "semi_free_start",
            "steps": 31,
            "iv_hex": words_to_hex([
                0x5730070D, 0xE93E0EEC, 0xA46F6190, 0x47C21930,
                0x93BB2B66, 0x2DF854CA, 0xEBA1176E, 0x223F677B,
            ]),
            "block1_hex": words_to_hex([
                0xE3145E26, 0x31001AAC, 0xAE431764, 0xE012D22D, 0x61062082, 0xAB9A80A1, 0x040001B8, 0x021CD69A,
                0xB8808664, 0xF6825458, 0xF7C57698, 0x7859F1BA, 0x0AE02AD7, 0xBB2CEB47, 0x02FDFE92, 0x6A5C3CD9,
            ]),
            "block2_hex": words_to_hex([
                0xE3145E26, 0x31001AAC, 0xAE431764, 0xE012D22D, 0x61062082, 0xAB9A70A7, 0x042089A9, 0x520C8C94,
                0xE0819764, 0xF682D45C, 0xF7C57698, 0x7859F1BA, 0x0AE02AD7, 0xBB2CEB47, 0x02FDFE92, 0x6A5C3CD9,
            ]),
        },
    },
    {
        "id": "eurocrypt2013-28-std-hash",
        "name": "Mendel, Nad & Schläffer (EUROCRYPT 2013, Table 6) — 28-step standard-IV hash collision",
        "source": "https://eprint.iacr.org/2015/350",
        "expected_output_hex": "fb8a9468ed7f09c8f0a5e6341142b293b6512044bd9acb5d148283ece7d90068",
        "submission": {
            "type": "collision",
            "mode": "hash",
            "iv_mode": "standard",
            "steps": 28,
            "msg1_hex": (
                "14c48440b3c3277fad69812dc3d4dffa7eae690b7f9fe027832aece89a489458"
                "1607a45cdb81bdc88786e031d8f2280172b6be5e45a2652ff3fbb17a2ce70f52"
            ),
            "msg2_hex": (
                "14c48440b3c3277fad69812dc3d4dffa7eae690b7f9fe027832aece89a489458"
                "e6b2f4fcd759b9308786e031d8f2280172b6be5e47e26dbff3fbb17a2ce70f52"
            ),
        },
    },
    {
        "id": "eurocrypt2013-31-sfs",
        "name": "Mendel, Nad & Schläffer (EUROCRYPT 2013, Table 7) — 31-step semi-free-start collision",
        "source": "https://eprint.iacr.org/2015/350",
        "expected_output_hex": "6ff5a9a79d01415812938ebbdbf8dc7629fb2c4cb48b053e1c4377a9e21554c1",
        "submission": {
            "type": "collision",
            "mode": "compression",
            "iv_mode": "semi_free_start",
            "steps": 31,
            "iv_hex": "532f13f56a28c3c0e301fab50000000000000000000000000000000000000000",
            "block1_hex": (
                "d55c884ffaf18f34b772b323af46235b3d8bd87bdd3e82712661848802d189d0"
                "1883a4af4f99167b271b11c781b8363db27e389d2155a5338b8113484a8da291"
            ),
            "block2_hex": (
                "d55c884ffaf18f34b772b323af46235b3d8bd87b523f9273eeb902ae36ff3d98"
                "108477b04f989677271b11c781b8363db27e389d2155a5338b8113484a8da291"
            ),
        },
    },
    {
        "id": "eurocrypt2013-38-sfs",
        "name": "Mendel, Nad & Schläffer (EUROCRYPT 2013, Table 8) — 38-step semi-free-start collision",
        "source": "https://eprint.iacr.org/2015/350",
        "expected_output_hex": "9312c19ed18b19ebd9c3c91f36c4e5894ab410cb692af67472cfd4278e5a0d0a",
        "submission": {
            "type": "collision",
            "mode": "compression",
            "iv_mode": "semi_free_start",
            "steps": 38,
            "iv_hex": "ba75b4acc3c9fd45fce04f3a6d620fdb42559d01b0a0cd10729ca9bcb284a572",
            "block1_hex": (
                "4f5267f88f8ec13b22371c6156836f2b459501d18078899e98947e614015ef31"
                "06e98ffc4babda4a278094473bf9f3be7b3b74e1065f711d6c6ead5ea1781d54"
            ),
            "block2_hex": (
                "4f5267f88f8ec13b22371c6156836f2b459501d18078899e98947e617e73f1f1"
                "06e990004babda4a277f14473bf9f3be7b3b74e1065f711d6c6ead5ea1781d50"
            ),
        },
    },
    {
        "id": "eurocrypt2013-28-sfs",
        "name": "Mendel, Nad & Schlaeffer (EUROCRYPT 2013) / Waterloo SAT — 28-step compression collision",
        "source": "github.com/nahiyan/cryptanalysis/blob/master/semi-free-start/sha256.py",
        "expected_output_hex": "0f1569031514c450850318400d02954e23e883d4bbf3f1af092b29dac3e055fe",
        "submission": {
            "type": "collision",
            "mode": "compression",
            "iv_mode": "semi_free_start",
            "steps": 28,
            "iv_hex": words_to_hex([
                0xC993C1BC, 0x4685E40F, 0x41270246, 0x3D4A8BD1,
                0x24723AF6, 0xD700757C, 0x12E6468F, 0xE8BA4416,
            ]),
            "block1_hex": (
                "b28c2f27e4fce3e2cb749ca9ccf67d4c528911f24184e0e810bd0c845207030d"
                "1c07a10cca819dc8e537f9e714a994dff0313d1bc8a153485785be5a33b22d56"
            ),
            "block2_hex": (
                "b28c2f27e4fce3e2cb749ca9ccf67d4c528911f24184e0e810bd0c845207030d"
                "ecb2f1acc6599930e537f9e714a994dff0313d1bcae15bd85785be5a33b22d56"
            ),
        },
    },
    {
        "id": "eurocrypt2024-40-fs-224",
        "name": "Li, Liu & Wang (EUROCRYPT 2024) — 40-step SHA-224 (224-bit SHA-256) free-start collision",
        "source": "github.com/Peace9911/sha_2_attack/blob/main/verify_result/sha256_224_40_FS.txt",
        "submission": {
            "type": "collision",
            "mode": "compression",
            "iv_mode": "free_start",
            "steps": 40,
            "truncated_bits": 224,
            "iv1_hex": words_to_hex([
                0x791C9C6B, 0xBAA7F900, 0xF7C53298, 0x9073CBBD,
                0xC90690C5, 0x5591553C, 0x43A5D984, 0xAF92402D,
            ]),
            "iv2_hex": words_to_hex([
                0x791C9C6B, 0xBAA7F900, 0xF7C53298, 0x9073CBBD,
                0xC90690C5, 0x5591553C, 0x43A5D984, 0xBF92402D,
            ]),
            "block1_hex": words_to_hex([
                0xF41D61B4, 0xCE033BA2, 0xDD1BC208, 0xA268189B, 0xEE6BDA2C, 0x5DDBE94D, 0x9675BBD3, 0x32C1BA8A,
                0x7EBA797D, 0x88B06A8F, 0x3BC3015C, 0xD36F38CC, 0xCFCB88E0, 0x3C70F7F3, 0xFAA0C1FE, 0x35C62535,
            ]),
            "block2_hex": words_to_hex([
                0xE41D61B4, 0xCE033BA2, 0xDD1BC208, 0xA268189B, 0xEE6BDA2C, 0x5DDBE94D, 0x9675BBD3, 0x32C1BA8A,
                0x7EBA797D, 0x98B06A8F, 0x39E3055C, 0xC36F38CC, 0xCE4B002D, 0x3C74F1F3, 0xFAA0C1FE, 0x35C62535,
            ]),
        },
    },
]


def check_independent(sub: dict, expected_output_hex: str | None = None) -> tuple[bool, str]:
    typ = sub.get("type")
    steps = sub.get("steps", sub.get("rounds", 64))
    mode = sub.get("mode", "hash")
    trunc = sub.get("truncated_bits")
    limit = sub.get("max_diff_bits")
    if mode == "hash":
        m1 = bytes.fromhex(sub["msg1_hex"])
        m2 = bytes.fromhex(sub["msg2_hex"])
        assert m1 != m2, "identical messages"
        d1 = ref_hash(m1, steps)
        d2 = ref_hash(m2, steps)
        if expected_output_hex is not None and d1.hex() != expected_output_hex:
            return False, f"expected {expected_output_hex}, got {d1.hex()}"
        ok = prefix_eq(d1, d2, trunc) if typ == "collision" else (bit_diff(d1, d2) <= limit)
        extra = ""
        if ok and typ == "collision" and len(m1) == 128 and len(m2) == 128 and trunc is None:
            s1 = ref_compress(ref_compress(H0_WORDS, m1[:64], steps), m1[64:], steps)
            s2 = ref_compress(ref_compress(H0_WORDS, m2[:64], steps), m2[64:], steps)
            if s1 == s2:
                extra = f" (2-block CV={words_to_hex(s1)[:16]}..., padded={d1.hex()[:16]}...)"
        return ok, f"d1={d1.hex()[:16]}... d2={d2.hex()[:16]}...{extra}"

    b1 = bytes.fromhex(sub["block1_hex"])
    b2 = bytes.fromhex(sub["block2_hex"])
    if sub["iv_mode"] == "semi_free_start":
        assert sub["iv_hex"].lower() != H0_HEX, "semi_free_start IV equals standard H0"
        iv1 = iv2 = struct.unpack(">8I", bytes.fromhex(sub["iv_hex"]))
    else:
        iv1 = struct.unpack(">8I", bytes.fromhex(sub["iv1_hex"]))
        iv2 = struct.unpack(">8I", bytes.fromhex(sub["iv2_hex"]))
        assert iv1 != iv2, "free_start iv1 == iv2"
    d1 = struct.pack(">8I", *ref_compress(iv1, b1, steps))
    d2 = struct.pack(">8I", *ref_compress(iv2, b2, steps))
    if expected_output_hex is not None and d1.hex() != expected_output_hex:
        return False, f"expected {expected_output_hex}, got {d1.hex()}"
    ok = prefix_eq(d1, d2, trunc) if typ == "collision" else (bit_diff(d1, d2) <= limit)
    return ok, f"out1={d1.hex()[:16]}... out2={d2.hex()[:16]}..."


def verifier_runners() -> list[tuple[str, list[str]]]:
    runners = [("verify.py", [sys.executable, str(VERIFY_PY)])]
    if VERIFY_GO.is_file() and os.access(VERIFY_GO, os.X_OK):
        runners.append(("verify-go", [str(VERIFY_GO)]))
    return runners


def run_verifiers(sub: dict) -> dict[str, dict]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(sub, tf)
        path = tf.name
    try:
        out: dict[str, dict] = {}
        for name, cmd in verifier_runners():
            proc = subprocess.run(
                [*cmd, path],
                capture_output=True,
                text=True,
                check=False,
            )
            out[name] = {
                "returncode": proc.returncode,
                "stdout": proc.stdout.strip(),
            }
        return out
    finally:
        Path(path).unlink(missing_ok=True)


def main(argv: list[str]) -> int:
    as_json = "--json" in argv[1:]
    nist_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert ref_hash(b"abc", 64).hex() == nist_abc, "Reference SHA-256 self-test failed"

    board_results = []
    published_results = []
    failures = 0

    for sub_path in sorted((REPO_DIR / "submissions").glob("*.json")):
        sub = json.loads(sub_path.read_text(encoding="utf-8"))
        typ = sub.get("type")
        if typ not in ("collision", "near_collision"):
            continue
        ok_ref, detail = check_independent(sub)
        verdicts = run_verifiers(sub)
        all_ok = ok_ref and all(v["returncode"] == 0 and v["stdout"].startswith("VERIFIED:") for v in verdicts.values())
        if not all_ok:
            failures += 1
        board_results.append({
            "file": sub_path.name,
            "passed": all_ok,
            "reference": detail,
            "verifiers": verdicts,
        })

    for rec in PUBLISHED_RECORDS:
        sub = rec["submission"]
        ok_ref, detail = check_independent(sub, rec.get("expected_output_hex"))
        verdicts = run_verifiers(sub)
        all_ok = ok_ref and all(v["returncode"] == 0 and v["stdout"].startswith("VERIFIED:") for v in verdicts.values())
        if not all_ok:
            failures += 1
        published_results.append({
            "id": rec["id"],
            "name": rec["name"],
            "source": rec["source"],
            "passed": all_ok,
            "reference": detail,
            "verifiers": verdicts,
        })

    total = len(board_results) + len(published_results)
    if as_json:
        print(json.dumps({
            "total": total,
            "passed": total - failures,
            "failures": failures,
            "board_submissions": board_results,
            "published_records": published_results,
        }, indent=2))
        return 1 if failures else 0

    print("=== 1. Posted SHA Arena Board Submissions (submissions/*.json) ===")
    for item in board_results:
        status = "PASS" if item["passed"] else "FAIL"
        print(f"[{status}] {item['file']}: {item['reference']}")
        for vname, vres in item["verifiers"].items():
            print(f"       {vname} (rc={vres['returncode']}): {vres['stdout']}")

    print("\n=== 2. Published SHA-256 Cryptanalytic Records ===")
    for item in published_results:
        status = "PASS" if item["passed"] else "FAIL"
        print(f"[{status}] {item['name']}")
        print(f"       source: {item['source']}")
        print(f"       ref:    {item['reference']}")
        for vname, vres in item["verifiers"].items():
            print(f"       {vname} (rc={vres['returncode']}): {vres['stdout']}")

    print(f"\nSummary: {total - failures}/{total} records replayed and verified.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
