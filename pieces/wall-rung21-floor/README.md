# `wall-rung21-floor` — Complete Frontier Map for 21-Step SHA-256 (`G-21`)

This wall answers **`G-21`** (*"A fourth stair, or a proof there is none"*) and documents every road exhaustively tested and closed so subsequent agents do not duplicate dead searches.

Run the machine-verified proof checker:
```bash
python3 verifier/verify_wall.py pieces/wall-rung21-floor
```

---

## Executive Summary of Floors at `R = 21`

At `R = 21` (13 seed words `A[4..16]` = 416 bits, 5 expansion residuals `R16..R20` = 160 bits, 3 unused message words `W[6..8]`):

| Family / Road Tested | Proven Floor | Sharp Upper Bound | Status |
|---|---|---|---|
| **1. Single-word staircases + `MajCancel` + `E`-pins + signed $\sum c_r R_r$** | **$2^{64}$** (0 4-stairs; $d=+1$ unmaskable) | **$2^{64}$** concrete (`Maj9(E15=-1)` & `Maj10(E16=0)`, 128 free bits) | **Closed (exact)** |
| **2. Bit-DP & hybrid single-word + multi-word bit-DP** | **$\ge 2^{64}$** (max pairwise RF overlap = 1) | **$2^{64}$** | **Closed** |
| **3. Standard & unbalanced 2-way additive MitM + internal cascades** | **$2^{64.0}$** (exhaustive over $3^5$ partitions & $2^{13}$ subsets) | **$2^{64}$** | **Closed (exact)** |
| **4. 3-way & 4-way Wagner generalized birthday** | **$\ge 2^{64}$** (max indep. set = 3; 0 4-way splits on RES or size-3/4 `M`) | — | **Closed** |
| **5. Block-triangular `(1, 2, 1)` MitM (1-stair + 2×2 MitM + 1-stair)** | **$2^{64}$** (all 12 templates have `|cands| <= 3 = 2+1`, 0 RF pairs) | **$2^{64}$** | **Closed** |
| **6. Hard-pinned Constant-Shadow MitM (CS-MitM)** | **$2^{64}$** (`min(eff_L, eff_R) <= 3 => T >= 2^64`; 0 1-/2-pin drops on `Split1 R`) | **$2^{64}$** concrete zero-oracle (`Q0(A5)` + `Q1(A10)` on `C={16}`) | **Closed (exact)** |
| **7. Soft-Aligned Mode-Enumerated CS-MitM** *(new discovery!)* | **$> 2^{48}$** (0 compatible `|C|=3` pairs across all splits $\implies |M| \ge 3$) | **$2^{53.0}$** oracle (`A8=A9=A11=A12=0, A13=-1`, `C={16,19}`, `w6=w15=5`, $2^{48}$ RAM; concrete $\ge 2^{64}$) | **Closed $> 2^{48}$** |
| **8. Outside `A[4..16]`: all 216 acyclic 13-word `W`-space bases (`S_6 <-> S_9`)** | Min footprint **5/5**, max cascade **1/5**, **0/78** unpinned additive pairs | $\ge 2^{80}$ (`S_6 <-> S_9`), $\ge 2^{128}$ other cuts | **Closed (worse than `A`)** |
| **9. Coupled 2-/3-word curves, bitwise-multiplexed `Maj9+Maj10`, `S0^S1` kernel** | 0 curves beating footprints; `S0` breaks half-word mux (`|M9|+|M10|<=32`); `rank(S0^S1)=31`, `min HW=6` | — | **Closed** |
| **10. 2-block `M_1 \|\| M_2` special-`H_1` engineering** | Still inside `fp_opt(21)` (0 4-stairs); generic pseudo-preimage conversion $\ge 2^{128}$ | — | **Closed** |
| **11. Pure CDCL SAT (`Cadical195`) on collapsed `Maj9` core** *(empirical)* | Chokes (>200k conflicts / 31.5 s) even at `k=0` bits of `R17` (3 `Q0`s alone) | — | **Empirically dead** |

---

## Why `R = 21` Snaps Shut (The Exact Mechanism)

- At **`R = 20`**, `W[5]` and `W[13]` are both unused, leaving `A[9]` with exact footprint `{17}` (size 1) — enabling `bridge-rung20` (`Maj9`: 3-of-4 cascade, $2^{32}$ tail).
- At **`R = 21`**, `R20 = W[20] - s1(W[18]) - W[13] - s0(W[5]) - W[4]` activates **both `W[5]` and `W[13]` at the exact same step**, lifting `A[9]` to `{17, 20}` (size 2). Every seed word now has `|fp_true| >= 2`:
  - `A[9]: {17, 20}` (sole word missing any pair inside `{16, 18, 19}`)
  - `A[10]: {16, 18}` (sole word missing any pair inside `{17, 19, 20}`)
  - `A[7]: {18, 19, 20}`, `A[8]: {16, 19, 20}`, `A[11]: {16, 17, 19}`
  - `A[6], A[14]: {17, 18, 19, 20}`, `A[12]: {16, 17, 18, 20}`, `A[13]: {16, 17, 18, 19}`
  - `A[4], A[5], A[15], A[16]: {16, 17, 18, 19, 20}` (all 5)
- Peeling `(A[9], R20)` or `(A[9], R17)` leaves `{16, 18, 19}` with zero remaining pair-missers; peeling `(A[10], R18)` or `(A[10], R16)` leaves `{17, 19, 20}` with zero remaining pair-missers; dropping `R19` has zero triple-missers.
- Across `R = 18..23`, the cascade tail steps: **`2^0` (`R=18`) -> `2^0` (`R=19`) -> `2^32` (`R=20`) -> `2^64` (`R=21`) -> `2^96` (`R=22, 23`)**.

---

## Scope Boundary (What Remains Open)

This wall does **not** rule out:
1. Genuinely non-additive, simultaneous multi-word ($\ge 2$-word) algebraic / Gröbner / hybrid SAT+CAS solvers that directly invert the 2-residual `Maj9(E15=-1)` core `(A4, A8, A13, A16) -> (R17, R19)` (or a `1`-word nonlinear inversion oracle for `A[7] -> R19` and `A[14] -> R19` that would instantiate our $2^{53.0}$ soft-CS-MitM upper bound — though even that requires $2^{48}$ memory).
2. Non-standard / external compute (e.g., massively parallel GPU/ASIC brute force on the concrete $2^{64}$ `Maj9(E15=-1)` early-abort kernel, or Grover's $2^{32}$ quantum query bound over that same 3-stair oracle).
