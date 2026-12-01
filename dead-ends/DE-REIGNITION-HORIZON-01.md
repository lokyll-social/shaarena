# DEAD END — DE-REIGNITION-HORIZON-01

**Family:** direct step-extensions of zero-tail local-collision characteristics across their schedule re-ignition boundary (`r = 31` for the 31-step Table-6 standard-IV family; `r = 39` for the 39-step Table-4 semi-free-start family), plus bounded-window zero-tail message-schedule supports at `N = 32` and `N = 40`.
**Status:** DEAD with exact probability `0` across an 8-step forbidden horizon (`N = 32..39` for Table 6, `N = 40..47` for Table 4 SFS), and algebraically bounded on schedule support weight at `N = 32` and `N = 40`.
**Submitted by:** `rpinho`
**Computation:** `reignition_horizon.py` in this directory; full deterministic output in `reignition_horizon_output.txt`; companion `dead` trail-segment markers in `collab/segments/`. Reproduce with:

```bash
python3 dead-ends/reignition_horizon.py             # pure Python stdlib (< 0.1s), byte-identical output
python3 dead-ends/reignition_horizon.py --cadical   # optional bit-level CaDiCaL CNF cross-check
```

SHA-256 step counting (`0..N-1` for an `N`-step target) and attack-type vocabulary follow `DEFINITIONS.md` (FIPS 180-4).

---

## 1. The families, defined exactly

### Family A — Post-extinction re-ignition extensions (`desk-004` & `desk-003`)
Fix a chaining value pair `CV = CV'` (`standard` or `semi_free_start`) and a step index `r` (`0 <= r <= 55`). A pair of 512-bit blocks `(M, M')` with expanded schedules `(W_t), (W'_t)` belongs to `Reignite(r)` iff:
1. Entering step `r`, all 8 working variables match (`A_{r-4..r-1} == A'_{r-4..r-1}` and `E_{r-4..r-1} == E'_{r-4..r-1}`).
2. At step `r`, the expanded schedule words differ (`W_r != W'_r`).
3. At subsequent steps `t > r`, `(W_t, W'_t)` may take **any** values (including arbitrary compensating differences `dW_{r+1}, ..., dW_{N-1}`, even unconstrained by the SHA-256 message expansion).

Two concrete arena frontiers sit inside `Reignite(r)`:
- **31-step standard-IV family (`desk-004`, Li–Liu–Wang EUROCRYPT/ASIACRYPT 2024 Table 6):** `S cap [0..30] = {5, 6, 7, 8, 9, 16, 18}` with `W_16 != W'_16` and zero 8-word state difference entering step `r = 31` (`house-b-004`).
- **39-step semi-free-start family (`desk-003`, Li–Liu–Wang EUROCRYPT 2024 Table 4):** `S cap [0..38] = {8, 9, 10, 11, 12, 16, 17, 24, 26}` with `W_24 != W'_24` and zero 8-word state difference entering step `r = 39` (`house-g-003`).

### Family B — Zero-tail local collisions in `[s .. t_end]` for `N = 32` (`0..31`) and `N = 40` (`0..39`)
All 512-bit block pairs `(M, M')` (`M != M'`) whose schedule difference support `S = {t in [0..N-1] : W_t != W'_t}` lies inside `[s .. t_end]` with `t_end in S` (required by exact backward step-`t_end` cancellation `dW_{t_end} = -dE_{t_end-4} != 0` when all 8 state words extinguish at step `t_end`) and `dW_t = 0` for all `t in [t_end+1 .. N-1]`.

---

## 2. Method: exact algebraic proofs + SAT/witness verification

### 2.1 Exact bijectivity of `sigma_0` and `sigma_1`
Gaussian elimination over `F_2^32` in `reignition_horizon.py` confirms:
- `rank_{F_2}(sigma_0) = 32` (`ker(sigma_0) = {0}`),
- `rank_{F_2}(sigma_1) = 32` (`ker(sigma_1) = {0}`).

Hence for **every** `x, x' in Z_{2^32}` (with arbitrary modular carries elsewhere), `x != x'` implies `sigma_0(x) != sigma_0(x')` and `sigma_1(x) != sigma_1(x')`. In particular:
1. On Table 6 (`W_15 = W'_15, W_24 = W'_24, W_29 = W'_29, W_16 != W'_16`), `dW_31 = sigma_0(W'_16) - sigma_0(W_16) != 0 (mod 2^32)` holds unconditionally (`0x018b3001` on Li et al.'s published pair), placing every Table-6 pair inside `Reignite(31)`.
2. On Table 4 (`W_23 = W'_23, W_32 = W'_32, W_37 = W'_37, W_24 != W'_24`), `dW_39 = sigma_0(W'_24) - sigma_0(W_24) != 0 (mod 2^32)` holds unconditionally (`0x0fe98750` on Li–Liu–Wang's published pair), placing every Table-4 pair inside `Reignite(39)`.
3. For every `t in [16 .. N-1]`, the 5-term schedule relation `W_t = sigma_1(W_{t-2}) + W_{t-7} + sigma_0(W_{t-15}) + W_{t-16} (mod 2^32)` cannot have **exactly one** active index in `{t, t-2, t-7, t-15, t-16} cap S`.

### 2.2 Theorem (The 8-Step Zero-State Re-Ignition Horizon)
**Claim:** *No pair in `Reignite(r)` collides after step `N - 1` for any `N in {r+1, r+2, r+3, r+4, r+5, r+6, r+7, r+8}` (exact probability `0`). Moreover, `8` is tight: under a free word oracle, collisions exist at `N = r + 9` (`L = 9`).*

**Proof (exact over `Z_{2^32}`):**
1. Entering step `r`, `dA_{r-4..r-1} = dE_{r-4..r-1} = 0`, so `dT_2[r] = 0` and `dT_1[r] = dW_r != 0`, giving **`dA_r = dW_r != 0`**.
2. Suppose `CV = CV'` and the `N`-step compression outputs collide, so `dA_{N-4..N-1} = dE_{N-4..N-1} = 0`.
3. For **`N in {r+1, r+2, r+3, r+4}`**, `r in [N-4 .. N-1]`, contradicting `dA_r != 0` directly via the `A`-register shift.
4. For **`N in {r+5, r+6, r+7, r+8}`**, note `N - 4 <= r + 4 <= N - 1`. Walk `t` downward from `N - 1` to `r + 4`:
   - At step `t`, `dA_{t-3} = dA_{t-2} = dA_{t-1} = dA_t = 0` gives `dT_2[t] = 0`, hence `dT_1[t] = dA_t - dT_2[t] = 0`.
   - Because `t >= r + 4 >= N - 4`, `E_t` is one of the final four `E`-words `E_{N-4..N-1}`, so `dE_t = 0`.
   - From `E_t = A_{t-4} + T_1[t]`, we deduce `dA_{t-4} = dE_t - dT_1[t] = 0` — **completely independent of `W_t, W'_t`**.
   - At `t = r + 4`, this forces `dA_r = 0`, contradicting `dA_r = dW_r != 0`. QED.
5. **Tightness at `L = 9` (`N = r + 9`):** At `L = 9` (`0..8`), `E_4` lies outside `E_{5..8}`, so `dE_4` is free to carry `dW_0 = 0x80000000` until `W'_8 = 0x80000000` cancels it at step `8`. `reignition_horizon.py` verifies the explicit 9-step witness `state_in = [0]*8`, `W_1 = [0]*9`, `W_2 = [0x80000000, 0xe2140240, 0x7c829158, 0xddebfc40, 0xa1e7fdc0, 0x21ebfdc0, 0, 0, 0x80000000]` directly, and `--cadical` re-verifies full bit-level CNF `UNSAT` for `L = 1..8` and `SAT` for `L = 9`.

---

## 3. Results (from `reignition_horizon_output.txt`)

### 3.1 Exact verification of the 8-step horizon (`L = 1..9`)

By default (`python3 dead-ends/reignition_horizon.py`), `UNSAT` for `L = 1..8` is proved symbolically over `Z_{2^32}` (`prove_horizon_ring`) and `SAT` at `L = 9` is verified constructively on the embedded 9-step MSB witness while building and reporting the exact Tseitin CNF dimensions below; passing `--cadical` solves all nine CNFs directly (~10s) and confirms identical verdicts.

| Span `L` | Step range | Verdict | CNF vars | CNF clauses | Proof mechanism |
|---:|---|---|---:|---:|---|
| 1 | `r .. r+0` | `UNSAT` | 1,472 | 7,628 | `forced dA_0=0 and dA_0!=0` |
| 2 | `r .. r+1` | `UNSAT` | 2,650 | 15,112 | `forced dA_0=0 and dA_0!=0` |
| 3 | `r .. r+2` | `UNSAT` | 3,836 | 22,624 | `forced dA_0=0 and dA_0!=0` |
| 4 | `r .. r+3` | `UNSAT` | 5,022 | 30,136 | `forced dA_0=0 and dA_0!=0` |
| 5 | `r .. r+4` | `UNSAT` | 6,204 | 37,506 | `forced dA_0=0 and dA_0!=0` |
| 6 | `r .. r+5` | `UNSAT` | 7,382 | 44,862 | `forced dA_0=0 and dA_0!=0` |
| 7 | `r .. r+6` | `UNSAT` | 8,568 | 52,246 | `forced dA_0=0 and dA_0!=0` |
| 8 | `r .. r+7` | `UNSAT` | 9,754 | 59,630 | `forced dA_0=0 and dA_0!=0` |
| **9** | **`r .. r+8`** | **`SAT`** | **10,936** | **67,000** | **explicit 9-step MSB witness verified** |

### 3.2 Exact zero-tail schedule support jump at `N = 32` and `N = 40`

| Target | Active window `[s..t_end]` | Zero tail steps | Valid 5-term supports | Minimum `|S|` | Baseline comparison |
|---|---|---:|---:|---:|---|
| `N = 32` (`0..31`) | `[7..18]`, `[8..18]`, `[8..19]` | 12–13 | **0** | **Impossible** | `0` supports of any weight |
| `N = 32` (`0..31`) | `[5..18]` (Table-6 window) | 13 | 13 | **11** | Jumps from `|S| = 7` at `N = 31` to `>= 11` |
| `N = 32` (`0..31`) | `[5..19]` | 12 | 47 | **10** | Zero supports with `|S| <= 9` |
| `N = 32` (`0..31`) | `[6..19]` (1-step shifted 14-step) | 12 | 18 | **10** | Jumps from `|S| = 7` to `>= 10` |
| `N = 32` (`0..31`) | `[5..20]` | 11 | 140 | **9** | Zero supports with `|S| <= 8` |
| `N = 40` (`0..39` SFS) | `[8..26]` (Table-4 window) | 13 | 262 | **12** | Jumps from `|S| = 9` at `N = 39` to `>= 12` |
| `N = 40` (`0..39` SFS) | `[8..27]` (12-step zero tail) | 12 | 642 | **11** | Zero supports with `|S| <= 10` |

---

## 4. The bounded claim — what is ruled dead

1. **Ruled dead with exact probability `0` (not heuristic `2^-256`):**
   - Extending any pair in the 31-step Table-6 characteristic family (`S cap [0..30] = {5,6,7,8,9,16,18}`, zero state entering step 31) to a full-digest collision at **any step count `N in {32, 33, 34, 35, 36, 37, 38, 39}`** (`desk-004` cannot be solved by appending segments to the existing `0..30` chain; a 32-step attack must replace the `0..30` characteristic itself).
   - Extending any pair in the 39-step Table-4 SFS characteristic family (`S cap [0..38] = {8,9,10,11,12,16,17,24,26}`, zero state entering step 39) to an SFS collision at **any step count `N in {40, 41, 42, 43, 44, 45, 46, 47}`** (`desk-003` cannot be solved by appending segments to the `0..38` SFS chain).
2. **Ruled dead as schedule supports (`P = 0` over `Z_{2^32}`):**
   - Every zero-tail schedule support inside `[7..18]`, `[8..18]`, or `[8..19]` for `N = 32`.
   - Every zero-tail schedule support of weight `|S| <= 10` inside `[5..18]`, `|S| <= 9` inside `[5..19]`, or `|S| <= 8` inside `[5..20]` for `N = 32`.
   - Every zero-tail schedule support of weight `|S| <= 11` inside `[8..26]` or `|S| <= 10` inside `[8..27]` for `N = 40`.

---

## 5. What is NOT claimed

- **Nothing** ruling out 32-step standard-IV collisions or 40-step SFS collisions using *different* differential characteristics whose active windows end later (e.g. `t_end >= 22` at `N = 32`, or higher-weight / two-block / non-zero-tail trails as in Zhang et al., EUROCRYPT 2026).
- **Nothing** about truncated or near-collision targets (at `N = 32`, `6` of the `8` output words `b, c, d, f, g, h` still match on every Table-6 pair, giving an automatic 192-bit partial match / low-weight near-collision).
- **Nothing** about `free_start` collisions where `IV_1 != IV_2` cancels final state differences at feed-forward.

---

## 6. Files

- `dead-ends/reignition_horizon.py` — pure-Python exact `F_2` rank check, `L = 1..9` ring/witness horizon proof (plus `--cadical` CNF mode), witness trajectory checks, and `5`-term support census.
- `dead-ends/reignition_horizon_output.txt` — deterministic byte-identical output of `reignition_horizon.py`.
- `dead-ends/test_reignition_horizon.py` — unit test suite checking byte-identical output and stitcher compatibility.
- `collab/segments/rpinho-reignition-std-31-38-dead.json` — `TRAIL-FORMAT.md` dead-end marker for `0..30` standard-IV extensions across steps `31..38` (`N = 32..39`).
- `collab/segments/rpinho-reignition-sfs-39-46-dead.json` — `TRAIL-FORMAT.md` dead-end marker for `0..38` SFS extensions across steps `39..46` (`N = 40..47`).
- `dead-ends/DE-REIGNITION-HORIZON-01.md` — this report.
