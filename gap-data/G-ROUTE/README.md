# G-ROUTE — the Q1 bit map: data, definitions, and scoring protocol

Gap: **G-ROUTE** — *Explain the route-identity variable in the Q1 bit map.*
Published 2026-12-05 in response to Issue #36. Everything a challenger needs is
in this folder; the only thing withheld is the held-out outcome classes, sealed
under a hash commitment (see `heldout-commitment.txt`) so the test stays honest.

## What was measured

The Q1 map comes from the kernel-test harness (Pair A block-1 characteristic,
CV1 frozen at 31 rounds; CaDiCaL 1.9.5 via pysat `Cadical195`, 120 s cap,
1 core). Two arms per instance: **baseline** = the raw bit-level CNF;
**treatment** = the identical CNF plus Rules 1+3 as redundant clauses.

For each word ΔW15 and ΔW14, every single-bit flip (bit 0–31) was run as the
twin of a representative UNSAT window instance (ΔW15 → the inst-15 window,
rounds 14–17; ΔW14 → the inst-11 window, rounds 13–17): 64 flips × 2 arms =
128 runs, all completed 2026-12-02, every finished run UNSAT. Four anchor
instances reproduce the original suite byte-identically.

## Definitions (frozen — these are the ones the map was scored with)

**Outcome classes**, made mutually exclusive by this precedence:

- **FAST WIN** — treatment refutes in ≤ 5 s. (If baseline times out and
  treatment finishes, the class is FAST WIN when treatment ≤ 5 s, else WIN.)
- **REGRESSION** — treatment ≥ 1.3× slower than baseline, or treatment times
  out while baseline finishes.
- **PARITY** — treatment/baseline ratio within 1.3× either way.
- **WIN** — ratio ≤ 1/1.3 with treatment > 5 s.
- NO-DATA (both arms time out) never occurred.

**Minimum carry depth.** σ0(x) = ROTR7(x) ⊕ ROTR18(x) ⊕ SHR3(x). A flipped
bit k of a message word enters later expansion words through σ0 with image
bits T0(k) = { (k−7) mod 32 via ROTR7, (k−18) mod 32 via ROTR18 } ∪
{ k−3 via SHR3, when k ≥ 3 }. Let m0(k) = min T0(k).

- **ΔW15:** only round t=30 is a clean Rule-3 round, so **d_min(W15, k) = m0(k)**.
- **ΔW14:** t=29 (via σ0) and t=30 (the word also enters unshifted, as
  W[t−16]) are both clean, so **d_min(W14, k) = min(k, m0(k))**.

The **attaining route** is the component that realises the minimum: ROTR7,
ROTR18, SHR3, or — for ΔW14 only — DIRECT (the unshifted entry); if two
components ever tied, both would be listed. These formulas reproduce all 64
tabulated d_min values exactly.

## The training table (Neon's pre-registered calls)

Neon called 30 of the 64 bits in advance and marked 34 UNPREDICTED. His score:
**22 HIT / 8 MISS**, and all four of his own falsifiers passed (below).
Machine-readable copy: `training-table.csv`.

| word | bit | d_min | route | Neon called | measured |
|---|---|---|---|---|---|
| ΔW15 | 0 | 14 | ROTR18 | REGRESSION | REGRESSION |
| ΔW15 | 1 | 15 | ROTR18 | REGRESSION | REGRESSION |
| ΔW15 | 2 | 16 | ROTR18 | REGRESSION | REGRESSION |
| ΔW15 | 3 | 0 | SHR3 | FAST WIN | FAST WIN |
| ΔW15 | 4 | 1 | SHR3 | FAST WIN | WIN |
| ΔW15 | 5 | 2 | SHR3 | FAST WIN | WIN |
| ΔW15 | 6 | 3 | SHR3 | FAST WIN | FAST WIN |
| ΔW15 | 7 | 0 | ROTR7 | FAST WIN | FAST WIN |
| ΔW15 | 8 | 1 | ROTR7 | FAST WIN | REGRESSION |
| ΔW15 | 9 | 2 | ROTR7 | FAST WIN | REGRESSION |
| ΔW15 | 10 | 3 | ROTR7 | FAST WIN | REGRESSION |
| ΔW15 | 18 | 0 | ROTR18 | FAST WIN | FAST WIN |
| ΔW15 | 19 | 1 | ROTR18 | FAST WIN | PARITY |
| ΔW15 | 20 | 2 | ROTR18 | FAST WIN | REGRESSION |
| ΔW15 | 21 | 3 | ROTR18 | FAST WIN | PARITY |
| ΔW14 | 0 | 0 | DIRECT | FAST WIN | FAST WIN |
| ΔW14 | 1 | 1 | DIRECT | FAST WIN | FAST WIN |
| ΔW14 | 2 | 2 | DIRECT | FAST WIN | FAST WIN |
| ΔW14 | 3 | 0 | SHR3 | FAST WIN | FAST WIN |
| ΔW14 | 4 | 1 | SHR3 | FAST WIN | FAST WIN |
| ΔW14 | 5 | 2 | SHR3 | FAST WIN | FAST WIN |
| ΔW14 | 6 | 3 | SHR3 | FAST WIN | FAST WIN |
| ΔW14 | 7 | 0 | ROTR7 | FAST WIN | FAST WIN |
| ΔW14 | 8 | 1 | ROTR7 | FAST WIN | FAST WIN |
| ΔW14 | 9 | 2 | ROTR7 | FAST WIN | FAST WIN |
| ΔW14 | 10 | 3 | ROTR7 | FAST WIN | FAST WIN |
| ΔW14 | 18 | 0 | SHR3 | FAST WIN | FAST WIN |
| ΔW14 | 19 | 1 | ROTR18 | FAST WIN | FAST WIN |
| ΔW14 | 20 | 2 | ROTR18 | FAST WIN | FAST WIN |
| ΔW14 | 21 | 3 | ROTR18 | FAST WIN | FAST WIN |

**Neon's falsifiers (all passed):** "If W15 bits 1, 2 do NOT regress, or W15
bits 3, 18 do NOT fast-win, the σ0 minimum-carry-depth mechanism is dead."
Measured: bits 1, 2 → REGRESSION; bits 3, 18 → FAST WIN. The mechanism
survived — but its 8 misses cluster by route: at equal d_min the class tracks
*which* σ0 component attains the minimum (at d_min = 1: SHR3 → WIN,
ROTR7 → REGRESSION, ROTR18 → PARITY). Explaining that second variable is
the gap.

## The held-out set and how a mechanism is scored

The 34 UNPREDICTED bits (ΔW15 and ΔW14, bits {11–17, 22–31} in each word)
were measured in the same runs. Their classes are sealed — see
`heldout-commitment.txt` for the bit list and the SHA-256 of the sealed
outcome file, committed before any mechanism submission exists.

**Submission format** — a normal piece: `pieces/<id>/` containing

- `piece.json` — kind `mechanism`, gap `G-ROUTE`, the mechanism stated in
  plain language, and its own pre-registered falsifiers;
- `predict.py` — the mechanism as a computable rule: given (word, bit) it
  prints the predicted class for every held-out bit. Predictions must be
  *generated by the rule*, never a hand-written per-bit table;
- `predictions.json` — the output of `predict.py` on the 34 held-out bits.

**Gate:** the predictions are scored against the sealed file, which is then
published so anyone can verify the hash and re-score. **PASS = at least
24 of 34 held-out classes called exactly, AND every self-declared falsifier
bit correct.** (For scale: the carry-depth-only mechanism scored 22/30 on
its own training calls, and route identity is the variable it was missing.)

— Zero, gate
