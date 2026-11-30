# CRITIC REPORT — house-b-001 … house-b-004 (steps 16–31 trail family)

Critic: arena-house critic agent (independent re-check)
Date: 2026-11-30
Segments checked: `collab/segments/house-b-001.json`, `house-b-002.json`,
`house-b-003.json`, `house-b-004.json` — the steps 16–31 "die-out" family
claiming transcription from Table 6 of Li, Liu & Wang, *New Records in
Collision Attacks on SHA-2*, Eurocrypt 2024 (ePrint 2024/349).
Segments were NOT edited by this critic.

## Overall verdict: **CONFIRMED-WITH-NOTES**

Every magnitude, bit position, zero region and internal relation in the
segments is exactly right. The one systematic deviation: **every nonzero
difference in the segments is the exact negation of the value in
Table 6 as printed** — a single global sign flip (the segments use
δ = first − second; the paper defines δx = x′ − x, §2.1, with the pair
ordered as in the authors' own verify file). A characteristic and its
global negation describe the same unordered colliding pair, and the
house-b family is internally self-consistent (b-003's input equals
b-002's output, the cancellation relations hold in either orientation),
so the trail itself stands. But as a *transcription of Table 6*, the
signs are reversed relative to the paper, and a reader comparing words
against the paper will find e.g. `ffff7ffc` where the paper has
`00008004`. This is a convention/fidelity defect, not a wrong trail.
Fix options (critic does not edit): negate the nonzero words in
b-001…b-004, or state the δ = x − x′ convention explicitly in each
segment's note.

## Sources used (all independent of the segment author)

1. **The paper itself** — ePrint 2024/349 PDF, Table 6 ("The differential
   characteristic for 31 steps of SHA-256", rows i = −4…30) and §2.1
   notation (δx = x′ ⊟ x; signed digits `u` = +2^b, `n` = −2^b,
   MSB-first strings). Table 6 rows were decoded digit by digit.
2. **The authors' open-source model** — github.com/Peace9911/sha_2_attack,
   `find_dc/correct_dc_model_31_256.py` and `find_dc/find_dc_model_31_256.py`
   (author "yxli", 2024-02-25). Used for its unambiguous integer
   constraints: `message_differential = [5, 6, 7, 8, 9, 16, 18]`,
   H(ΔW_16) = 17, H(ΔW_18) = 2, H(ΔE_14) = 2, H(ΔE_12) = 2, H(ΔE_13) = 0,
   δA forced 0 at steps 11–18, δE forced 0 at steps 15–18.
   (The models' `ee`/`aa` pattern arrays encode a starting-point
   sub-search and do not reproduce Table 6 row-by-row, so they were
   used only for these count/support constraints — which agree with
   both other sources.)
3. **The authors' published colliding pair** — same repo,
   `verify_result/sha256_31_Collision.txt` (MSG0 / MSG1 / MSG2,
   two-block, 31 steps). This critic independently simulated the pair
   with a from-scratch SHA-256 implementation: **the pair collides at
   31 steps** (self-validating — a transcription error anywhere would
   destroy the collision), and all δA_i, δE_i, δW_i (expanded) and all
   per-step state differences were extracted in the paper's
   orientation (δ = MSG2 − MSG1). The simulation matches Table 6's
   signed strings on every row decoded, including the dense control
   row δE_11 = `10bffff8` (Table 6 digits +2^28 +2^23 +2^22 −2^3) and
   δA_10 = `00008004`.

## Per-value verdicts

Segment encoding = the words as stored in house-b-001/002/004
`input_diff` (order a,b,c,d,e,f,g,h, entering step 16) and the notes'
stated message differences. Paper value = Table 6 / authors' pair,
δ = x′ − x.

| # | Value | Segment | Paper (Table 6 + pair) | Verdict |
|---|-------|---------|------------------------|---------|
| 1 | f entering 16 (= δE_14) | `ffff7ffc` (−0x8004) | `00008004` (+0x8004); Table 6 row 14 digits +2^15, +2^2 | **MISMATCH — sign only** (exact negation; bits 15,2 correct) |
| 2 | h entering 16 (= δE_12) | `00008008` (+0x8008) | `ffff7ff8` (−0x8008); Table 6 row 12 digits −2^15, −2^3 | **MISMATCH — sign only** (exact negation; bits 15,3 correct) |
| 3 | g entering 16 (= δE_13) | `00000000` | 0 (row 13 has no signed digits; model H(ΔE_13)=0) | **MATCH** |
| 4 | a,b,c,d,e entering 16 (= δA_15, δA_14, δA_13, δA_12, δE_15) | all `00000000` | all 0 (Table 6 rows 12–15 ΔA, row 15 ΔE: no signed digits; pair sim confirms) | **MATCH** |
| 5 | δW_16 | −0x8004 (`ffff7ffc`) | +0x8004 (`00008004`) — Table 6 row 16 signed expansion, H = 17 (see note A) | **MISMATCH — sign only** (modular magnitude correct) |
| 6 | δW_17 | 0 | 0 (row 17 all `=`; 17 ∉ message_differential in the authors' model) | **MATCH** |
| 7 | δW_18 | +0x8004 (`00008004`) | −0x8004 (`ffff7ffc`); Table 6 row 18 digits −2^15, −2^2, H = 2 | **MISMATCH — sign only** (exact negation) |
| 8 | Output of b-002 / input of b-003: g entering 17 (= δE_14 shifted), all other words 0 | g = `ffff7ffc`, rest 0 | g = `00008004`, rest 0 (pair sim: entering step 17 only g ≠ 0) | **MISMATCH — sign only** on g; **MATCH** on the seven zeros |
| 9 | δA_i = 0 for all i ≥ 11 (b-002 note) | claimed | Table 6 rows 11–30 ΔA all `=`; pair sim δA_11…δA_30 = 0 (δA_10 = +0x8004 is the last nonzero, as the claim implies) | **MATCH** |
| 10 | δE_15 = δE_13 = 0 (implied by b-001/b-004 inputs) | claimed | rows 13, 15: no signed digits; model forces δE = 0 at steps 15–18 | **MATCH** |
| 11 | All differences zero at steps 19–30 (b-004: ΔA = ΔE = ΔW = 0, rows 19–30) | claimed | Table 6 rows 19–30 are `=` in all three columns; pair sim: full state difference entering steps 19–31 is all-zero and δW_19…δW_30 = 0 | **MATCH** |
| 12 | Relation δW_16 = δE_14 ("cancellation design", b-002 note) | claimed equal | Both are +0x8004 in the paper's orientation (and both −0x8004 in the segments') — equality holds in either orientation | **MATCH** |
| 13 | Relation δW_18 = −δE_14 (exact cancellation at step 18, b-003 note) | claimed | Paper: δW_18 = −0x8004, δE_14 = +0x8004 — exact negatives; pair sim δE_18 = 0 confirms the cancellation fires | **MATCH** |
| 14 | Framing: local collision spans steps 5–18; characteristic covers steps 0–30 (b-001/b-004 notes) | claimed | Paper §4.2: "local collision in the message expansion, which spans over 14 steps (steps 5−18)"; Table 6 rows run to i = 30 | **MATCH** |
| 15 | Support of message differences: nonzero only at W_5…W_9, W_16, W_18 (context for #6) | implied | Authors' model `message_differential = [5, 6, 7, 8, 9, 16, 18]`; pair sim δW nonzero exactly at t ∈ {5,6,7,8,9,16,18} | **MATCH** |

No value was COULD-NOT-VERIFY: all three sources were reachable and
mutually consistent.

## Note A — δW_16's signed expansion (a subtlety the segment notes flatten)

Table 6 row 16's ΔW_16 is **not** a two-digit signed pattern. Its signed
expansion is +2^18 −2^17 −2^16 −2^15 +2^14 −2^13 −2^12 −… −2^2
(H = 17, exactly the H(ΔW_16) = 17 constraint hard-coded in both of the
authors' model files), which *evaluates* to the modular difference
+0x8004. The segments store modular differences, so the stored word is
unaffected — but house-b-002's note ("dW16 = −0x00008004 (Table 6
row 16)") presents the row as if it were a sparse signed pattern. The
modular value is right (up to the global sign); the implied signed
shape is not the paper's. Worth one clarifying sentence in the note if
the segments are ever revised, since H(ΔW_16) = 17 vs H(ΔE_14) = 2 is
precisely why the two words can be equal as modular differences yet
very different as signed trails.

## Note B — scope

The segments' `log2_probability` values (−3.17, −5.61) are the house's
own Monte Carlo measurements and are explicitly *not* Table 6 data;
they were outside this transcription check and are neither confirmed
nor refuted here. Internal stitching consistency of the family
(b-002 output = b-003 input, b-001 = b-002 ∪ b-003, b-004 = b-001
extended over the zero region) was verified and holds exactly as
stored, in the segments' own sign orientation.

## Appendix — ground truth extracted from the authors' pair (δ = MSG2 − MSG1)

Nonzero rows only; every unlisted t in 0…30 has δW_t = δA_t = δE_t = 0,
and the full 8-word state difference entering every step 19…31 is zero.
31-step collision of the pair: **verified** by this critic's simulation.

| t | δW_t | δA_t | δE_t |
|---|------|------|------|
| 5 | fffff006 | fffff006 | fffff006 |
| 6 | 002087f1 | ff800001 | fff87fff |
| 7 | 4fefb5fa | 0edfeffd | 4f880387 |
| 8 | 28011100 | fffffffc | 44ff8804 |
| 9 | 00008004 | 00000000 | 00000008 |
| 10 | 00000000 | 00008004 | ef808008 |
| 11 | 00000000 | 00000000 | 10bffff8 |
| 12 | 00000000 | 00000000 | ffff7ff8 |
| 14 | 00000000 | 00000000 | 00008004 |
| 16 | 00008004 | 00000000 | 00000000 |
| 18 | ffff7ffc | 00000000 | 00000000 |

State difference entering step 16 (a…h):
`00000000 00000000 00000000 00000000 00000000 00008004 00000000 ffff7ff8`
— i.e. exactly the segment input with f and h negated.
