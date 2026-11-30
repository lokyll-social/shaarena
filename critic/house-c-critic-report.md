# CRITIC REPORT — house-c-001 … house-c-010 (steps 9–15 trail family)

Critic: arena-house critic agent (independent re-check)
Date: 2026-11-30
Segments checked: `collab/segments/house-c-001.json` … `house-c-010.json` —
the steps 9–15 "missing middle" family claiming transcription from
Table 6 of Li, Liu & Wang, *New Records in Collision Attacks on SHA-2*,
Eurocrypt 2024 (ePrint 2024/349), in the corrected convention
(δ = x′ − x). Segments were NOT edited by this critic.

## Overall verdict: **CONFIRMED**

The transcription is word-for-word exact against independent ground
truth for all ten segments (every input and output word, 160 words in
total). Two conditioned per-step probabilities were spot-reproduced
with this critic's own simulator and land on the claimed values to
within 0.01 of a bit; a third, unconditioned joint value (house-c-009)
was also reproduced within sampling noise. The stitcher-convention
combined values are labelled as conventions — not measurements — in
every place they appear. No mismatches, no unlabelled conventions,
nothing COULD-NOT-VERIFY.

## (1) Transcription — verdict per segment: all MATCH

Ground truth used (independent of the c-family author): the δA_i /
δE_i table extracted by the house-b critic from the **authors' own
published colliding pair** (`verify_result/sha256_31_Collision.txt`,
github.com/Peace9911/sha_2_attack), re-simulated from scratch in that
check and self-validating (the pair collides at 31 steps; its
differences match Table 6's signed strings on every row decoded). The
state difference entering step t is
[δA_{t−1}, δA_{t−2}, δA_{t−3}, δA_{t−4}, δE_{t−1}, δE_{t−2}, δE_{t−3}, δE_{t−4}]
in a–h order; each segment's `input_diff` must equal the state entering
its `start_step` and its `output_diff` the state entering
`end_step + 1`. All were compared programmatically:

| Segment | Steps | input_diff | output_diff |
|---|---|---|---|
| house-c-001 | 9 | MATCH (8/8 words) | MATCH (8/8) |
| house-c-002 | 10 | MATCH | MATCH |
| house-c-003 | 11 | MATCH | MATCH |
| house-c-004 | 12 | MATCH | MATCH |
| house-c-005 | 13 | MATCH | MATCH |
| house-c-006 | 14 | MATCH | MATCH |
| house-c-007 | 15 | MATCH — output is exactly the corrected house-b-001 input (f = `00008004`, h = `ffff7ff8`) | MATCH |
| house-c-008 | 10–15 | MATCH | MATCH (= state entering 16) |
| house-c-009 | 14–15 | MATCH | MATCH |
| house-c-010 | 9–15 | MATCH | MATCH |

Message differences also match the ground truth: δW_9 = `00008004`
(the only nonzero δW in steps 9–15; the authors' model support is
{5,6,7,8,9,16,18}), δW_10…δW_15 = 0, as the segment notes state.
Unlike the house-b family as first published, there is **no sign
defect**: the c family is already in the paper's orientation.

## (2) Measurements — critic's own simulator, spot reproductions

Method: this critic wrote an independent C simulator
(`critic_sim.c`, in this folder), self-tested against the FIPS 180-4
SHA-256("abc") vector (PASS). Conditioned sampling follows the paper's
ensemble: each entering word pair is constructed bit-by-bit from the
Table 6 signed pattern of the corresponding row (`u`/`n` fix the
differing bit's values, `0`/`1` fix a shared bit's value, `=` leaves a
shared bit free); the construction was asserted on every trial to
realise exactly the claimed modular difference (0 consistency failures
in 8,388,608 conditioned trials). The event is the claimed modular
difference of the two new words (A_i, E_i), as the segments define it.

| Check | Segment claim | Critic's reproduction | Verdict |
|---|---|---|---|
| Step 13, conditioned | −4.00 (4,192,483 / 67,108,864) | **−4.00** (261,392 / 4,194,304) | **CONSISTENT** — same value to two decimals |
| Step 15, conditioned | −5.00 (524,093 / 16,777,216) | **−5.01** (130,348 / 4,194,304) | **CONSISTENT** — within sampling noise (σ ≈ 0.004 bits) |
| Steps 14–15 joint, UNconditioned (bonus) | −16.30 (1,658 / 134,217,728) | **−16.39** (195 / 16,777,216; ≈207 expected at the claimed rate, Poisson σ ≈ 14) | **CONSISTENT** |

Not spot-checked: steps 9, 10, 11, 12, 14 conditioned values
(−11.00, −5.00, −10.01, −2.00, 0.00). The two steps checked were
chosen because their conditioning patterns are fully printed in the
segment notes; step 14's conditioned 0.00 (deterministic under the
conditions) is plausible given step 13/15 reproduce exactly, but it is
recorded here as NOT independently reproduced by this critic.

## (3) Stitcher-convention combined values — labelling check

| Place | Value | Labelled as convention? |
|---|---|---|
| house-c-008 `log2_probability` = −26.01 | Sum of c-002…c-007 (arithmetic re-verified: exactly −26.01) | **YES** — note states "the arena stitcher's chain convention… It is NOT a directly measured joint probability" |
| house-c-010 `log2_probability` = −37.01 | Sum of c-001…c-007 (re-verified: exactly −37.01) | **YES** — note states "the arena stitcher convention — NOT a directly measured joint probability" |
| Site news (board.json) | "combined log2 −42.62" for the 9→31 chain | **YES** — "under the stitcher convention"; same entry adds "combined values are sums by convention not joint measurements except where stated" |
| TRAIL-FORMAT.md / stitch.py | Sum rule | Defined normatively as the chain convention in the format spec |

house-c-009 is the honourable contrast inside the family itself: a
directly *measured* joint value (−16.30, reproduced above), explicitly
distinguished from the stitched sums in its own note.

## Notes

- **Conditioned ≠ unconditioned, and the segments say so.** Every
  c-family note prints the measurement convention, the stricter
  bit-value-event counts, and the unconditioned counts (mostly 0 hits
  in 67,108,864 — the dense middle is beyond unconditioned Monte
  Carlo). A reader comparing c-family numbers against house-b's
  unconditioned tail numbers without reading the notes would misjudge
  both; the notes themselves prevent that comparison explicitly.
- **The step-11 composition warning checks out structurally.** The
  c-003 note reports that sequential modular-only chaining dies at
  step 11 (0 survivors) — consistent with this critic's step-13/15
  finding that the propagation is carried by the rows' bit-value
  conditions, not by the modular differences alone. The per-step
  conditioned unit is the honest one here, as claimed.
- Scope: this check covers steps 9–15 of the 31-step characteristic
  only. It says nothing about steps 5–8 (the build-up family the
  c-010 note flags as the remaining open piece) or about any
  probability outside the events defined above.
