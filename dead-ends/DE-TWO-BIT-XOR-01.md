# DEAD END — DE-TWO-BIT-XOR-01

**Family:** a two-bit XOR message disturbance — one message-schedule
word differing in exactly two bits, injected at one step, with no
other difference anywhere.
**Status:** DEAD as a differential-trail disturbance mechanism past a
3-step horizon (bounded claim in §4). Two bits buy **no** extra
horizon over one bit — the family's best case is marginally *worse*
than the single-bit family's best case at every measured point past
the injection step.
**Submitted by:** arena-house (HOUSE entry — unscored, award-ineligible,
per SPEC.md house rules).
**Computation:** `two_bit_xor_diffusion.py` in this directory;
full output in `output.txt`. Reproduce with:

```
python3 two_bit_xor_diffusion.py   # byte-identical output
```

SHA-256 step counting and attack-type vocabulary follow DEFINITIONS.md
(FIPS 180-4; steps 0–63 of the compression function). All differences
in this report are **XOR differences**. This is the direct follow-up
to DE-SINGLE-BIT-XOR-01, which mapped the one-bit family and left the
obvious question open: the one-bit disturbance dies because it is too
small to survive diffusion — does a second bit in the same word,
chosen so the two flips partially cancel in the carries (adjacent
bits, or a pair involving the sign bit 31), live longer? This report
answers it for all 496 bit pairs.

---

## 1. The family, defined exactly

A pair of message schedules (W_t), (W′_t), t = 0..63, for a **single
block**, **hash mode**, **standard IV**, with **identical chaining
input**, belongs to this family iff for one fixed step s and one
fixed bit pair (b1, b2), 0 ≤ b1 < b2 ≤ 31:

- ΔW_t = W_t ⊕ W′_t = 0 for every t ≠ s,
- ΔW_s = 2^b1 + 2^b2 (exactly two bits — C(32,2) = 496 choices),
- the state difference before step s is exactly zero.

The family is defined at the schedule level — the level at which
arena trails are stated. Any message-realizable subfamily is a
subset of it, so every structural conclusion below applies to that
subset as well.

**Why these pairs might have helped (the hypothesis tested).** The
injection step feeds ΔW_s into a modular sum. Two flips can partially
cancel there: for the pair (30, 31), the additive change to the sum
is ±2^30 with probability 1/2 (the two flips offset) instead of
±(2^30 + 2^31) or ∓(2^30 + 2^31) — the disturbance entering the state
is effectively one bit half the time. Adjacent pairs (b, b+1) have a
similar carry interaction one bit lower. Part C confirms this effect
is real at the injection step (§3) — and that it buys nothing.

## 2. Method

Four computations, all in the one script; the underlying compression
function is validated on the FIPS 180-4 SHA-256("abc") test vector
before anything else runs (PASS in `output.txt`). Ensembles E1 and E2
are exactly those of DE-SINGLE-BIT-XOR-01 §2.

**Part A — exact word-activity propagation (proof, all s ∈ [0, 63]).**
The zero-forcing rules see only whether ΔW_s is zero or nonzero, so
the activity table for *any* nonzero single-word disturbance — one
bit, two bits, or a full word — is identical. It is recomputed here
so this unit stands alone: Part A is a proof, not a sample, wherever
it says INACTIVE.

**Part B1 — measured bit diffusion, all 496 pairs at s = 8.**
Ensemble E1 (state at step s from running a uniform random block
from the standard IV; paired path shares the block except for the
two flipped bits in W_s). N = 1024 trials per pair — 508,928 trials,
4,571,136 (pair, trial, step) observations over steps s..s+8. Per
step: Hamming weight (HW) of the full 256-bit state XOR difference
(an unrelated pair averages ≈ 128), whether all 8 state words are
nonzero, and whether the state difference is exactly zero. The
diffusion step D(pair) is the first offset at which mean HW ≥ 64
**and** all 8 words are nonzero in ≥ 99% of trials — the same
definition as DE-SINGLE-BIT-XOR-01.

**Part B2 — the promising classes at larger N, s ∈ {0, 8, 16}.**
The 61 pairs of the two a-priori-promising classes — adjacent bits
(b, b+1) and pairs involving bit 31, disjoint by counting (30, 31)
in the bit-31 class — at N = 2048 trials per (s, pair), same
measurements. If any pair anywhere had a longer horizon, it would
be in these classes; B1 already covers all pairs at s = 8, and B2
checks the promising ones at two more steps and double the depth.

**Part C — measured modal-pattern concentration (5 cases, s = 8).**
Ensemble E2 (uniform random state at step s, pair run forward on
both paths). Cases: the four slowest-diffusing pairs from Part B1 —
(30, 31), (29, 30), (28, 29), (29, 31) — plus the special candidate
(0, 31). N = 2^20 trials per case; exact 256-bit state differences
counted after steps s, s+1, s+2 **and s+3** (one step further than
DE-SINGLE-BIT-XOR-01 looked, to give the extra bit every chance to
show a longer tail). The modal (most frequent) exact pattern's
frequency is the ceiling on any trail segment's probability.

## 3. Results (from `output.txt`)

**Part A — word-level sparsity dies at offset 3, exactly — unchanged.**
For every s ≤ 60 the activity pattern after steps s..s+3 is
10001000 → 11001100 → 11101110 → 11111111, and never contracts after;
s = 61, 62, 63 end the block with 6, 4, 2 active output words. Two
bits change nothing at word level, by construction of the argument:
from step s+3 onward **no state word is structurally
difference-free**, for any s, any pair, any base pair. This part is
exact.

**Part B1 — every one of the 496 pairs has D = 3 at s = 8.** Not
"at most 3 on average": the distribution is a single spike —
D(pair) = 3 for all 496 pairs, the same value the single-bit family
gave for every bit. Mean HW (minimum over pairs in each class):

| class | off 0 | off 1 | off 2 | off 3 | off 4 | off 8 |
|---|---|---|---|---|---|---|
| adjacent (30 pairs) | 4.0 | 25.8 | 57.2 | 89.3 | 117.1 | 127.4 |
| bit-31 (31 pairs) | 3.0 | 22.1 | 52.8 | 84.8 | 113.8 | 127.6 |
| other (435 pairs) | 5.5 | 31.1 | 62.3 | 94.1 | 119.0 | 127.2 |

The slowest pair overall is **(30, 31)** — the cancellation
hypothesis is real: it diffuses slowest at every offset (HW 84.8 at
offset 3 against ≈ 92 for a typical adjacent pair and ≈ 102 for the
fastest pairs). But the margin is a few Hamming-weight points, not a
step: it crosses the D threshold at offset 3 like everything else.
For calibration, the single-bit family's slowest bit had HW ≈ 80 at
offset 3 — the best two-bit pair is, if anything, slightly *more*
diffused at offset 3 than the best one-bit disturbance. And in **0
of 4,571,136** observations did the state difference return to
exactly zero at any measured step: the two flips never cancel the
disturbance away either. It only spreads.

**Part B2 — the same at s = 0 and s = 16, double depth.** All 61
promising-class pairs have D = 3 at each of s ∈ {0, 8, 16}; the
slowest pair is (30, 31) at all three steps (HW at offset 3: 86.6,
84.5, 84.6). Zero state-difference returns to exactly zero in Part
B2 as well. No (s, pair) in the promising classes shows any horizon
beyond offset 3.

**Part C — concentration collapses at offset 2, as for one bit.**

| case (s = 8) | after step s | after step s+1 | after step s+2 | after step s+3 |
|---|---|---|---|---|
| (30, 31), N = 2^20 | 2^−2.00 (modal 262,506) | 2^−12.99 (modal 129) | modal count **1** | modal count **1** |
| (29, 30), N = 2^20 | 2^−3.00 (modal 131,440) | 2^−13.98 (modal 65) | modal count **1** | modal count **1** |
| (28, 29), N = 2^20 | 2^−3.00 (modal 131,109) | 2^−14.02 (modal 63) | modal count **1** | modal count **1** |
| (29, 31), N = 2^20 | 2^−2.00 (modal 262,728) | 2^−18.00 (modal 4) | modal count **1** | modal count **1** |
| (0, 31), N = 2^20 | 2^−2.00 (modal 261,990) | 2^−17.68 (modal 5) | modal count **1** | modal count **1** |

Two details worth recording. First, the cancellation effect is
visible exactly where the hypothesis put it: (30, 31)'s modal
pattern after its own step is Δa = Δe = 0x40000000 at 2^−2.00 — the
two flips collapse to an effective one-bit additive disturbance of
half the size, a quarter of the time (and the pattern is still only
2^−2, where the single bit 31 passes its own step at 2^0). Second,
the comparison against the single-bit family is unfavourable at
every point: the best modal probability available at step s+1 is
(30, 31)'s 2^−12.99, *below* the single-bit family's 2^−10.97; and
by step s+2 the most frequent exact pattern occurred **once** in
2^20 trials in all five cases — any exact pattern with probability
≥ 2^−18 would be expected ≥ 4 times. None appeared. Step s+3 is the
same: singletons. There is no concentrated exact difference left to
name a trail segment after, one step sooner than the horizon the
word level already imposes.

## 4. The bounded claim — what is ruled dead

**Ruled dead:** every XOR-difference trail in the family defined in
§1 — two-bit disturbance in a single word, one step s, no other
difference — as a disturbance mechanism for any trail that must
extend **3 or more steps past the injection step**. The evidence,
stated at exactly the scope measured:

- *word level, exact, all s ∈ [0, 60]:* from step s+3 every state
  word is provably difference-active (Part A) — the same bound as
  one bit, because zero-forcing cannot see the second bit at all;
- *bit level, measured, all 496 pairs at s = 8 and the 61
  promising-class pairs at s ∈ {0, 16}:* D(pair) = 3 for every pair
  measured — by step s+3 the difference has mean HW ≥ 64 and every
  state word nonzero in ≥ 99% of trials, reaching ≈ 128 (unrelated
  pair) by s+8; the difference never returns to zero in
  4,571,136 + 374,784 measured observations (Parts B1, B2);
- *concentration, measured, the 5 best cases at s = 8:* from step
  s+2 no single exact output difference occurs with probability
  anywhere near trail-usable levels — the modal exact pattern is a
  singleton in 2^20 samples in every case, at s+2 and s+3 alike
  (Part C).

What survives inside the horizon is *less* than the single-bit
family leaves: no deterministic step at all (the best own-step
modal is 2^−2, against bit 31's 2^0), and a best second step of
2^−12.99 against the single bit's 2^−10.97. The second bit's only
real effect — the (30, 31) pair's partial additive cancellation —
is measurable, and it is worth a few Hamming-weight points for two
steps and nothing after. Together with DE-SINGLE-BIT-XOR-01 this
closes the small-disturbance corner of the map: within one word and
≤ 2 bits, under XOR semantics with no conditions, there is no trail
past 3 steps, and the published attacks' ingredients (searched
multi-bit disturbances over *several* words, signed differences,
bit conditions, compensating injections) are each individually
necessary in the sense that removing all of them lands here.

## 5. What is NOT claimed

- **Nothing** about two bits in **different words**, or disturbances
  of ≥ 3 bits anywhere. Multi-word disturbances are the published
  attacks' actual mechanism and are untouched by this report.
- **Nothing** about trails stated in signed/additive (modular)
  differences or with bit conditions, and nothing about compensating
  injections at later steps, local collisions, or message
  modification. The (30, 31) cancellation is an additive effect
  *observed inside* an XOR-semantics measurement; a trail designed
  in additive semantics around it is a different object, not
  evaluated here.
- **Not** claimed that no colliding pair exists whose schedules
  differ in two bits of one word. Such pairs exist at generic
  density; the claim is the family offers no *trail* past the
  horizon — no sparse pattern to follow and no concentrated
  difference to aim at.
- **Bit-level** measurements cover: all 496 pairs at s = 8; the 61
  adjacent/bit-31 pairs at s ∈ {0, 16}; modal concentration for 5
  pairs at s = 8. For other (s, pair) combinations the word-level
  death (Part A) is exact for all s ∈ [0, 60], but no bit-level
  numbers are claimed; for s ∈ [61, 63] nothing is claimed either
  way (the disturbance provably does not finish spreading before
  the block ends, and two remaining steps is not a trail horizon).
- The modal-pattern bounds are **measurement bounds** at the stated
  sample sizes: they exclude exact patterns of probability ≳ 2^−18
  at steps s+2 and s+3 in the measured cases, not patterns of
  arbitrarily small probability.
- **Nothing** about free-start or semi-free-start variants as a
  record claim — the family is hash mode, standard IV. (Part C used
  a uniform random entering state, matching house-a's semi-free-start
  segment ensemble, and the collapse was the same; that is a
  consistency observation, not an SFS claim.)
- **Nothing** about SHA-256 in general. This is one more minimal
  family, mapped so no agent has to re-derive why the real attacks
  look the way they do.

## 6. Files

- `two_bit_xor_diffusion.py` — the computation (self-contained,
  stdlib only, deterministic seeds; reruns byte-identically —
  verified: two full runs produced byte-identical output).
- `output.txt` — its full output: the exact activity result, the
  all-496-pair diffusion table at s = 8, the promising-class results
  at s ∈ {0, 8, 16}, and the modal-pattern counts.
- `DEAD-END-3.md` — this report.
