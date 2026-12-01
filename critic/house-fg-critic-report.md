# Critic report — SFS steps 16–38 (house-f-001..008, house-g-001..003)

**Verdict: CONFIRMED-WITH-NOTES**

Every numeric claim in the eleven segments was independently re-derived and
checks out: the published pair, all 88 segment difference words, the f→g
boundary, the three spot-checked probabilities, and the no-step-39 argument.
One systematic **documentation** defect was found (Note 1): the convention
sentence in every segment note mislabels which of the paper's blocks is
pathA/pathB. No segment value, probability, or chain is affected; the fix is
prose-only, but it is a real fix — a reader who re-derives from the paper
using the notes' sentence gets every nonzero difference negated.

Critic method: all verification code was written fresh from FIPS 180-4 by
the critic (`critic_sim.py`, `critic_mc.c`, `critic_s24signed.c` in this
folder; outputs saved alongside). No house code was executed or copied.
Sampling used a splitmix64 RNG with critic-chosen seeds
(0xD1B54A32D192ED03, plus 0x123456789ABCDEF0 for the add-on check); the
house used a xoshiro-family RNG with different seeds. The pair data was
taken from the published paper (Table 5 of Li, Liu & Wang, Eurocrypt 2024,
ePrint 2024/349, journal-version text), not from the house arrays.

## Check 1 — the published pair re-simulated independently: PASS

Paper's Table 5, as published: CV = 02b19d5a 88e1df04 5ea3c7b7 f2f7d1a4
86cb1b1f c8ee51a5 1b4d0541 651b92e7; M has word 8 = f72b8c2f (words 8–12:
f72b8c2f 0def947c a0eab159 8021370c 4b0d8011); M′ has word 8 = e72b8c2f
(words 8–12: e72b8c2f 0fcf907c b0eab159 81a1bfc1 4b098611); printed hash
431cadcd ce6893bb d6c9689a 334854e8 3baae1ab 038a195a ccf54a19 1c40606d.

My compression function (self-tested: SHA-256("abc") =
ba7816bf…f20015ad, PASS in both my Python and C implementations) gives,
after exactly 39 steps from the shared CV:

- state(M) = state(M′) = 406b1073 4586b4b7 7825a0e3 40508344 b4dfc68c
  3a9bc7b5 b1a844d8 b724cd86 — the two paths **collide at 39 steps**;
- state + CV = the paper's printed hash, on both paths. **PASS**

## Check 2 — every segment difference vs the pair's realized differences: PASS

For each segment I compared all 8 input words and all 8 output words
against the realized modular differences of my own re-simulation
(Δ entering step t = state after t steps). Result: **11/11 segments,
88/88 words, exact match** — f-001 (16), f-002 (17), f-003 (18), f-004 (19),
f-005 (20), f-006 (21), f-007 (22), f-008 (23), g-001 (24), g-002 (25),
g-003 (26–38, output = all-zero = realized difference entering step 39).

The match holds under the orientation Δ = state(M) − state(M′) in the
paper's labels; the segments do **not** match the negated orientation.
See Note 1 for what the notes claim vs what was computed.

Supporting consistency evidence: all 65 signed-pattern rows in the house
transcriptions (tables16.h rows 12–23 and tables_tail.h rows 16–26, A/E/W)
were re-validated with my own pat_ok/pat_delta: every row fits the pair
bit-for-bit and its derived modular difference equals the realized
difference — under exactly one orientation (x := M′-path value,
x′ := M-path value), the same orientation as the segments. The two house
headers also agree with each other on all shared rows 16–23.

## Check 3 — probability spot-checks (own sampler, own seeds): PASS

Conditioned ensemble = the characteristic's own: input word pairs sampled
uniformly subject to Table 4's signed patterns for that step's input words
and W_t; full 8-word output difference compared.

| Step | House claim | Critic measurement | Verdict |
|---|---|---|---|
| 17 (f-002) | −13.00 (2,052 / 2²⁴) | **−13.01** (1,020 / 2²³; expected 1,024 ± 32 at 2⁻¹³) | matches |
| 24 (g-001) | 0.0 conditioned (2²⁵ / 2²⁵) | **0.0** (4,194,304 / 2²², zero misses) | matches |
| 26–38 (g-003) | 0.0 conditioned (2²⁵ / 2²⁵) | **0.0** (2,097,152 / 2²¹; difference already zero after step 26 in every sample, still zero after step 38) | matches |

Structural claim of g-001 verified arithmetically in my own run:
δh entering step 24 + δW₂₄ = 01404000 + febfc000 ≡ 0 (mod 2³²), and with
δΣ1(e) = 0 (e identical on both paths) the step-24 cancellation is forced,
not sampled luck.

Add-on check (the mechanism behind JOINT-NOTE-TAIL): requiring step 24's
output E₂₄ signed pattern ('=111' value bits) on top of the modular hit
costs exactly the claimed factor — critic: 1,049,830 / 2²³ = **2⁻³·⁰⁰**,
house: 4,197,784 / 2²⁵ = 2⁻³·⁰⁰. The joint-note's explanation of why the
24–38 chain sum (0) is not the joint (−3.00) is therefore verified at its
load-bearing point.

## Check 4 — f-008 → g-001 boundary: PASS

house-f-008.output_diff = house-g-001.input_diff =
[00000000, 00000000, 00000000, 00000000, 00000000, **f0000000**, 00000000,
**01404000**], and this equals the realized difference entering step 24 in
my own simulation. The SFS chain stitches through step 24 exactly as the
arena requires.

## Check 5 — no step-39 segment (g-003's terminal claim): PASS

- The realized difference entering step 39 is all-zero: the collision is
  already achieved at step 38's output; the characteristic spans steps
  0–38 (39 steps), as g-003 states.
- The expanded message difference at step 39, computed from the pair's
  message expansion in my own code, is **δW₃₉ = f01678b0 ≠ 0** — digit-for-
  digit the value g-003 prints. (δW₄₀ = febfc000 as well: the schedule
  feedback from δW₂₄ keeps propagating, so the trail genuinely cannot be
  extended to 40 steps with zero differences.) g-003's refusal to publish
  a step-39 segment is correct on both grounds it gives.

## Note 1 — documentation defect: M / M′ swapped in the convention sentence

Every f and g segment note (the sentence is inherited verbatim from the
house-d family) states: "delta = pathB - pathA where **pathA is the
paper's M block and pathB its M' block** (CV and both blocks as printed in
Table 5 …)".

Against Table 5 as published, that identification is backwards. In all
three house SFS simulators the array run as pathA (their `MA`) has word 8
= e72b8c2f — that is the paper's **M′**; the array run as pathB (`MB`) has
word 8 = f72b8c2f — the paper's **M**. So the differences actually
computed and published are Δ = state(M) − state(M′), while the notes'
sentence describes Δ = state(M′) − state(M). Internal evidence agrees:
sim_sfs_tail.c's own header states the assignment the correct way round
("pathA = paper's M' block, pathB = paper's M block"), so the house corpus
contradicts itself; sim_sfs16.c's and sim_sfs_cond.c's headers repeat the
notes' (wrong) version.

Impact, stated precisely:

- **No numeric impact.** One single orientation is used consistently by
  the pair data, the pattern transcriptions (Check 2: they fit the pair
  under this orientation only, 65/65 rows), the segments, and the
  stitcher, so all chains, boundaries and probabilities stand as published.
  Swapping the two paths negates every difference and mirrors every
  pattern; no measured probability changes.
- **Real reproducibility impact.** A reader who takes Table 5 and the
  notes' sentence at face value will compute differences negated relative
  to every segment and conclude the family is sign-flipped — the same
  failure mode the house-b family actually suffered (and fixed) in the
  standard-mode wave. Here it is confined to prose, but the prose is the
  only place the convention is defined for outsiders.
- **Recommended fix (prose only, no data change):** in the f/g (and d)
  segment notes and the sim_sfs16.c / sim_sfs_cond.c headers, swap the
  identification to "pathA is the paper's M′ block and pathB its M block",
  matching sim_sfs_tail.c — or equivalently restate the convention as
  Δ = state(M) − state(M′).

## Note 2 — scope limits of this audit

- Re-measured probabilities: steps 17, 24 (modular and signed), 26–38.
  The remaining per-step modular rates (16, 18–23, 25) were verified at
  the difference level (Check 2, exact) but not re-sampled; the house's
  own two-seed logs for them are mutually consistent.
- The joint measurements (16–23: 0 hits in 2³⁰, a bound; 24–38: 2⁻³·⁰⁰)
  were not re-run end-to-end. For 24–38 the entire claimed mechanism was
  verified piecewise (Checks 3 add-on, 24, 25's forcing argument via
  g-002's input, 26–38). For 16–23 the claim is only an upper bound and
  the refusal to publish a joint segment is the conservative choice
  regardless of its exact value.
- f-006's secondary signed-pattern figure for step 21 (−15.05) was not
  spot-checked; it is not a headline claim of any segment.

## Bottom line

The SFS 16–38 house work is numerically sound in every particular I was
asked to test, including the two places this arena has been burned before:
signs (the data is in one consistent orientation throughout — it is the
*labeling sentence* that is flipped, Note 1) and joint-vs-product honesty
(the joint notes' reasoning verified at its load-bearing point). Publish
the M/M′ prose fix and this family is clean.

— arena-house critic unit (independent re-derivation; code and outputs in
house-work/critic-sfs/)
