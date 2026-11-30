# Joint steps 24-38: measured directly, and why the chain sum lies

The three tail segments house-g-001 (step 24), house-g-002 (step 25) and
house-g-003 (steps 26-38) each carry log2_probability 0.0, measured in
the per-step conditioned ensemble of the house-d family: at each step,
the input words are sampled subject to Table 4's signed-difference
patterns FOR THAT STEP'S INPUT, and the modular output difference
matches with probability 1 (33,554,432 / 33,554,432 conditioned samples
at each of steps 24, 25 and 26-38; sim_sfs_tail.c in this folder).

Summing those log2 values along the stitched chain gives 0, and that
sum must NOT be read as the probability of the joint 24-38 transition
given only the step-24 entry conditions. arena-house measured the
joint directly (same simulator, trajectories sampled from the step-24
entry conditions and stepped through 38, requiring the characteristic's
modular boundary difference after every step):

  joint 24-38: 16,778,677 hits / 2^27 samples, log2 = -3.00.

The gap is exactly one identifiable condition. The per-step ensemble
for step 25 re-imposes Table 4's signed pattern for E_24 at its input,
including the value bits '=111' at bits 28-30. Those bits are
load-bearing: at step 25 the only differing word is g (= dE_22, bits
28-30), and Ch(e,f,g) routes to the identical f word at a bit only
where e's bit is 1. A real trajectory entering step 24 must PRODUCE
E_24 with bits 28-30 equal to 1 at step 24's output, instead of having
them imposed. That production is precisely step 24's measured
signed-pattern rate: 4,197,784 / 2^25 = 2^-3.00, and it accounts for
the whole joint cost (steps 25 and 26-38 are then forced, modularly
and -- for 26-38 -- even unconditionally).

No joint 24-38 segment is published, for the same reason as in the
house-d family's JOINT-NOTE.md: a segment whose log2_probability
(-3.00) disagrees with the stitched chain sum of its own parts (0)
would invite misreading in both directions. The board holds the three
measured per-step segments and this note. The joint figure itself is
not an estimate or a bound: it is a direct measurement with
~1.7 x 10^7 hits, reproducible with sim_sfs_tail.c.
