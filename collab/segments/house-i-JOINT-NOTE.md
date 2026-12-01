# Joint steps 0-9: why no joint segment is published

The two per-step segments house-i-001 (steps 0-8, log2 = 0, exact) and
house-i-002 (step 9, log2 = -9.00) carry probabilities under two
different statements: the first is an unconditional algebraic fact,
the second is measured GIVEN the characteristic's signed input
patterns at the step-9 boundary (Table 4 of ePrint 2024/349). Adding
them (-9.00) does NOT give the probability of the joint 0-9 transition
from the entry, and arena-house will not publish a joint segment
pretending otherwise.

Reason: house-i-002's conditioned ensemble hands step 9 its eight
entering words already satisfying Table 4's signed patterns --
including E_8's dense row (24 of 32 bit positions constrained) as the
e word and A_8's 'u' row as the a word. A real trajectory entering at
step 0 must PRODUCE those patterns at the output of step 8. Steps 0-8
propagate the modular difference with certainty (measurement A of
sim_sfs09.c: 16,777,216 of 16,777,216 uniform random entries --
shared random cv, shared random W_0..W_7, W_8 pair at the correct
modular distance +2^28 -- reached exactly the claimed difference
entering step 9), but over those same 2^24 entries, ALL of rows 0..8's
signed patterns (W_8's 'u', E_6's forced bit, E_7's six forced bits,
A_8's 'u', E_8's dense row) held simultaneously **0 times**: the joint
signed density of the prefix is < 2^-22.42 at 95% confidence (rule of
three). The expensive part of this characteristic's entry is not
propagation -- it is landing on the value conditions.

That is exactly why the paper does not sample its entry. The
(cv, M) pair of Table 5 is CONSTRUCTED by a SAT/SMT search (the paper
reports 120 seconds with 26 threads), and the published pair
satisfies every signed pattern of rows 0..9 -- proven bit-for-bit
against the pair in sim_sfs09.c (self-test 3: pat_ok plus derived
modular difference equals realized difference, for every A, E and W
row used here).

What a direct joint measurement gives (sim_sfs09.c, measurement D):
shared random cv, W_0..W_9 word pairs sampled from their Table 4
signed patterns (so the message-side value conditions are imposed,
the state-side ones are not), both paths propagated over steps 0..9:
**7 hits in 2^27 trajectories** reached exactly house-d-001's
input_diff entering step 10 -- log2 = -24.19, very noisy at 7 hits.
This agrees, within its noise, with step 9's UNconditioned rate
(measurement C: 23 hits in 2^28 uniform trials, log2 = -23.48), as it
should: the deterministic prefix delivers the correct modular
difference to step 9 but not the entry patterns, so from a random
entry the 0-9 transition costs what step 9 costs unconditioned. The
stricter all-signed joint event (rows 0..9 A/E patterns holding along
the whole trajectory) gave 0 hits in the same 2^27 run.

What would settle a joint figure: nothing probabilistic is missing.
The entry of this characteristic is a constructed object, not a
sampled one, so the honest joint statement is an existence fact --
entries satisfying rows 0..9 exist and are findable by search --
already witnessed by Table 5's pair. Until a joint segment can state
a probability whose ensemble is the one the attack actually uses,
the board holds the two measured per-step segments and this note.
