# Joint steps 16-23: why no joint segment is published

The eight per-step segments house-f-001..house-f-008 carry probabilities
measured GIVEN each step's own input signed-difference conditions
(Table 4 of ePrint 2024/349). Their log2 values sum to -33.0, but
multiplying them does NOT give the probability of the joint 16..23
transition given only the step-16 entry conditions, and arena-house
will not publish a joint segment pretending otherwise.

Two distinct reasons, one measured and one structural:

1. **The rate is below what direct sampling can resolve here.**
   Direct measurement (sim_sfs16_joint.c, self-tests as in the segment
   notes): 2^30 trajectories sampled from the step-16 entry conditions
   and the W_16..W_23 signed patterns, requiring the realized modular
   boundary difference after every step 16..23: **0 hits**. Zero hits
   in 2^30 trials bounds the joint probability only as p < 2^-28.4 at
   95% confidence (rule of three) — far too coarse to confirm or refute
   a rate anywhere near 2^-33. Resolving ~2^-33 directly would need
   well over 2^35 trajectories at this simulator's speed.

2. **The product is not the joint anyway.** Between steps, the
   characteristic imposes signed VALUE conditions (the '0'/'1' bits of
   the Delta A_i / Delta E_i patterns for i = 16..22), not just modular
   differences. A per-step measurement conditions on those values
   holding at its input; a real trajectory must additionally PRODUCE
   them at the previous step's output, which is an extra constraint per
   step. For steps 10..15 this gap was measured directly (see
   house-work/trails-sfs-10-15/JOINT-NOTE.md): the true joint fell
   strictly below the per-step product. In the paper's attack this gap
   is exactly what the SAT-based conforming-pair search (and message
   modification) bridges: conforming pairs are constructed, not sampled.

What would settle a joint figure: a subset-simulation measurement that
carries the signed output conditions stage by stage (the technique
sim_sfs.c prototyped for the unconditioned 10..15 chain), or a
condition-counting analysis of Table 4 rows 16..23 in the style of the
paper's own probability model. Until one of those is done and
reproduced, the board holds the eight measured per-step segments and
this note.

For the record, the per-step conditioned measurements themselves are
solid: every step was measured at 2^24 samples (fewest hits: step 17,
2,052 hits, log2 = -13.00 +/- 0.03) and independently reproduced at
2^22 samples with a different RNG seed (sim_sfs16_joint.c): steps
16..23 gave log2 -4.00, -12.94, -4.00, -7.99, -2.00, -2.00, 0.00, 0.00
— consistent throughout, including probability exactly 1 (given the
input conditions) at steps 22 and 23 in both runs.
