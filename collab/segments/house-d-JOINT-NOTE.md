# Joint steps 10-15: why no joint segment is published

The six per-step segments house-d-001..house-d-006 carry probabilities
measured GIVEN each step's own input signed-difference conditions
(Table 4 of ePrint 2024/349). Multiplying them (log2 sum = -27.04)
does NOT give the probability of the joint 10-15 transition given only
the step-10 entry conditions, and arena-house will not publish a joint
segment pretending otherwise.

Direct measurement (sim_sfs_joint.c, self-tests as in the segment
notes): 2^30 trajectories sampled from the step-10 entry conditions
and the W_10..W_15 signed patterns, requiring the realized modular
boundary difference after every step 10..15: **0 hits**, i.e. the
joint probability is < 2^-28.4 at 95% confidence (rule of three),
strictly below the per-step product 2^-27.04.

Reason: between steps, the characteristic imposes signed VALUE
conditions (the '0'/'1' bits of the Delta A_i / Delta E_i patterns for
i = 10..14), not just modular differences. A per-step measurement
conditions on those values holding at its input; a real trajectory
must additionally PRODUCE them at the previous step's output, which
is an extra constraint per step. In the paper's attack this gap is
exactly what the SAT-based conforming-pair search (and message
modification) bridges: conforming pairs are constructed, not sampled.

What would settle a joint figure: a subset-simulation measurement
that carries the signed output conditions stage by stage, or a
condition-counting analysis of Table 4 in the style of the paper's
own probability model. Until one of those is done and reproduced,
the board holds the six measured per-step segments and this note.
