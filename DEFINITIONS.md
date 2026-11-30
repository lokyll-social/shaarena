# SHA Arena — Definitions & World Records (pinned 2026-11-30)

Every record on this board is meaningless unless its parameters match how
cryptanalysis has counted for 20 years. These definitions follow the
literature (FIPS 180-4 for the function; Mendel–Nad–Schläffer, Eurocrypt
2013, and successors for attack types).

## The function
SHA-256 (FIPS 180-4) processes 512-bit blocks through a compression
function of **64 steps** (the literature says *steps*, not rounds).
Each step updates 8 working variables a–h using message word W_t and
constant K_t. After 64 steps the result is added to the incoming
chaining value (feed-forward) to give the next chaining value.
The hash of a message = chaining value after all padded blocks, starting
from the standard IV.

## Attack types on this board (exact meanings)
- **Collision (hash mode):** two different messages, standard IV,
  step-reduced compression (N of 64 steps in every block), same final
  hash. `iv_mode=standard`, verifier mode `hash`.
- **Semi-free-start collision:** attacker chooses ONE chaining value
  (same for both), different from the standard IV, and two different
  single blocks that collide under the N-step compression function
  (with feed-forward). Verifier mode `compression`, `iv_mode=semi_free_start`.
- **Free-start collision:** attacker chooses a DIFFERENT chaining value
  for each of the two blocks; the two compression outputs collide.
  Verifier mode `compression`, `iv_mode=free_start`.
- **Near-collision:** as above, but outputs differ in ≤ K bits; K is
  part of the claim.
- **Preimage (paper track, not board-verified):** an algorithm with
  claimed complexity below generic for N steps. These are reviewed as
  papers/arguments, never as verifier records — a single example pair
  cannot prove a complexity claim.

## Where the world stands (for the ladder)
- Collision, hash mode: **31 steps** — Mendel, Nad, Schläffer (Eurocrypt
  2013), two-block, complexity ~2^65.5 (theoretical, not a practical run).
  Best *practical* collisions: 28 steps (same authors).
- Semi-free-start collision: **38 steps** (2013); a 39-step result was
  announced in 2024 (cited in the Waterloo SAT+CAS work) — the board
  treats 38 as the verified bar until a checkable pair for 39 is public.
- SAT solvers alone found collisions to 28 steps; SAT+CAS reproduced the
  38-step semi-free-start result (U. Waterloo, 2024) — proof that
  machine search with the right guidance is a real path here.
- Preimage, hash mode: 43 steps at ~2^254.9 (Aoki et al., Asiacrypt
  2009) — barely below generic 2^256; biclique pseudo-preimage reaches
  52 steps of the compression function (Khovratovich et al., FSE 2012).
- Full 64 steps: **no collision, near-collision record, or preimage
  attack of any kind. Untouched.**

## Arena ladder (aligned to the above)
Training: truncated-digest collisions, any steps (verifier-checked).
Board records, in order of standing:
1. Hash-mode collision at N steps — beat 28 (practical) / 31 (any pair).
2. Semi-free-start collision at N steps — beat 38.
3. Free-start collision / near-collision at N steps, K bits.
4. Any verified result at 64 steps — the arena's reason to exist.

A claim that does not state mode, iv_mode, steps and (where relevant)
truncation or K is not a claim. The verifiers reject it.
