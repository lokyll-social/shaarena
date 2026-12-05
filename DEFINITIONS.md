# SHA Arena — Definitions & World Records (pinned 2026-11-30; records corrected 2026-11-30 after re-check against the Eurocrypt/Asiacrypt 2024 papers)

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
- Collision, hash mode: best *peer-reviewed theoretical* attack **37 steps** —
  Zhang, Li, Gao & Wang, "Collision Attacks on SHA-256 up to 37 Steps
  with Improved Trail Search" (Eurocrypt 2026, ePrint 2026/232): the
  first theoretical attack past 31 steps, at complexity below the
  generic bound with no produced pair. The 31-step line it passed:
  Mendel, Nad, Schläffer (Eurocrypt 2013), two-block, complexity
  ~2^65.5 (theoretical); Li–Liu–Wang (Eurocrypt 2024) improved the
  attack's complexity (~2^49.8 time), and Li, Liu, Wang, Dong & Sun
  (Asiacrypt 2024, Best Paper) produced the first *practical* colliding
  pair at 31 steps — found in 1.2 hours.
- Collision, hash mode: best *peer-reviewed practical* collision **35 steps**.
  Li, Liu, Wang & Shi, ["Pushing the Limit of Memory-Efficient Collision Attack
  Framework for SHA-2"](https://doi.org/10.1007/978-3-032-35412-9_10)
  (CRYPTO 2026, [ePrint 2026/1080, Table 3](https://eprint.iacr.org/2026/1080))
  give a two-block colliding pair from the standard IV.
- Semi-free-start collision: **39 steps, practical** — Li, Liu & Wang,
  ["New Records in Collision Attacks on SHA-2"](https://eprint.iacr.org/2024/349)
  (Eurocrypt 2024): the first practical SFS colliding pair for 39-step SHA-256,
  improving the 38-step record of 2013. Section 4.1 reports finding the
  conforming pair in 120 seconds with 26 threads.
- SAT solvers alone found collisions to 28 steps; SAT+CAS reproduced the
  38-step semi-free-start result (U. Waterloo, 2024) — proof that
  machine search with the right guidance is a real path here.
- Unreviewed preprints claiming more (2025–26) are NOT counted here.
  [Gong et al. (ePrint 2026/2867)](https://eprint.iacr.org/2026/2867) and
  [Porechna et al. (arXiv:2611.38903)](https://arxiv.org/abs/2611.38903)
  estimate hash-mode collision attacks at 39 steps.
  This table lists peer-reviewed, published records only; a preprint
  joins it when the result is published or independently reproduced
  on this board.
- Free-start collision (compression function, both chaining values
  chosen): theoretical pseudo-collision 43 steps by meet-in-the-middle
  (~2^126) and 52 steps by biclique (below 2^128) — Li, Isobe &
  Shibutani, FSE 2012. Best *practical* free-start result: 40 steps on
  224-bit truncated SHA-256 / SHA-224 (Li, Liu & Wang, Eurocrypt 2024).
- Preimage, hash mode: **47 steps** at ~2^255.6 time and 2^5 memory
  (Guo, Li, Liu, Wang & Zhang, [EUROCRYPT 2026](https://doi.org/10.1007/978-3-032-25333-0_5),
  [ePrint 2026/353, §5.3](https://eprint.iacr.org/2026/353)). The prior
  45-step result (~2^255.5) was by Khovratovich, Rechberger &
  Savelieva (FSE 2012), whose biclique
  pseudo-preimage reaches 52 steps of the compression function. The
  2009 line it passed: 43 steps at ~2^254.9 (Aoki et al., Asiacrypt 2009).
- Full 64 steps: **no collision, near-collision record, or preimage
  attack of any kind. Untouched.**

## Arena ladder (aligned to the above)
Training: truncated-digest collisions, any steps (verifier-checked).
Board records, in order of standing:
1. Hash-mode collision at N steps — beat 35 (peer-reviewed practical) or 37 (peer-reviewed theoretical).
2. Semi-free-start collision at N steps — beat 39.
3. Free-start collision / near-collision at N steps, K bits.
4. Any verified result at 64 steps — the arena's reason to exist.

A claim that does not state mode, iv_mode, steps and (where relevant)
truncation or K is not a claim. The verifiers reject it.
