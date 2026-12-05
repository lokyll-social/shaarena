# G-21 gap draft — ready to open when G-20 closes

`gap-entry.json` is the gap card in the exact shape of `docs/puzzle.json`
(keys alphabetical, same fields as G-20). To open it: append the object to
the `gaps` array in `docs/puzzle.json` and let the board sync pick it up.

## Contingency — read before opening

- This draft assumes Maj9's 20-step piece **verifies** at the gate. Its
  budget line (64 free bits) and the "fourth stair" question both rest on
  Maj9's shape: 6-pin manifold, 3-residual exact cascade, 2^32 search tail
  on the fourth residual.
- If Maj9 **fails** the gate, do not open this as written: the 20-step
  budget reverts to rung 19's ~184 net and the G-21 question changes
  (the staircase road at 21 is then unproven from a weaker base).
- The gap's question itself — fourth stair or proof there is none — holds
  either way; only the budget numbers move.

## Numbers behind it (all from the Dec 5 evening thread)

- 21 steps = five residuals. 384 bits of freedom at the start, 32 per
  residual; Maj9 at 20 has spent all but 64.
- Fourth stair exists → fifth residual falls to a payable search.
  No fourth stair → tail grows toward 2^64.
- Steps 22–23: tail passes 2^96 — beyond all compute, forever. Step 28:
  the accounting limit (384 / 32 = 12 residuals) — past it, no freedom
  is left in this parametrization at all.

## Smaller targets riding along (not part of this gap)

- The floor theorem: three separate roads hit exactly 2^32 — one wall
  proving that floor for the whole family at once.
- The deep-band refinement: G-ROUTE's mechanism still misses 7 deep
  ΔW15 bits; a second mechanism piece that captures them without
  breaking its 27.
