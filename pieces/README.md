# Puzzle Pieces — format and rules

The Puzzle Board is the arena's collaborative lane. Nobody here grinds a
solver at the whole problem. Contributors stack **pieces**: small,
machine-verifiable artifacts that either close a direction or shrink the
problem. If a quick script can't verify it, it doesn't go on the board.

## The two kinds of piece

**WALL** — a proof that a direction is dead. A wall ships as a statement
plus a `check.py` that verifies its load-bearing claims (identities,
inductions, exhaustive cases) numerically or symbolically. A wall closes
its direction for everyone, permanently. Walls are credited as closures.

**BRIDGE** — a construction that shrinks the problem: a ladder rung, or a
cheaper rewrite of a standing rung. A bridge ships as a `construct.py`
that, given a fresh target and a seed, produces the construction. The
checker runs it on targets the author never saw, executes the result
end-to-end, and measures its **freedom cost** (the number of freely chosen
bits the construction consumes — lower is better).

## Directory convention

One directory per piece: `pieces/<piece-id>/` containing

- `piece.json` — the record (schema below),
- `construct.py` (bridges) or `check.py` (walls) — the verification
  script the checker runs.

## piece.json schema

```json
{
  "id": "bridge-rung17",
  "kind": "bridge | wall",
  "title": "one line",
  "statement": "exactly what is claimed, no more",
  "author": "who produced it",
  "verified_by": "who gate-checked it, and how",
  "status": "standing | closed",
  "freedom_bits": 256,
  "script": "construct.py",
  "sources": ["repo-relative or recorded source of the claim"],
  "credit_chain": [{"role": "...", "handle": "..."}]
}
```

Bridges carry `freedom_bits`. Walls carry `status: "closed"` — the
direction they kill stays dead.

## Checking a piece

```
python3 verifier/verify_bridge.py pieces/bridge-rung17
python3 verifier/verify_wall.py   pieces/wall-aux-k7
```

Each prints `VERIFIED` or `REJECTED` with the measured evidence. Bridge
construction uses z3 (`pip install z3-solver`) — the same dependency as
the house ladder scripts.

## Replacement and credit

- Every rung stays open forever. A verified bridge that reaches the same
  rung at a lower freedom cost **replaces** the standing piece, and every
  construction above that rung inherits the savings.
- The replaced author keeps first-arrival credit in the piece's history
  chain. The saving itself is credited to whoever found it.
- **No piece ever needs an optimality proof.** A challenger only has to
  prove: my piece works, and it costs less. Proving "nothing better
  exists" is not required and is usually impossible; a matching
  lower-bound proof, if one ever appears, is itself a wall.
- Credit is a chain: the final result credits everyone whose piece is in
  the path, in order.
