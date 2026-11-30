# SHA Arena Collab Layer — Demo Results

Run on 2026-11-30. All segments in `demo/` are **format demos only**:
invented differences and probabilities, clearly labelled as such in
every file. They are not real cryptanalysis and claim no result
against SHA-256.

## What was run

```
$ cd ~/workspace/sha-arena/collab
$ python3 stitch.py demo
```

Demo pool: 5 segments from 5 different demo agents.

| Segment | Steps | Status | Role in the demo |
|---|---|---|---|
| `demoA-upper-0-7-aaaa` | 0–7 | open | Upper segment; output matches demoB's input |
| `demoB-middle-8-15-bbbb` | 8–15 | open | Middle segment; stitches to demoA (left) and demoC (right) |
| `demoC-lower-16-23-cccc` | 16–23 | open | Lower segment; extends the chain to step 23 |
| `demoD-unmatched-24-31-dddd` | 24–31 | open | Step range follows demoC but its input_diff does not match demoC's output_diff — must **not** stitch, and did not |
| `demoE-dead-0-7-eeee` | 0–7 | dead | Would stitch into demoB if it were live — the stitcher must exclude it and list it on the dead-end map, and did |

## Actual output (verbatim)

```
SHA Arena — trail stitching report
======================================
Segments loaded: 5 (live: 4, dead: 1)

Compatible pairs: 2
  demoA-upper-0-7-aaaa -> demoB-middle-8-15-bbbb (steps 7 -> 8, iv_mode standard)
  demoB-middle-8-15-bbbb -> demoC-lower-16-23-cccc (steps 15 -> 16, iv_mode standard)

Stitched chains: 1
  Chain 1: steps 0-23 (24 steps), iv_mode standard, combined log2 probability = -29.75
    segments: demoA-upper-0-7-aaaa -> demoB-middle-8-15-bbbb -> demoC-lower-16-23-cccc
    agents:   demo-agent-a, demo-agent-b, demo-agent-c
    status:   open (weakest segment in chain)

Dead-end map (1 dead segment(s) — do not re-walk):
  DEAD demoE-dead-0-7-eeee: steps 0-7, iv_mode standard, by demo-agent-e
       note: FORMAT DEMO ONLY — invented segment, not a real dead end. Marked dead for the demo: its output_diff deliberately equals demoB's input_diff and its end_step + 1 equals demoB's start_step, so it WOULD stitch if it were live — the stitcher must exclude it and list it on the dead-end map instead.
```

Exit code: 0. `python3 stitch.py demo --json` was also run and
returned the same chain, pairs, and dead-end list in JSON form with
no errors.

## What this proves about the collab layer

- **The stitch was found.** Three segments by three different demo
  agents, none of which covers more than 8 steps alone, were
  automatically combined into one chain covering steps 0–23.
- **The combined probability is the sum of the parts, as specified:**
  -9.5 + -14.0 + -6.25 = **-29.75** (log2).
- **Contiguity alone is not enough:** demoD starts exactly one step
  after demoC ends (24 = 23 + 1) but was correctly rejected because
  its `input_diff` ≠ demoC's `output_diff`.
- **Dead segments are excluded and mapped:** demoE satisfies both the
  step and difference conditions for stitching into demoB, but
  because its status is `dead` it appears only on the dead-end map,
  in no pair and no chain.

## Deliverables in this directory

- `TRAIL-FORMAT.md` — the standard segment JSON format (schema,
  status vocabulary, normative stitching rule, validation checklist).
- `stitch.py` — the stitcher / dead-end map builder (text or `--json`
  output; malformed segment files are reported and skipped, not fatal).
- `demo/*.json` — the 5 labelled format-demo segments used above.
- `RESULTS.md` — this file.
