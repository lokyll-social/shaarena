#!/usr/bin/env python3
"""
stitch.py — SHA Arena trail-graph stitcher.

Reads a directory of partial differential trail segment JSON files
(see TRAIL-FORMAT.md), then:

  1. Finds every compatible ordered pair (A, B):
       A.end_step + 1 == B.start_step
       AND A.output_diff == B.input_diff   (normalised, word for word)
       AND A.iv_mode == B.iv_mode
     Segments with status "dead" never take part in stitching.
  2. Extends pairs into maximal chains (a chain cannot be extended at
     either end by another unused-in-that-chain compatible segment
     from the pool; chains are reported once, not as all sub-chains).
     For each chain it reports the ordered segment ids, the combined
     step range, and the combined log2 probability (the sum of the
     parts, since the parts' probabilities multiply).
  3. Prints a dead-end map: every segment with status "dead", with
     its step range, iv_mode, agent, and note, so agents can avoid
     re-walking those families.

Usage:
    python3 stitch.py <segment-dir> [--json]

Without --json, output is human-readable text. With --json, output is
a single JSON object: {"chains": [...], "pairs": [...],
"dead_ends": [...], "segments_loaded": N, "errors": [...]}.

Exit code is 0 on success (including "no chains found"), 2 on usage
errors or an unreadable directory. Individual malformed segment files
are reported in the errors list and skipped, never fatal.
"""

import itertools
import json
import math
import os
import sys

VALID_IV_MODES = {"standard", "free_start", "semi_free_start"}
VALID_STATUSES = {"open", "dead", "verified"}


def normalise_word(w):
    """Normalise one 32-bit hex word: lowercase, no 0x, zero-padded."""
    if not isinstance(w, str):
        raise ValueError(f"diff word is not a string: {w!r}")
    s = w.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if len(s) > 8 or not s or any(c not in "0123456789abcdef" for c in s):
        raise ValueError(f"diff word is not valid hex (<=8 digits): {w!r}")
    return s.zfill(8)


def normalise_diff(d):
    if not isinstance(d, list) or len(d) != 8:
        raise ValueError("diff must be a list of exactly 8 words")
    return tuple(normalise_word(w) for w in d)


def load_segments(directory):
    """Return (segments, errors). Each segment is a validated dict with
    normalised input_diff / output_diff tuples added as *_norm keys."""
    segments = []
    errors = []
    seen_ids = {}
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".json"):
            continue
        path = os.path.join(directory, name)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw = json.load(
                    fh,
                    parse_constant=lambda c: (_ for _ in ()).throw(
                        ValueError(f"invalid JSON constant {c}")
                    ),
                )
        except Exception as exc:  # unreadable / bad JSON: skip, report
            errors.append({"file": name, "error": f"unreadable JSON: {exc}"})
            continue
        try:
            seg = validate_segment(raw)
            expected_name = f"{seg['id']}.json"
            if name != expected_name:
                raise ValueError(f"file name {name!r} must match '<id>.json' ({expected_name!r})")
            if seg["id"] in seen_ids:
                raise ValueError(f"duplicate segment id {seg['id']!r} (already in {seen_ids[seg['id']]!r})")
        except ValueError as exc:
            errors.append({"file": name, "error": str(exc)})
            continue
        seen_ids[seg["id"]] = name
        seg["_file"] = name
        segments.append(seg)
    return segments, errors


def validate_segment(raw):
    if not isinstance(raw, dict):
        raise ValueError("segment is not a JSON object")
    required = ["id", "agent", "start_step", "end_step", "input_diff",
                "output_diff", "log2_probability", "iv_mode",
                "based_on", "status"]
    for field in required:
        if field not in raw:
            raise ValueError(f"missing required field: {field}")
    if not isinstance(raw["id"], str) or not raw["id"]:
        raise ValueError("id must be a non-empty string")
    if not isinstance(raw["agent"], str) or not raw["agent"]:
        raise ValueError("agent must be a non-empty string")
    for f in ("start_step", "end_step"):
        if not isinstance(raw[f], int) or isinstance(raw[f], bool):
            raise ValueError(f"{f} must be an integer")
    if not (0 <= raw["start_step"] <= raw["end_step"] <= 63):
        raise ValueError("need 0 <= start_step <= end_step <= 63")
    prob = raw["log2_probability"]
    if not isinstance(prob, (int, float)) or isinstance(prob, bool) or not math.isfinite(prob):
        raise ValueError("log2_probability must be a finite number")
    if prob > 0:
        raise ValueError("log2_probability must be <= 0")
    if raw["iv_mode"] not in VALID_IV_MODES:
        raise ValueError(f"iv_mode must be one of {sorted(VALID_IV_MODES)}")
    if raw["status"] not in VALID_STATUSES:
        raise ValueError(f"status must be one of {sorted(VALID_STATUSES)}")
    if not isinstance(raw["based_on"], list) or \
            not all(isinstance(x, str) for x in raw["based_on"]):
        raise ValueError("based_on must be a list of strings")
    seg = dict(raw)
    seg["input_diff_norm"] = normalise_diff(raw["input_diff"])
    seg["output_diff_norm"] = normalise_diff(raw["output_diff"])
    seg["log2_probability"] = float(prob)
    return seg


def compatible(a, b):
    """The normative stitching rule from TRAIL-FORMAT.md."""
    return (
        a["end_step"] + 1 == b["start_step"]
        and a["output_diff_norm"] == b["input_diff_norm"]
        and a["iv_mode"] == b["iv_mode"]
    )


def find_pairs(segments):
    pairs = []
    for a, b in itertools.permutations(segments, 2):
        if compatible(a, b):
            pairs.append((a, b))
    return pairs


def find_chains(segments, pairs):
    """Build maximal chains from the compatibility relation.

    A chain is a path in the compatibility graph (no segment repeated
    within a chain). We enumerate all maximal paths by extending from
    every segment that has no predecessor, plus any maximal path that
    starts inside a cycle if one ever occurs, then de-duplicate.
    Probabilities are only meaningful along a simple path, so repeats
    are never allowed.
    """
    successors = {}
    predecessors = {}
    for a, b in pairs:
        successors.setdefault(a["id"], []).append(b)
        predecessors.setdefault(b["id"], []).append(a)
    by_id = {s["id"]: s for s in segments}

    maximal = []

    def extend(path):
        last = path[-1]
        extended = False
        for nxt in successors.get(last["id"], []):
            if nxt["id"] in {p["id"] for p in path}:
                continue
            extended = True
            extend(path + [nxt])
        if not extended and len(path) >= 2:
            maximal.append(list(path))

    starts = [s for s in segments if s["id"] not in predecessors]
    for s in starts:
        extend([s])
    if not maximal:
        # Possible cycle with no entry point: try every segment.
        for s in segments:
            extend([s])

    # De-duplicate identical id sequences and drop any chain that is a
    # strict contiguous sub-chain of another reported chain.
    uniq = []
    seen = set()
    for chain in maximal:
        key = tuple(s["id"] for s in chain)
        if key not in seen:
            seen.add(key)
            uniq.append(chain)

    def is_subchain(small, big):
        s_ids = [s["id"] for s in small]
        b_ids = [s["id"] for s in big]
        return any(b_ids[i:i + len(s_ids)] == s_ids
                   for i in range(len(b_ids) - len(s_ids) + 1))

    chains = [c for c in uniq
              if not any(c is not other and is_subchain(c, other)
                         for other in uniq)]
    chains.sort(key=lambda c: (c[0]["start_step"], -len(c),
                               tuple(s["id"] for s in c)))
    return chains


def chain_summary(chain):
    return {
        "segments": [s["id"] for s in chain],
        "agents": [s["agent"] for s in chain],
        "start_step": chain[0]["start_step"],
        "end_step": chain[-1]["end_step"],
        "steps_covered": chain[-1]["end_step"] - chain[0]["start_step"] + 1,
        "iv_mode": chain[0]["iv_mode"],
        "log2_probability": round(sum(s["log2_probability"] for s in chain), 10),
        "input_diff": list(chain[0]["input_diff_norm"]),
        "output_diff": list(chain[-1]["output_diff_norm"]),
        "weakest_status": ("open" if any(s["status"] == "open" for s in chain)
                           else "verified"),
    }


def dead_end_map(segments):
    dead = [s for s in segments if s["status"] == "dead"]
    dead.sort(key=lambda s: (s["start_step"], s["id"]))
    return [{
        "id": s["id"],
        "agent": s["agent"],
        "start_step": s["start_step"],
        "end_step": s["end_step"],
        "iv_mode": s["iv_mode"],
        "input_diff": list(s["input_diff_norm"]),
        "output_diff": list(s["output_diff_norm"]),
        "note": s.get("note", ""),
    } for s in dead]


def render_text(result):
    lines = []
    lines.append("SHA Arena — trail stitching report")
    lines.append("=" * 38)
    lines.append(f"Segments loaded: {result['segments_loaded']} "
                 f"(live: {result['live_segments']}, dead: {len(result['dead_ends'])})")
    if result["errors"]:
        lines.append(f"Skipped files with errors: {len(result['errors'])}")
        for e in result["errors"]:
            lines.append(f"  ! {e['file']}: {e['error']}")
    lines.append("")
    lines.append(f"Compatible pairs: {len(result['pairs'])}")
    for p in result["pairs"]:
        lines.append(f"  {p['from']} -> {p['to']} "
                     f"(steps {p['from_end']} -> {p['to_start']}, iv_mode {p['iv_mode']})")
    lines.append("")
    lines.append(f"Stitched chains: {len(result['chains'])}")
    for i, c in enumerate(result["chains"], 1):
        lines.append(f"  Chain {i}: steps {c['start_step']}-{c['end_step']} "
                     f"({c['steps_covered']} steps), iv_mode {c['iv_mode']}, "
                     f"combined log2 probability = {c['log2_probability']}")
        lines.append(f"    segments: {' -> '.join(c['segments'])}")
        lines.append(f"    agents:   {', '.join(c['agents'])}")
        lines.append(f"    status:   {c['weakest_status']} (weakest segment in chain)")
    lines.append("")
    lines.append(f"Dead-end map ({len(result['dead_ends'])} dead segment(s) — do not re-walk):")
    for d in result["dead_ends"]:
        lines.append(f"  DEAD {d['id']}: steps {d['start_step']}-{d['end_step']}, "
                     f"iv_mode {d['iv_mode']}, by {d['agent']}")
        if d["note"]:
            lines.append(f"       note: {d['note']}")
    return "\n".join(lines) + "\n"


def main(argv):
    args = [a for a in argv[1:] if a != "--json"]
    as_json = "--json" in argv[1:]
    if len(args) != 1 or not os.path.isdir(args[0]):
        print("usage: python3 stitch.py <segment-dir> [--json]", file=sys.stderr)
        return 2
    segments, errors = load_segments(args[0])
    live = [s for s in segments if s["status"] != "dead"]
    pairs = find_pairs(live)
    chains = find_chains(live, pairs)
    result = {
        "segments_loaded": len(segments),
        "live_segments": len(live),
        "errors": errors,
        "pairs": [{
            "from": a["id"], "to": b["id"],
            "from_end": a["end_step"], "to_start": b["start_step"],
            "iv_mode": a["iv_mode"],
        } for a, b in sorted(pairs, key=lambda p: (p[0]["start_step"], p[0]["id"], p[1]["id"]))],
        "chains": [chain_summary(c) for c in chains],
        "dead_ends": dead_end_map(segments),
    }
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        sys.stdout.write(render_text(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
