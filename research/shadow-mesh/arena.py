"""ECI Shadow pilot 01. Python 3.9+; JSON data only. No network or plugins."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent.parent
MISSION = "shadow-coverage-01"
BUDGET = 8
CEILING = 18  # For this pinned catalog only. See bound.py.
DATA = "conformance/vectors.json"
PIN = "1d9d084a5b6545d5067c3ed50ff2c2f46a7a9864a9d6c30a3006bd142308e250"
COMMIT = "be7d58e1b8cc3dd4c7cce37ff4fbe9895c9c5582"
LIMIT = "Public synthetic cases. Tag coverage alone cannot establish defect detection, independence or generalization."


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


def source_hash(path):
    return digest(path.read_bytes().replace(b"\r\n", b"\n"))


def unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("Duplicate JSON field")
    return obj


def read_packet(path):
    with open(path, "rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Maximum packet size is 64 KiB")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)


def labels(case):
    expected = case["expected"]
    tags = {"verdict/" + expected["verdict"]}
    if expected["reason"]:
        return tags | {"reason/" + expected["reason"]}
    value = case["input"]
    if isinstance(value, dict):
        tags.add("object")
        if "=" in value["claim"]:
            tags.add("embedded-equation")
        value = value["claim"]
    for tag, pattern in [
        ("persian", "[۰-۹]"), ("arabic-indic", "[٠-٩]"),
        ("decimal", "[.٫]"), ("multiply", "[*×]"), ("divide", "[/÷]"),
        ("minus", "[-−]"), ("plus", "[+]"), ("parentheses", "[(]"),
        ("nested", r"\(\s*\("), ("large-literal", "[0-9]{15}"),
    ]:
        if re.search(pattern, value):
            tags.add(tag)
    return tags


def catalog():
    if source_hash(REPO / DATA) != PIN:
        raise ValueError("Suite digest mismatch")
    cases = json.loads((REPO / DATA).read_text(encoding="utf-8"))["cases"]
    return {case["id"]: labels(case) for case in cases}


def coverage(ids, table):
    return set().union(*(table[key] for key in ids))


def choices(table):
    ids = list(table)
    groups = {}
    for key, tags in table.items():
        verdict = next(t for t in tags if t.startswith("verdict/"))
        groups.setdefault(verdict, []).append(key)
    edges = [i for group in groups.values() for i in (group[0], group[-1])]
    # Offset 1 is the only one of six that covers every verdict on this suite.
    stride = ids[1::6]
    if any(not set(groups) <= coverage(selected, table) for selected in (edges, stride)):
        raise ValueError("Invalid baseline")
    selected = []
    while len(selected) < BUDGET:
        seen = coverage(selected, table)
        remaining = [key for key in ids if key not in selected]
        missing = set(groups) - seen
        if BUDGET - len(selected) == len(missing):
            remaining = [key for key in remaining if table[key] & missing]
        selected.append(max(remaining, key=lambda key: len(table[key] - seen)))
    return {"stride": stride, "edges": edges, "greedy": selected}


def manifest(table):
    return {"mission": MISSION, "source_commit": COMMIT, "dataset_sha256": PIN,
            "scorer_sha256": source_hash(ROOT / "arena.py"), "budget": BUDGET,
            "metric": "unique tag count", "required": "all four verdicts",
            "extension": {"minimum": CEILING, "include": ["persian", "arabic-indic", "divide"]},
            "local_only": True, "order": list(table), "tags": {k: sorted(v) for k, v in table.items()},
            "examples": choices(table)}


def submit(alias, selected):
    return {"mission": MISSION, "alias": alias, "ids": selected}


def score(entry, table):
    if not isinstance(entry, dict) or set(entry) != {"mission", "alias", "ids"}:
        raise ValueError("Expected mission, alias and ids only")
    alias = entry["alias"]
    if entry["mission"] != MISSION or not isinstance(alias, str) or not re.fullmatch(r"[a-z][a-z0-9-]{1,39}", alias):
        raise ValueError("Invalid mission or public alias")
    ids = entry["ids"]
    if not isinstance(ids, list) or len(ids) != BUDGET or not all(isinstance(k, str) and k in table for k in ids) or len(set(ids)) != BUDGET:
        raise ValueError("Choose exactly eight different catalog IDs")
    ids = sorted(ids)
    covered = coverage(ids, table)
    total = coverage(table, table)
    missed = sorted(total - covered)
    eligible = not any(t.startswith("verdict/") for t in missed)
    base = {k: len(coverage(v, table)) for k, v in choices(table).items() if k != "greedy"}
    delta = len(covered) - max(base.values())
    packet = {
        "entry": submit(alias, ids), "suite_sha256": PIN,
        "scorer_sha256": source_hash(ROOT / "arena.py"),
        "selection_sha256": digest(encode([MISSION, PIN, ids])),
        "tags": sorted(covered), "possible": len(total), "covered": len(covered),
        "baselines": base, "delta": delta, "eligible": eligible,
        "beats_baselines": eligible and delta > 0,
        "extension_met": eligible and len(covered) >= CEILING and {"persian", "arabic-indic", "divide"} <= covered,
        "gaps": [{"tag": t, "witness": next(k for k in table if t in table[k])} for t in missed],
        "next_challenge": {"minimum_tags": min(CEILING, max(len(covered) if eligible else 0, *base.values()) + 1),
                           "budget": BUDGET, "require_all_verdicts": True,
                           "target": "find a distinct selection covering Persian, Arabic-Indic and division, or refute the bound"
                           if eligible and len(covered) >= CEILING else "improve coverage"},
        "cost": {"selected_cases": BUDGET, "measured_compute": None},
        "review": "not_started", "signature": None, "poic": None,
        "limitations": LIMIT,
    }
    return {"packet": packet, "sha256": digest(encode(packet))}


def replay(receipt, table):
    regenerated = score(receipt["packet"]["entry"], table)
    if encode(regenerated) != encode(receipt):
        raise ValueError("Receipt does not match local recomputation")
    return regenerated


def experiment(receipt):
    p = receipt["packet"]
    report = {
        "schema_version": "eci-research-experiment-v1", "id": MISSION,
        "title": "Select eight ECI cases for a quick review",
        "status": "completed", "authors": [{"handle": p["entry"]["alias"], "role": "local example"}],
        "research_question": "Can eight cases cover more tags than both fixed baselines?",
        "hypothesis": "Greedy selection covers more tags and includes all four verdicts.",
        "method": "Run python arena.py example. Maximize marginal tag gain with source order ties and reserve one slot per missing verdict.",
        "baseline": "Best of stride and first/last per verdict; frozen catalog v1",
        "dataset": {"id": "eci-arithmetic-v3-48", "visibility": "synthetic", "sha256": PIN, "source": DATA},
        "seed": 0, "metrics": [{"name": "covered", "unit": "tags", "direction": "higher-is-better", "primary": True}],
        "acceptance_rule": "Cover all verdicts and exceed the stronger baseline by at least one tag.",
        "result": {"artifact_sha256": digest(pretty(receipt)), "metrics": {"covered": p["covered"], "delta": p["delta"]},
                   "notes": "Local exploratory run. No preregistration or independent review."},
        "independent_review": {"status": "not_started", "reviewer": None, "receipt_sha256": None},
        "limitations": [LIMIT],
    }
    sys.path.insert(0, str(REPO / "research"))
    from validate_experiment import validate
    errors = validate(report)
    if errors:
        raise ValueError(str(errors))
    return report


def pretty(obj):
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for cmd in ("mission", "example", "experiment", "score", "replay", "rank"):
        part = sub.add_parser(cmd)
        if cmd in ("score", "replay", "rank"):
            part.add_argument("files", nargs="+" if cmd == "rank" else 1)
        part.add_argument("-o", type=Path)
    args = parser.parse_args()
    table = catalog()
    if args.action == "mission":
        result = manifest(table)
    elif args.action in ("example", "experiment"):
        result = score(submit("local-greedy", choices(table)["greedy"]), table)
        if args.action == "experiment":
            result = experiment(result)
    elif args.action == "score":
        result = score(read_packet(args.files[0]), table)
    elif args.action == "replay":
        result = replay(read_packet(args.files[0]), table)
    else:
        rows = {}
        for path in args.files:
            p = replay(read_packet(path), table)["packet"]
            if p["eligible"]:
                rows.setdefault(p["selection_sha256"], {k: p[k] for k in ("selection_sha256", "covered", "delta", "extension_met")})
        result = {"scope": "local, unique eligible selections only", "rows":
                  sorted(rows.values(), key=lambda row: (-row["covered"], row["selection_sha256"]))}
    if args.o:
        with args.o.open("xb") as target:
            target.write(pretty(result))
    else:
        sys.stdout.buffer.write(pretty(result))


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, RecursionError) as err:
        sys.exit("Rejected: " + type(err).__name__ + (": " + str(err) if type(err) == ValueError else ""))
