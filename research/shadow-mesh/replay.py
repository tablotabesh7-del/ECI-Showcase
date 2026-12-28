"""Generate the AM-MEP reference using the existing Shadow coverage inputs."""
import json
import hashlib
import sys
from pathlib import Path
from arena import ROOT, catalog, coverage, score, submit, pretty, read_packet

TOPICS = ["persian", "arabic-indic", "divide", "reason/empty", "reason/personal_email", "reason/overflow"]
ROUNDS = 6


def evolve(parent, table, required=(), name="multilingual"):
    checked = 0
    for pos in range(len(parent)):
        for new in sorted(set(table) - set(parent)):
            checked += 1
            candidate = parent.copy()
            candidate[pos] = new
            seen = coverage(candidate, table)
            if (len(seen) >= 18 and all(k in seen for k in TOPICS[:3]) and set(required) <= seen
                    and sum(k.startswith("verdict/") for k in seen) == 4):
                return {"parent": name, "ids": candidate, "considered": checked, "covered": len(seen)}
    raise ValueError("No matching neighbor")


def run(methods, initial):
    events, links = [], []
    prev = initial
    for topic in TOPICS:
        weights = dict.fromkeys(methods, 500)
        names = list(methods)
        for turn in range(ROUNDS):
            choice = max(weights, key=weights.get)
            before = weights[choice]
            for k, tags in methods.items():
                weights[k] = (3 * weights[k] + 1000 * (topic in tags)) // 4
            event = dict(previous=prev, topic=topic, round=turn, route=choice, before=before,
                         after=weights[choice], hit=topic in methods[choice],
                         fixed=topic in methods[names[0]], cycle=topic in methods[names[turn % len(names)]])
            events.append(event)
            prev = hashlib.sha256(json.dumps(event, separators=(",", ":")).encode()).hexdigest()
        for name, tags in methods.items():
            hits = ROUNDS * int(topic in tags)
            links.append(dict(topic=topic, route=name, weight=weights[name], seen=ROUNDS, hits=hits, misses=ROUNDS-hits))
    return dict(decisions=len(events), events=events, edges=links, events_sha256=prev,
                fixed_hits=sum(e["fixed"] for e in events), cycle_hits=sum(e["cycle"] for e in events),
                feedback_lookups=len(events)*len(methods), adaptive_hits=sum(e["hit"] for e in events))


def selected_only(methods):
    trace = []
    hits = 0
    names = list(methods)
    for topic in TOPICS:
        weights = dict.fromkeys(names, 500)
        for _ in range(ROUNDS):
            choice = max(weights, key=weights.get)
            hit = topic in methods[choice]
            weights[choice] = (3 * weights[choice] + 1000 * hit) // 4
            trace.append(names.index(choice))
            hits += hit
    return dict(hits=hits, lookups=len(trace), route_indices=trace)


def reference():
    table = catalog()
    raw = (ROOT / "mission.json").read_bytes().replace(b"\r\n", b"\n")
    root = hashlib.sha256(raw).hexdigest()
    examples = json.loads(raw)["examples"]
    parent = read_packet(ROOT / "entry.json")["ids"]
    proposal = evolve(parent, table)
    methods = {k: coverage(examples[k], table) for k in ["greedy", "edges", "stride"]}
    methods["multilingual"] = coverage(parent, table)
    methods["one-swap"] = coverage(proposal["ids"], table)
    report = run(methods, root)
    report["best_static_hindsight_hits"] = max(ROUNDS * sum(t in s for t in TOPICS) for s in methods.values())
    report["unreachable"] = [t for t in TOPICS if not any(t in s for s in methods.values())]
    report["portfolio_ceiling"] = ROUNDS * (len(TOPICS) - len(report["unreachable"]))
    repair = evolve(proposal["ids"], table, report["unreachable"], "one-swap")
    repaired = methods.copy()
    repaired["one-swap"] = coverage(repair["ids"], table)
    rerun = run(repaired, root)
    repair.update(lost=sorted(methods["one-swap"] - repaired["one-swap"]),
                  selected_only=selected_only(repaired), adaptive_hits=rerun["adaptive_hits"],
                  feedback_lookups=rerun["feedback_lookups"], post_hoc=True, promotion=False)
    report["replacement"] = repair
    ablations = []
    for key in methods:
        reduced = run({k: v for k, v in methods.items() if k != key}, root)["adaptive_hits"]
        ablations.append(dict(without=key, hits=reduced, delta=report["adaptive_hits"]-reduced))
    report.update(protocol="AM-MEP/0.1", mission="shadow-coverage-01", mode="offline-shadow",
                  selected_only=selected_only(methods),
                  manifest_sha256=root, proposal=proposal, ablations=ablations, external_nodes=0,
                  promotion=False, independent_evidence=False, fitness=None, poic=None)
    return report


if __name__ == "__main__":
    report = reference()
    if sys.argv[1:] == ["--proposal"]:
        report = score(submit("local-one-swap", report["proposal"]["ids"]), catalog())
    elif sys.argv[1:] == ["--repair"]:
        report = score(submit("local-repair", report["replacement"]["ids"]), catalog())
    elif len(sys.argv) == 2:
        rust = read_packet(Path(sys.argv[1]))
        if pretty(rust) != pretty(report):
            raise SystemExit("Mismatch: " + ", ".join(sorted(k for k in set(rust) | set(report) if pretty(rust.get(k)) != pretty(report.get(k)))))
        report = {"equal": True, "events_sha256": report["events_sha256"], "scope": "fixed scenario only"}
    elif len(sys.argv) != 1:
        raise SystemExit("use replay.py [--proposal | --repair | rust-report.json]")
    sys.stdout.buffer.write(pretty(report))
