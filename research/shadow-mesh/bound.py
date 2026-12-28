"""Exact finite coverage frontier for this fixed catalog; no external solver."""
from arena import catalog, score, submit, BUDGET, pretty
import sys

table = catalog()
# Collapse selections with identical covered tags and the same number of slots.
# We process each parsed ID only once, in descending budget order.
dp = [{frozenset(): []}] + [{} for _ in range(BUDGET)]
reasons = {}
for key, tags in table.items():
    reason = next((t for t in tags if t.startswith("reason/")), None)
    if reason:
        reasons.setdefault(reason, key)
        continue
    for size in range(BUDGET - 2, 0, -1):
        for seen, ids in dp[size-1].items():
            dp[size].setdefault(seen.union(tags), ids + [key])

# Each remaining case supplies one reason and a verdict; two verdicts are
# required. Pick distinct reasons covering invalid and refused first.
ids = list(reasons.values())
first = [next(i for i in ids if verdict in table[i])
         for verdict in ("verdict/invalid_claim", "verdict/sensitive_refused")]
fill = first + [i for i in ids if i not in first]
frontier = {}
best = None
for size in range(2, BUDGET - 1):
    for tags, chosen in dp[size].items():
        if not {"verdict/verified_true", "verdict/verified_false"} <= tags:
            continue
        count = len(tags) + 2 + BUDGET - size
        frontier[size] = max(frontier.get(size, 0), count)
        priority = (count, len(tags & {"persian", "arabic-indic"}), -size)
        if best is None or priority > best[0]:
            best = (priority, chosen + fill[:BUDGET-size])
entry = submit("local-frontier", best[1])
sys.stdout.buffer.write(pretty({"max_by_parsed_count": frontier, "maximum": best[0][0],
                                "selection": entry, "coverage": score(entry, table)["packet"]["tags"]}))
