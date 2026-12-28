"""Aggregate a curator's local opt-in review ledger. No identity discovery or network."""
import argparse
import json
import re
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import arena
from audit import audit, read, require, signed


def count(events, period):
    # First acceptance of each selection + reviewer island counts once.
    # An island is new only on its first appearance in the supplied history.
    require(type(period) is int and period > 0, "compare two completed periods")
    active = {period-1: set(), period: set()}
    seen = set()
    prior = set()
    reproductions = 0
    for slot, island, selection in sorted(events):
        if slot > period or (selection, island) in seen:
            continue
        seen.add((selection, island))
        if slot < period:
            prior.add(island)
        if slot in active:
            active[slot].add(island)
        if slot == period:
            reproductions += 1
    prev, now = active[period-1], active[period]
    new, retained = now - prior, prev & now
    return dict(period=period, previous_active=len(prev), active=len(now), new=len(new),
                retained=len(retained), returning_after_gap=len((now & prior) - prev),
                r_eci=len(new)/len(prev) if prev else None,
                island_retention=len(retained)/len(prev) if prev else None,
                reviewed_selections=reproductions)


def summary(ledger, period):
    # Trust is assigned by the operator. Public keys by themselves are not people.
    require(ledger["period_days"] == 30 and ledger["epoch"] == "2026-01-01T00:00:00Z", "wrong calendar")
    records, keys = ledger["records"], ledger["keys"]
    require(isinstance(records, list) and isinstance(keys, dict), "bad ledger")
    trusted = {}
    for pem, island in keys.items():
        key = serialization.load_pem_public_key(pem.encode("ascii"))
        require(isinstance(key, Ed25519PublicKey) and re.fullmatch("[a-z][a-z0-9-]{1,39}", island), "bad key")
        fingerprint = arena.digest(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        require(fingerprint not in trusted, "duplicate key")
        trusted[fingerprint] = (key, pem.encode("ascii"), island)
    revocations = {}
    for rev in ledger["revocations"]:
        issuer = rev["payload"]["issuer"]
        signed("revoke", rev, trusted[issuer][0])
        revocations.setdefault(issuer, []).append(rev)
    events = []
    withdrawn = 0
    for record in records:
        if record["external_opt_in"] is not True or record["independence_checked"] is not True:
            continue
        slot = record["period"]
        require(type(slot) is int and slot >= 0, "bad period")
        if slot > period:
            continue
        bundle, review = record["bundle"], record["review"]
        issuer = bundle["checkpoint"]["payload"]["issuer"]
        reviewer = review["payload"]["reviewer"]
        island = trusted[reviewer][2]
        require(island != trusted[issuer][2], "same island")
        verified = audit(bundle, trusted[issuer][1], [])
        body = signed("review", review, trusted[reviewer][0])
        require(body == dict(id=verified["id"], reviewer=reviewer, scope="manifest replay only"), "wrong review")
        if any(rev["payload"]["id"] == verified["id"] for rev in revocations.get(issuer, [])):
            withdrawn += 1
            continue
        for row in bundle["rows"]:
            if row["eligible"]:
                events.append((slot, island, row["selection_sha256"]))
    return dict(**count(events, period), withdrawn_records=withdrawn,
                scope="curator-supplied calendar, keys, consent and independence. Manifest replays only.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("ledger", type=Path)
    cli.add_argument("period", type=int)
    args = cli.parse_args()
    try:
        print(json.dumps(summary(read(args.ledger), args.period), indent=2))
    except (InvalidSignature, ValueError, KeyError, TypeError, RecursionError, OSError, AttributeError) as exc:
        sys.exit("Rejected: " + type(exc).__name__)
