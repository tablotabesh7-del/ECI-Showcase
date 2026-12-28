"""Independent implementation of the checkpoint wire format. Optional Python cryptography."""
import argparse
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import arena
import replay


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read(path):
    with open(path, "rb") as file:
        data = file.read(262145)
    require(len(data) <= 262144, "input over 256 KiB")
    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=arena.unique)


def signed(kind, envelope, key):
    body = envelope["payload"]
    raw = base64.b64decode(envelope["signature"], validate=True)
    require(base64.b64encode(raw).decode() == envelope["signature"], "noncanonical signature")
    key.verify(raw, ("ECI-OMEGA/1/" + kind + "\n").encode() + arena.encode(body))
    return body


def merkle(rows):
    def hash_bytes(value):
        return hashlib.sha256(value).digest()
    nodes = [hash_bytes(b"\x00" + arena.encode(row)) for row in rows]
    while len(nodes) > 1:
        pairs = [hash_bytes(b"\x01" + a + b) for a, b in zip(nodes[::2], nodes[1::2])]
        nodes = pairs + (nodes[-1:] if len(nodes) % 2 else [])
    return nodes[0].hex()


def audit(bundle, pem, revoked):
    key = serialization.load_pem_public_key(pem)
    require(isinstance(key, Ed25519PublicKey), "expected Ed25519")
    issuer = arena.digest(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    cp = signed("checkpoint", bundle["checkpoint"], key)
    rows = bundle["rows"]
    require(isinstance(rows, list) and 1 <= len(rows) <= 100, "bad size")
    table = arena.catalog()
    manifest = arena.manifest(table)
    manifest_path = arena.ROOT / "mission.json"
    require(arena.encode(read(manifest_path)) == arena.encode(manifest), "catalog drift")
    reference = arena.ROOT / "reference.json"
    require(arena.encode(read(reference)) == arena.encode(replay.reference()), "reference replay mismatch")
    seen = set()
    for row in rows:
        result = arena.score(row["entry"], table)["packet"]
        expected = {k: result[k] for k in ("entry", "selection_sha256", "covered", "eligible", "delta", "extension_met")}
        expected["baselines"] = [result["baselines"][k] for k in ("edges", "stride")]
        expected["missing"] = [gap["tag"] for gap in result["gaps"]]
        require(arena.encode(row) == arena.encode(expected), "wrong row")
        require(row["selection_sha256"] not in seen, "duplicate selection")
        seen.add(row["selection_sha256"])
    expected = dict(version=1, mission=arena.MISSION, showcase="https://github.com/Arash-Mansourpour/ECI-Showcase",
                    founder="Arash Mansourpour", issuer=issuer, source_commit=arena.COMMIT,
                    capability=dict(protocol="AM-MEP/0.1", budget=8, input="catalog ids", network=False,
                                    permissions=[], replay="python arena.py replay <receipt>"),
                    manifest=arena.source_hash(manifest_path), reference_sha256=arena.source_hash(reference),
                    suite=arena.PIN, count=len(rows),
                    merkle_root=merkle(rows), scope="synthetic local coverage only", independent=False,
                    sealed_evaluation=False, credit=None, promotion=False)
    require(arena.encode(cp) == arena.encode(expected), "checkpoint mismatch")
    checkpoint_id = arena.digest(arena.encode(cp))
    for envelope in revoked:
        rev = signed("revoke", envelope, key)
        require(rev["issuer"] == issuer and re.fullmatch("[a-f0-9]{64}", rev["id"]), "bad revocation")
        require(rev["id"] != checkpoint_id, "revoked checkpoint")
    return dict(id=checkpoint_id, issuer=issuer, merkle_root=cp["merkle_root"], reproduced=len(rows),
                supplied_revocations=len(revoked), identity_verified=False, independent=False, promotion=False)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("bundle", type=Path)
    cli.add_argument("public_key", type=Path)
    cli.add_argument("revocations", nargs="*", type=Path)
    args = cli.parse_args()
    try:
        result = audit(read(args.bundle), args.public_key.read_bytes(), [read(p) for p in args.revocations])
        print(json.dumps(result, indent=2))
    except (InvalidSignature, ValueError, KeyError, TypeError, RecursionError, OSError) as exc:
        sys.exit("Rejected: " + type(exc).__name__)
