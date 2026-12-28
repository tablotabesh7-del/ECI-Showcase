"""Cross-language checks with disposable identities and a fictional curator."""
import copy
import subprocess
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

import activity
import arena
import audit


def identity():
    key = Ed25519PrivateKey.generate()
    return (key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


class Proof(unittest.TestCase):
    def test_pilot(self):
        bundle = audit.read(arena.ROOT / "pilot.json")
        key = (arena.ROOT / "pilot.pub").read_bytes()
        result = audit.audit(bundle, key, [])
        self.assertEqual(result["reproduced"], 4)
        self.assertFalse(result["independent"])
        with self.assertRaises(InvalidSignature):
            audit.audit(bundle, identity()[0], [])
        bundle["rows"][0]["covered"] -= 1
        with self.assertRaises(ValueError):
            audit.audit(bundle, key, [])

    def test_curator_and_revocation(self):
        issuer, private = identity()
        reviewer, review_key = identity()
        with tempfile.TemporaryDirectory() as tmp:
            pub, checkpoint, review, revoke = [Path(tmp)/name for name in ("issuer.pub", "proof", "review", "revoked")]
            pub.write_bytes(issuer)

            def cli(key, *args):
                subprocess.run(["node", "omega.mjs", *args], input=key, cwd=arena.ROOT, check=True)

            cli(private, "issue", checkpoint, "example.json", "variant.json")
            cli(review_key, "review", checkpoint, pub, review)
            cli(private, "revoke", checkpoint, revoke)
            bundle, signed_review, withdrawal = map(audit.read, (checkpoint, review, revoke))
        ledger = audit.read(arena.ROOT / "ledger.empty.json")
        ledger["keys"] = {issuer.decode(): "source", reviewer.decode(): "external"}
        row = dict(period=1, external_opt_in=False, independence_checked=True, bundle=bundle, review=signed_review)
        ledger["records"].append(row)
        self.assertEqual(activity.summary(ledger, 1)["active"], 0)
        row["external_opt_in"] = True
        ledger["records"].append(copy.deepcopy(row))
        self.assertEqual(activity.summary(ledger, 1)["reviewed_selections"], 2)
        self.assertEqual(activity.summary(ledger, 1)["active"], 1)
        ledger["keys"][reviewer.decode()] = "source"
        with self.assertRaises(ValueError):
            activity.summary(ledger, 1)
        ledger["keys"][reviewer.decode()] = "external"
        ledger["revocations"].append(withdrawal)
        ledger["records"].append({**row, "period": 2})
        self.assertEqual(activity.summary(ledger, 1)["withdrawn_records"], 2)
        self.assertEqual(activity.summary(ledger, 1)["active"], 0)
        with self.assertRaises(ValueError):
            audit.audit(bundle, issuer, [withdrawal])

    def test_first_seen_and_return(self):
        self.assertIsNone(activity.count([], 1)["r_eci"])
        data = [(0,"old","a"), (1,"repeat","b"), (1,"gone","c"), (2,"old","c"),
                (2,"repeat","d"), (2,"new","b"), (2,"gone","c"), (3,"future","x")]
        report = activity.count(data, 2)
        self.assertEqual(report["r_eci"], 0.5)
        self.assertEqual(report["island_retention"], 0.5)
        self.assertEqual(report["returning_after_gap"], 1)
        self.assertEqual(report["active"], 3)


if __name__ == "__main__":
    unittest.main()
