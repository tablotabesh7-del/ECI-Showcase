import json
import subprocess
import sys
import unittest

import arena
import replay

ROOT = arena.ROOT


def load(name):
    return arena.read_packet(ROOT / (name + ".json"))


class Pilot(unittest.TestCase):
    def setUp(self):
        self.table = arena.catalog()

    def test_pinned_challenge_and_ui(self):
        manifest = arena.manifest(self.table)
        self.assertEqual(manifest, load("mission"))
        html = (ROOT / "arena.html").read_text(encoding="utf-8")
        ui = json.loads(html.split('<script id="data" type="application/json">')[1].split('</script>')[0])
        self.assertEqual(ui["examples"].pop("multi"), load("entry")["ids"])
        self.assertEqual(ui, manifest)
        self.assertEqual(len(arena.coverage(self.table, self.table)), 28)
        for offset in range(6):
            entry = arena.submit("stride-offset", list(self.table)[offset::6])
            self.assertEqual(arena.score(entry, self.table)["packet"]["eligible"], offset == 1)

    def test_frontier(self):
        result = subprocess.check_output([sys.executable, "-B", str(ROOT / "bound.py")])
        self.assertEqual(json.loads(result), load("frontier"))
        self.assertEqual(load("frontier")["maximum"], arena.CEILING)

    def test_receipts_and_experiment(self):
        for name in ("example", "multilingual", "variant", "repair"):
            p = arena.replay(load(name), self.table)["packet"]
            self.assertTrue(p["eligible"])
            self.assertEqual(p["extension_met"], name in ("variant", "repair"))
            self.assertEqual(p["covered"], 18)
            self.assertEqual(p["baselines"], {"edges": 11, "stride": 15})
        self.assertEqual(arena.experiment(load("example")), load("experiment"))
        self.assertEqual(arena.source_hash(ROOT / "example.json"), load("experiment")["result"]["artifact_sha256"])

    def test_bad_inputs(self):
        for patch in ({"alias": "a@b.c"}, {"ids": ["unknown"]*8}, {"ids": load("entry")["ids"][:-1]},
                      {"ids": [load("entry")["ids"][0]]*8}, {"mission": "other"}, {"extra": True}):
            with self.assertRaises(ValueError):
                arena.score({**load("entry"), **patch}, self.table)
        forged = load("example")
        forged["packet"]["covered"] += 1
        forged["sha256"] = arena.digest(arena.encode(forged["packet"]))
        with self.assertRaises(ValueError):
            arena.replay(forged, self.table)

    def test_trace_and_ablation(self):
        actual = replay.reference()
        self.assertEqual(actual, load("reference"))
        self.assertEqual(actual["adaptive_hits"], 27)
        self.assertEqual(actual["portfolio_ceiling"], 30)
        self.assertEqual(actual["best_static_hindsight_hits"], 18)
        self.assertEqual(actual["unreachable"], ["reason/overflow"])
        self.assertEqual(actual["selected_only"]["hits"], 24)
        self.assertEqual(actual["selected_only"]["lookups"], actual["decisions"])
        self.assertEqual(actual["feedback_lookups"], 180)
        self.assertEqual([x["delta"] for x in actual["ablations"]], [1, 5, 0, 0, 0])
        self.assertEqual(sorted(actual["proposal"]["ids"]), load("variant")["packet"]["entry"]["ids"])
        repair = actual["replacement"]
        self.assertEqual(sorted(repair["ids"]), load("repair")["packet"]["entry"]["ids"])
        self.assertEqual(repair["lost"], ["reason/missing_equals"])
        self.assertEqual(repair["selected_only"]["hits"], 26)
        self.assertEqual(repair["selected_only"]["lookups"], 36)
        self.assertEqual(repair["adaptive_hits"], 32)
        self.assertEqual(repair["feedback_lookups"], 180)
        self.assertFalse(repair["promotion"])


if __name__ == "__main__":
    unittest.main()
