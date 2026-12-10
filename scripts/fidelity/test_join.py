"""Run: python3 -m unittest scripts/fidelity/test_join.py  (from the repo root)."""
import csv, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import join


class T(unittest.TestCase):
    def test_join_counts_passes_per_service(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            for shard, kind, rows in [("1", "wire", [("sqs", "passed"), ("sqs", "failed")]), ("2", "behavioral", [("sqs__sns", "passed")])]:
                d = t / "in" / shard / kind
                d.mkdir(parents=True)
                with open(d / "results.csv", "w", newline="") as fh:
                    w = csv.writer(fh)
                    w.writerow(["service", "check", "result"])
                    w.writerows((s, "c", r) for s, r in rows)
            n, table = join.join(t / "in", t / "out")
            self.assertEqual(n, 3)
            self.assertEqual([(x["service"], x["kind"], x["checks"], x["passed"]) for x in table], [("sqs", "behavioral", 1, 1), ("sqs", "wire", 2, 1)])
            self.assertEqual(len(list(csv.DictReader(open(t / "out/results.csv")))), 3)
            self.assertEqual(join.join(t / "none", t / "out2")[0], 0)  # no input: zero rows, the caller fails


    def test_join_reads_one_shard_without_its_folder(self):
        # With one shard, download-artifact puts wire/ and behavioral/ straight into the folder.
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            d = t / "in" / "wire"
            d.mkdir(parents=True)
            with open(d / "results.csv", "w", newline="") as fh:
                csv.writer(fh).writerows([["service", "check", "result"], ["logs", "c", "passed"]])
            self.assertEqual(join.join(t / "in", t / "out")[0], 1)


if __name__ == "__main__":
    unittest.main()
