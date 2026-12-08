"""Run: python3 -m unittest scripts/fidelity/test_score.py  (from the repo root)."""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import score


class T(unittest.TestCase):
    def test_sigterm_stops_even_when_sigint_was_ignored(self):
        # As in a job started with & from a script: SIGINT ignored before score.py starts.
        import subprocess, signal, time
        code = ("import signal, sys, time; sys.path.insert(0, %r); import score; "
                "score.stop_on_signals(); print('ready', flush=True)\n"
                "try:\n    time.sleep(30)\nexcept KeyboardInterrupt:\n    print('stopped', flush=True)") % str(Path(__file__).parent)
        p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True,
                             preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN))
        self.assertEqual(p.stdout.readline().strip(), "ready")
        p.send_signal(signal.SIGTERM)
        out, _ = p.communicate(timeout=10)
        self.assertIn("stopped", out)

    def test_sample_spreads_over_services(self):
        cs = [Path(f"wire/{s}/{i}.json") for s in "abc" for i in range(10)] + [Path("wire/d/0.json")]
        got = score.sample(cs, 5)
        self.assertEqual(len(got), 5)
        self.assertEqual({c.parts[1] for c in got}, set("abcd"))  # one each first, then a repeat

    def test_row_picks_first_failing_task_step(self):
        rep = {"fixture": {"service": "sqs", "fixture_id": "x", "kind": "failed", "steps": [
            {"passed": False, "phase": "setup", "index": 1},
            {"passed": True, "phase": "task", "index": 2},
            {"passed": False, "phase": "task", "index": 3, "operation": "Op", "diverged": ["status", "code"],
             "expected_status": 400, "status": 200,
             "diff_details": [{"path": "$.__type", "expected": "E", "actual": None, "reason": "missing"}]}]}}
        r = score.row(rep)
        self.assertEqual((r["failed_step"], r["mismatch"], r["expected_code"], r["actual_status"]), (3, "status|code", "E", 200))

    def test_row_of_pass_is_blank(self):
        r = score.row({"fixture": {"kind": "passed", "service": "s", "fixture_id": "y", "steps": []}})
        self.assertEqual((r["result"], r["failed_step"]), ("passed", ""))

    def test_order_deep_first_real_time_last(self):
        depth = {"a": "in pogi (Deep)", "b": "in pogi (Core)", "c": "not in pogi"}
        cs = [Path(f"behavioral/{s}/check_{i}.py") for s in ("c", "b", "a", "a__b", "zz") for i in range(2)]
        score.REALTIME.clear()
        score.REALTIME.add(Path("behavioral/a/check_0.py"))
        got = [c.parts[1] for c in score.order(cs, depth)]
        self.assertEqual(got, ["a", "a__b", "a__b", "b", "b", "c", "c", "zz", "zz", "a"])  # unmapped "zz" after "c"
        # a sample keeps real-time checks in proportion: 1 of 10 checks, so 6 * 0.1 rounds to 1 picked
        self.assertEqual(sum(c in score.REALTIME for c in score.sample(cs, 6)), 1)
        score.REALTIME.clear()

    def test_behavioral_row_keeps_the_assertion(self):
        rep = {"check": {"service": "sqs", "check_id": "sqs.x", "kind": "failed", "detail": "Traceback\nAssertionError: boom",
                         "site": {"exception": "AssertionError", "source": "assert x"}}}
        r = score.row(rep)
        self.assertEqual((r["result"], r["assertion"], r["mismatch"]), ("failed", "AssertionError: boom", "AssertionError"))
        self.assertEqual(score.kind_of(rep), "failed")
        self.assertEqual(score.row({"check": {"kind": "passed"}})["assertion"], "")
        multi = {"check": {"kind": "failed", "detail": "File \"x\", line 1\n  assert y\nAssertionError: first\nsecond line"}}
        self.assertEqual(score.row(multi)["assertion"], "AssertionError: first second line")

    def test_shards_cover_every_service_once_and_spread_heavy_ones(self):
        cs = [Path(f"wire/{s}/{i}.json") for s, k in [("lambda", 50), ("ec2", 40), ("rds", 30), ("sqs", 100), ("s3", 90), ("a__b", 5)] for i in range(k)]
        sh = score.shard_services(cs, 3)
        self.assertEqual(sorted(x for s in sh for x in s), sorted({c.parts[1] for c in cs}))  # each service in one shard
        self.assertEqual([len(s & {"lambda", "ec2", "rds"}) for s in sh], [1, 1, 1])  # heavy ones spread
        self.assertEqual(score.shard_services(cs, 3), sh)  # same answer every time
        with self.assertRaises(SystemExit):
            score.parse_shard("4/3")
        self.assertEqual(score.parse_shard("2/3"), (2, 3))


if __name__ == "__main__":
    unittest.main()
