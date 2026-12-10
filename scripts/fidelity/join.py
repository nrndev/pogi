#!/usr/bin/env python3
"""join.py RESULTS_DIR OUT_DIR: join the results.csv of every shard into one.

Reads RESULTS_DIR/*/wire/results.csv and RESULTS_DIR/*/behavioral/results.csv (one folder per shard, as the workflow
downloads them). With one shard, download-artifact puts its files straight into RESULTS_DIR, so
RESULTS_DIR/wire/results.csv and RESULTS_DIR/behavioral/results.csv are read too. Writes OUT_DIR/results.csv (a "kind" column first, then the shard's columns) and
OUT_DIR/by-service.csv (service, kind, checks, passed, pass_pct). With GITHUB_STEP_SUMMARY set, the per-service
table is added to the job summary too. Stdlib only.
"""
import csv
import os
import sys
from pathlib import Path

csv.field_size_limit(sys.maxsize)


def join(results, out):
    rows, cols = [], ["kind"]
    for kind in ("wire", "behavioral"):
        for f in sorted(Path(results).glob(f"{kind}/results.csv")) + sorted(Path(results).glob(f"*/{kind}/results.csv")):
            with open(f, newline="") as fh:
                rd = csv.DictReader(fh)
                cols += [c for c in rd.fieldnames or [] if c not in cols]
                rows += [{"kind": kind, **r} for r in rd]
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "results.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, cols)
        w.writeheader()
        w.writerows(rows)
    by = {}
    for r in rows:
        t = by.setdefault((r["service"].split("__")[0], r["kind"]), [0, 0])  # a cross-service a__b counts for a
        t[0] += 1
        t[1] += r["result"] == "passed"
    table = [{"service": s, "kind": k, "checks": t[0], "passed": t[1], "pass_pct": f"{100 * t[1] / t[0]:.1f}"}
             for (s, k), t in sorted(by.items())]
    with open(out / "by-service.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, ["service", "kind", "checks", "passed", "pass_pct"])
        w.writeheader()
        w.writerows(table)
    return len(rows), table


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: join.py RESULTS_DIR OUT_DIR")
    n, table = join(*sys.argv[1:])
    total, ok = sum(t["checks"] for t in table), sum(t["passed"] for t in table)
    print(f"{n} checks joined, {ok} passed")
    if n == 0:
        sys.exit("join.py: no results.csv found: every shard failed before it wrote one")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
            fh.write(f"### Fidelity: {ok} of {total} checks passed\n\n| service | kind | checks | passed | % |\n|---|---|---|---|---|\n")
            fh.writelines(f"| {t['service']} | {t['kind']} | {t['checks']} | {t['passed']} | {t['pass_pct']} |\n" for t in table)


if __name__ == "__main__":
    main()
