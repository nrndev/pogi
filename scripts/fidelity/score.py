#!/usr/bin/env python3
"""Score pogi on AWS's wire checks (aws/aws-emulator-evaluation-suite).

Each check gets a fresh pogi (own port, own empty data folder), so no check sees the state of another.
Measured: pogi is ready in about 1.2 s and a check takes about 1.3 s, so a fresh process per check is cheap
enough and we did not need the "fresh account per check" fallback.

Usage:
  score.py run --pogi BIN --out DIR [--suite DIR] [--kind wire|behavioral] [--sample N] [--workers 8]
               [--only wire/sqs] [--list FILE] [--exclude FILE] [--shard I/N] [--docker]
  score.py csv --out DIR            (rebuild DIR/results.csv from the reports)

Behavioral checks (--kind behavioral) run in this order: pogi's Deep services, then Core, Thin, in part, not in pogi,
unmapped; real-time checks (label timing:real-time, 600 s budget) last. A cross-service folder "a__b" counts as
service "a" for the order. Reports are DIR/<service>/<check>.json. A check with a report is skipped, so a stopped run can start again.
Stdlib only. The suite stays outside every repo: --suite DIR, or the FIDELITY_SUITE environment variable.
--exclude FILE leaves out the suite paths listed in FILE. --shard I/N (I from 1) runs one share of the checks: whole
services, balanced by check count, with the container-heavy services (HEAVY) spread so that no share pulls all the
images. The share is worked out over the wire and behavioral checks together, so a service lands in the same share
in both kinds. FIDELITY_SERVICES_CSV (optional) is a csv with columns service,pogi that sets the run order.
"""
import argparse
import csv
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

MIN_FREE_GB = 15  # a run pulls images and writes reports: refuse to start on a nearly full disk
# Services whose checks start containers or VMs. A shard gets as few of them as possible.
HEAVY = {"lambda", "ec2", "ecs", "batch", "codebuild", "codedeploy", "eks", "opensearch", "elasticache", "memorydb",
         "mq", "mwaa", "emr-serverless", "ecr", "athena", "lightsail", "rds", "docdb", "neptune", "sagemaker"}
DOCKER_SOCK = "/var/run/docker.sock"
# Docker is off unless --docker: builders score without it, and only the after-merge and phase-end runs start
# containers (owner, 2026-12-08). A check that needs a container then fails with "no container engine".
NO_DOCKER = "unix:///nonexistent/docker.sock"
# pogi's own hosts: every *.localhost name (docs/reference/configuration.md, "`*.localhost` names"). The runner grades a
# published address as the emulator's own only if it is listed here (FIDELITY_TESTS_OWN_HOSTS).
OWN_HOSTS = "*.localhost"
# pogi's API Gateway invoke address (docs/reference/configuration.md): <api>.execute-api.localhost on pogi's port.
# Behavioral checks that call a deployed API need it declared (FIDELITY_TESTS_EXECUTE_API_URL_TEMPLATE).
EXECUTE_API_URL = "https://{api_id}.execute-api.localhost:{port}/{stage}"

PORT_BASE = 27851  # default; each builder gets its own range with --port-base
MAX_WORKERS = 8
READY_S = 30
RUNNER_BUDGET_S = 60  # the runner's own time budget for one check
WALL_CAP_S = 120  # hard cap on the runner process; over it the check counts as "timeout"
SERVICES_CSV = os.environ.get("FIDELITY_SERVICES_CSV")  # optional: without it every service is "Unmapped" (order only)
ALIAS = {"cloudwatch-events": "events"}  # suite folders that have another name in the services csv
GROUPS = ("Deep", "Core", "Thin", "In part", "Not in pogi", "Unmapped")
CHECK_ID = {}  # behavioral check path -> check id
REALTIME = set()  # behavioral checks labelled timing:real-time (the runner gives them 600 s)

stop = threading.Event()
live = set()  # child processes we started, killed on every exit
live_lock = threading.Lock()


def track(p):
    with live_lock:
        live.add(p)
    return p


def kill(p, grace=5):
    """Stop a child and its group, then wait on its PID."""
    if p.poll() is None:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            p.wait(grace)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
    with live_lock:
        live.discard(p)


class PullLogger:
    """A Docker socket in front of the real one. Image pulls go through, and each one is appended to the log
    file, tagged with the check that was running, so the report can list what was downloaded (the owner allows
    pulls since 2026-12-05). Everything else passes through untouched."""

    def __init__(self, real, path, log, label):
        self.real, self.log, self.label = real, log, label
        self.srv = socket.socket(socket.AF_UNIX)
        self.srv.bind(path)
        self.srv.listen(64)
        threading.Thread(target=self.accept, daemon=True).start()

    def close(self):
        self.srv.close()

    def accept(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self.conn, args=(c,), daemon=True).start()

    def conn(self, c):
        u = socket.socket(socket.AF_UNIX)
        try:
            u.connect(self.real)
        except OSError:
            c.close()
            return
        threading.Thread(target=self.pipe, args=(u, c, False), daemon=True).start()
        self.pipe(c, u, True)

    def pipe(self, a, b, check):
        try:
            while data := a.recv(65536):
                line = data.split(b"\r\n", 1)[0]
                if check and line.startswith(b"POST ") and b"/images/create" in line:
                    with open(self.log, "a") as fh:
                        fh.write(f"{self.label}\t{line.decode(errors='replace')}\n")
                b.sendall(data)
        except OSError:
            pass
        finally:
            for x in (a, b):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


def depth_group(depth, service):
    """Deep, Core, Thin, In part, Not in pogi or Unmapped. depth: services csv, service name -> pogi column."""
    service = service.split("__")[0]
    d = depth.get(ALIAS.get(service, service), "unmapped")
    if d.startswith("in pogi in part"):
        return "In part"
    return {"in pogi (Deep)": "Deep", "in pogi (Core)": "Core", "in pogi (Thin)": "Thin",
            "not in pogi": "Not in pogi"}.get(d, "Unmapped")


def load_depth():
    if not SERVICES_CSV:
        return {}
    return {r["service"]: r["pogi"] for r in csv.DictReader(open(SERVICES_CSV))}


def list_checks(suite, only="", kind="wire"):
    if kind == "behavioral":
        out = []
        for line in open(suite / "manifest.jsonl"):
            m = json.loads(line)
            if m["kind"] == "behavioral":
                out.append(Path(m["path"]))
                CHECK_ID[Path(m["path"])] = m["check_id"]
                if "timing:real-time" in m["labels"]:
                    REALTIME.add(Path(m["path"]))
        out.sort()
    else:
        out = sorted(p.relative_to(suite) for p in (suite / "wire").glob("*/*.json"))
    return [p for p in out if str(p).startswith(only)]


def shard_services(checks, n):
    """Split the services of checks over n shards. Returns one set of service folders per shard. Heavy services go
    first, each to the shard with the fewest heavy ones, then the least load; the rest go to the least load."""
    load = {}
    for c in checks:
        load[c.parts[1]] = load.get(c.parts[1], 0) + 1
    shards = [{"svc": set(), "load": 0, "heavy": 0} for _ in range(n)]
    for svc in sorted(load, key=lambda s: (s.split("__")[0] not in HEAVY, -load[s], s)):
        h = svc.split("__")[0] in HEAVY
        s = min(shards, key=lambda s: (s["heavy"] if h else 0, s["load"]))
        s["svc"].add(svc)
        s["load"] += load[svc]
        s["heavy"] += h
    return [s["svc"] for s in shards]


def parse_shard(text):
    m = re.fullmatch(r"(\d+)/(\d+)", text)
    if not m or not 1 <= int(m[1]) <= int(m[2]):
        sys.exit(f"score.py: --shard must be I/N with 1 <= I <= N, got {text!r}")
    return int(m[1]), int(m[2])


def order(checks, depth, seed=2):
    """Deep first ... unmapped last, real-time checks after all the others. Shuffled inside each step, so slow
    and fast services mix across workers."""
    rnd = random.Random(seed)
    rnd.shuffle(checks)
    return sorted(checks, key=lambda c: (c in REALTIME, GROUPS.index(depth_group(depth, c.parts[1]))))


def sample(checks, n, seed=1):
    """n checks spread over services: take one at a time from each service in turn. Real-time checks are
    sampled in proportion to their share."""
    rt = [c for c in checks if c in REALTIME]
    if rt:
        k = round(n * len(rt) / len(checks))
        return sorted(spread([c for c in checks if c not in REALTIME], n - k, seed) + spread(rt, k, seed))
    return spread(checks, n, seed)


def spread(checks, n, seed):
    by = {}
    for c in checks:
        by.setdefault(c.parts[1], []).append(c)
    rnd = random.Random(seed)
    for v in by.values():
        rnd.shuffle(v)
    picked = []
    while len(picked) < n and any(by.values()):
        for s in sorted(by):
            if by[s] and len(picked) < n:
                picked.append(by[s].pop())
    return sorted(picked)


def report_path(out, check):
    return out / check.parts[1] / (check.stem + ".json")


def wait_ready(p, port, ca):
    end = time.time() + READY_S
    while time.time() < end and not stop.is_set():
        if p.poll() is not None:
            return False
        if ca.exists():
            try:
                socket.create_connection(("127.0.0.1", port), 0.5).close()
                return True
            except OSError:
                pass
        time.sleep(0.05)
    return False


def keep_tail(src, dst, size=64 << 10):
    """Copies the last size bytes of src to dst: why a check failed, without filling the disk."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(src, "rb") as f:
        f.seek(max(0, f.seek(0, os.SEEK_END) - size))
        dst.write_bytes(f.read())


def run_one(pogi, suite, check, port, rpt, pull_log):
    """Fresh pogi, one check, pogi stopped. Returns the kind: passed, failed, timeout, ..."""
    behavioral = check.parts[0] == "behavioral"
    # Behavioral: the runner picks the budget (60 s, or 600 s for real-time); we cap it a minute later.
    cap = (600 if check in REALTIME else 60) + 60 if behavioral else WALL_CAP_S
    tmp = Path(tempfile.mkdtemp(prefix="fid-"))
    pg = pulls = None
    kind = "runner_fault"
    try:
        docker_host = NO_DOCKER
        if pull_log:  # --docker
            pulls = PullLogger(DOCKER_SOCK, str(tmp / "d.sock"), pull_log, str(check))
            docker_host = "unix://" + str(tmp / "d.sock")
        with open(tmp / "pogi.log", "wb") as log:  # kept beside the report if the check fails
            pg = track(subprocess.Popen(
                [pogi, "start", "--port", str(port), "--data-dir", str(tmp), "--amqp-port", "-1", "--mqtt-port", "-1",
                 "--smtp-port", "-1", "--transfer-port", "-1"],
                stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                env={**os.environ, "DOCKER_HOST": docker_host}))
        ca = tmp / "certs" / "ca.pem"
        if not wait_ready(pg, port, ca):
            kind = "not_up"
            return kind
        rpt.parent.mkdir(parents=True, exist_ok=True)
        tmp_rpt = tmp / "r.json"
        r = track(subprocess.Popen(
            [str(suite / ".venv/bin/fidelity-tests-runner"), "run", str(check), "--endpoint", f"https://127.0.0.1:{port}",
             "--auth", "off", "--ca-bundle", str(ca), *([] if behavioral else ["--timeout", str(RUNNER_BUDGET_S)]),
             "--report", str(tmp_rpt)],
            cwd=suite, env={**os.environ, "FIDELITY_TESTS_OWN_HOSTS": OWN_HOSTS, "FIDELITY_TESTS_EXECUTE_API_URL_TEMPLATE": EXECUTE_API_URL,
                                **({} if pull_log else {"DOCKER_HOST": NO_DOCKER})}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True))
        try:
            r.wait(cap)
        except subprocess.TimeoutExpired:
            kill(r)
            tmp_rpt.write_text(json.dumps(timeout_report(check, cap)))
        finally:
            kill(r)
        if not tmp_rpt.exists():
            return kind
        kind = kind_of(json.loads(tmp_rpt.read_text()))
        if kind != "not_up":
            shutil.move(str(tmp_rpt), str(rpt))
        return kind
    finally:
        if pg:
            kill(pg)
        if kind != "passed" and (tmp / "pogi.log").exists():
            keep_tail(tmp / "pogi.log", rpt.with_suffix(".pogi.log"))
        if pulls:
            pulls.close()
        shutil.rmtree(tmp, ignore_errors=True)


def worker(i, pogi, suite, out, q, lock, counts, pull_log, a_port_base=PORT_BASE):
    while not stop.is_set():
        with lock:
            if not q:
                return
            check = q.pop()
        kind = run_one(pogi, suite, check, a_port_base + i, report_path(out, check), pull_log)
        if kind in ("not_up", "runner_fault"):  # one retry with a fresh pogi
            kind = run_one(pogi, suite, check, a_port_base + i, report_path(out, check), pull_log)
        with lock:
            counts[kind] = counts.get(kind, 0) + 1
            n = sum(counts.values())
            if n % 100 == 0:
                print(f"{n} done {counts}", flush=True)


def timeout_report(check, cap):
    d = f"wall cap {cap}s"
    if check.parts[0] == "behavioral":
        return {"check": {"kind": "timeout", "detail": d, "service": check.parts[1], "check_id": CHECK_ID.get(check, check.stem)}}
    return {"fixture": {"kind": "timeout", "detail": d, "service": check.parts[1]}}


def kind_of(rep):
    """The result kind of a wire report (key "fixture") or a behavioral one (key "check")."""
    return (rep.get("fixture") or rep["check"])["kind"]


def row_behavioral(rep):
    """CSV row of a behavioral report. assertion: the exception line that ends the traceback (with its message,
    which can span lines), i.e. what the check or the client said."""
    c = rep["check"]
    site = c.get("site") or {}
    lines = (c.get("detail") or "").strip().splitlines()
    starts = [i for i, x in enumerate(lines) if re.match(r"[A-Za-z_][\w.]*(: |$)", x)]
    assertion = " ".join(x.strip() for x in lines[starts[-1]:])[:400] if starts else (lines[-1] if lines else "")
    return {"service": c.get("service", ""), "check": c.get("check_id", ""), "result": c.get("kind", ""),
            "assertion": assertion,
            "operation": site.get("error_operation", ""), "actual_status": site.get("error_status") or "",
            "expected_code": site.get("error_code", ""), "mismatch": site.get("exception", ""),
            "diff_paths": site.get("source", "")}


def row(rep):
    """One CSV row from a runner report."""
    if "check" in rep:
        return {**row({"fixture": {}}), **row_behavioral(rep)}
    f = rep["fixture"]
    steps = f.get("steps") or []
    bad = [s for s in steps if not s.get("passed")]
    s = next((x for x in bad if x.get("phase") == "task"), bad[0] if bad else {})
    diffs = s.get("diff_details") or []

    def exp(path):  # expected and actual value of the first diff at a path
        for d in diffs:
            if d.get("path") == path:
                return d.get("expected"), d.get("actual")
        return "", ""

    eh = s.get("expected_headers") or {}
    return {
        "service": f.get("service", ""),
        "check": f.get("fixture_id", ""),
        "result": f.get("kind", ""),
        "failed_step": s.get("index", ""),
        "operation": s.get("operation", ""),
        "mismatch": "|".join(s.get("diverged") or []),
        "expected_status": s.get("expected_status", ""),
        "actual_status": s.get("status", ""),
        "expected_code": exp("$.__type")[0] or exp("$.Error.Code")[0] or exp("$.Code")[0],
        "diff_paths": "|".join(f"{d['path']}:{d['reason']}" for d in diffs),
        "expected_message": exp("$.message")[0] or exp("$.Error.Message")[0] or exp("$.Message")[0],
        "detail": f.get("detail", "") or "",
        "steps_passed": (f.get("score") or {}).get("passed", ""),
        "steps_total": (f.get("score") or {}).get("total", ""),
        "assertion": "",
    }


def write_csv(out):
    rows = []
    for p in sorted(out.glob("*/*.json")):
        try:
            j = json.loads(p.read_text())
            r = row(j)
            if "check" in j:
                r["service"] = p.parent.name  # the folder, so a cross-service check keeps its "a__b" name
            rows.append({**r, "report": f"{p.parent.name}/{p.name}"})
        except (ValueError, KeyError) as e:
            rows.append({"service": p.parent.name, "check": p.stem, "result": "bad_report", "detail": str(e), "report": f"{p.parent.name}/{p.name}"})
    cols = list(row({"fixture": {}})) + ["report"]
    with open(out / "results.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, cols)
        w.writeheader()
        w.writerows(rows)
    return len(rows)


def selected(a, suite, kind):
    """The checks of one kind that --only, --list and --exclude leave in."""
    checks = list_checks(suite, a.only, kind)
    if a.list:  # only the checks named in the file, one suite path per line
        want = {Path(x) for x in open(a.list).read().split()}
        checks = [c for c in checks if c in want]
    if a.exclude:
        skip = {Path(x) for x in open(a.exclude).read().split()}
        checks = [c for c in checks if c not in skip]
    return checks


def check_disk(path):
    p = Path(path).resolve()
    while not p.exists():
        p = p.parent
    free = shutil.disk_usage(p).free / 2**30
    if free < MIN_FREE_GB:
        sys.exit(f"score.py: only {free:.1f} GB free on the disk of {p}; a run needs at least {MIN_FREE_GB} GB. Free some space first.")


def cmd_run(a):
    if not a.suite:
        sys.exit("score.py: no suite. Pass --suite DIR or set FIDELITY_SUITE.")
    suite, out = Path(a.suite), Path(a.out)
    if not (suite / "manifest.jsonl").exists():
        sys.exit(f"score.py: {suite} is not a suite folder (no manifest.jsonl)")
    check_disk(out)
    workers = min(a.workers, MAX_WORKERS)
    checks = selected(a, suite, a.kind)
    if a.shard:
        i, n = parse_shard(a.shard)
        pool = checks + selected(a, suite, "behavioral" if a.kind == "wire" else "wire")
        mine = shard_services(pool, n)[i - 1]
        checks = [c for c in checks if c.parts[1] in mine]
    if a.sample:
        checks = sample(checks, a.sample)
    todo = [c for c in checks if not report_path(out, c).exists()]
    if a.realtime_limit is not None:  # keep only a spread sample of the real-time checks still to run
        keep = {Path(x) for x in open(a.keep).read().split()} if a.keep else set()  # always run these
        rt = [c for c in todo if c in REALTIME and c not in keep]
        todo = [c for c in todo if c not in rt] + spread(rt, a.realtime_limit, 1)
    todo = order(todo, load_depth())[::-1]  # workers pop from the end, so the check to run first goes last
    print(f"{len(checks)} checks, {len(checks) - len(todo)} already done, {len(todo)} to run, {workers} workers", flush=True)
    out.mkdir(parents=True, exist_ok=True)
    # Native Lambda functions run as host processes and share the host's /tmp, so markers a check's function left
    # in an earlier run make a fresh function look warm. ponytail: clears at run start only; a second score.py
    # running at the same time can still see this run's markers.
    for f in Path("/tmp").glob("sim2real-*"):
        shutil.rmtree(f) if f.is_dir() and not f.is_symlink() else f.unlink(missing_ok=True)
    counts, lock = {}, threading.Lock()
    ts = [threading.Thread(target=worker, args=(i, a.pogi, suite, out, todo, lock, counts, out / "pulled-images.txt" if a.docker else None, a.port_base)) for i in range(workers)]
    t0 = time.time()
    try:
        for t in ts:
            t.start()
        while any(t.is_alive() for t in ts):
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("stopping...", flush=True)
    finally:
        stop.set()
        for t in ts:
            t.join()
        with live_lock:
            left = list(live)
        for p in left:
            kill(p)
        print(f"elapsed {time.time() - t0:.0f}s, {counts}; csv rows: {write_csv(out)}", flush=True)


def stop_on_signals():
    """Make SIGTERM and SIGINT both stop a run cleanly (cmd_run then stops every pogi it started).

    A job started with & from a script inherits SIGINT as ignored, and Python keeps it ignored. The old SIGTERM
    handler only re-sent SIGINT, so `kill` did nothing: the run and its pogis kept going. Both now raise
    KeyboardInterrupt directly."""
    def _stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--pogi", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--suite", default=os.environ.get("FIDELITY_SUITE"), help="the suite folder (default: $FIDELITY_SUITE)")
    r.add_argument("--exclude", help="file of suite paths not to run")
    r.add_argument("--shard", help="I/N: run share I (from 1) of N, whole services balanced by check count")
    r.add_argument("--sample", type=int, default=0)
    r.add_argument("--workers", type=int, default=MAX_WORKERS)
    r.add_argument("--realtime-limit", type=int, default=None, help="run only N real-time checks, spread over services")
    r.add_argument("--keep", help="file of check paths that --realtime-limit must not drop")
    r.add_argument("--kind", choices=("wire", "behavioral"), default="wire")
    r.add_argument("--only", default="", help='path prefix, e.g. "wire/sqs"')
    r.add_argument("--list", help="file of suite paths (wire/<svc>/<name>.json or behavioral/...): run only those")
    r.add_argument("--port-base", type=int, default=PORT_BASE, help="worker i uses port base+i")
    r.add_argument("--docker", action="store_true", help="let pogi and the checks use Docker (after-merge and phase-end runs only)")
    c = sub.add_parser("csv")
    c.add_argument("--out", required=True)
    a = ap.parse_args()
    stop_on_signals()
    if a.cmd == "run":
        cmd_run(a)
    else:
        print(write_csv(Path(a.out)), "rows")


if __name__ == "__main__":
    main()
