#!/usr/bin/env python3
"""Compare two run_matrix.py outputs (C adb oracle vs Rust adb-rs) and emit a
divergence table.

AOSP comparisons are diagnostic by default. Repeat --expect CASE=EXIT for a
strict gate over a nonempty, independently declared set of recorded cases.

usage: diff_report.py c.json r.json [out.md] [--expect CASE=EXIT ...]
"""
import argparse
import hashlib
import json
import re
import sys

from run_matrix import CASES
from server import PULL_PAYLOAD


MATRIX = {name: (argv, needs_server) for name, argv, _, needs_server in CASES}
TRACE_ACTORS = {"host", "device", "send", "sync", "sync-path", "sync-data", "shellv2-client"}


def expectations(values):
    wanted = {}
    for value in values:
        name, eq, rc = value.partition("=")
        if not eq or name not in MATRIX or not re.fullmatch(r"[0-9]{1,3}", rc) or int(rc) > 255:
            raise ValueError(f"invalid expectation {value!r}: use a matrix CASE=EXIT (0–255)")
        if name in wanted:
            raise ValueError(f"duplicate expectation: {name}")
        wanted[name] = int(rc)
    return wanted


def strict_trace(row, label):
    wire = row.get("wire")
    if not isinstance(wire, list):
        raise ValueError(f"{label}: wire is not a list")
    trace = []
    for i, event in enumerate(wire):
        if not isinstance(event, dict):
            raise ValueError(f"{label}: malformed wire event {i}")
        actor, conn, raw = event.get("actor"), event.get("conn"), event.get("hex")
        if (not isinstance(actor, str) or actor not in TRACE_ACTORS
                or type(conn) is not int or conn < 1
                or not isinstance(raw, str) or not re.fullmatch(r"(?:[0-9a-f]{2})*", raw)
                or not isinstance(event.get("text"), str)):
            raise ValueError(f"{label}: malformed wire event {i}")
        trace.append((conn, actor, raw))
    return trace


def admit(side, rows, wanted):
    if not isinstance(rows, list):
        raise ValueError(f"{side}: expected a result list")
    by_name = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("case"), str):
            raise ValueError(f"{side}: invalid case record")
        name = row["case"]
        if name in by_name:
            raise ValueError(f"{side}: duplicate case: {name}")
        by_name[name] = row
    missing = sorted(wanted.keys() - by_name.keys())
    extra = sorted(by_name.keys() - wanted.keys())
    if missing or extra:
        details = ([f"missing cases: {', '.join(missing)}"] if missing else [])
        details += ([f"unexpected cases: {', '.join(extra)}"] if extra else [])
        raise ValueError(f"{side}: {'; '.join(details)}")

    traces = {}
    for name, rc in wanted.items():
        row = by_name[name]
        label = f"{side}/{name}"
        argv, needs_server = MATRIX[name]
        if row.get("argv") != argv:
            raise ValueError(f"{label}: argv does not match its matrix case")
        if type(row.get("rc")) is not int or row["rc"] != rc:
            raise ValueError(f"{label}: expected exit {rc}, got {row.get('rc')!r}")
        if not all(isinstance(row.get(stream), str) for stream in ("stdout", "stderr")):
            raise ValueError(f"{label}: stdout/stderr are missing or not strings")
        if "trace_error" in row:
            raise ValueError(f"{label}: {row['trace_error']}")
        trace = strict_trace(row, label)
        if needs_server and not any(actor in {"host", "device"} and raw for _, actor, raw in trace):
            raise ValueError(f"{label}: no request captured")
        if name == "pull" and rc == 0:
            digest = row.get("pulled_sha256")
            if row.get("pulled_exists") is not True or not isinstance(digest, str):
                raise ValueError(f"{label}: pull output and pulled_sha256 are required")
            if digest != hashlib.sha256(PULL_PAYLOAD).hexdigest():
                raise ValueError(f"{label}: pull payload digest does not match the fixture")
        traces[name] = trace
    return by_name, traces


def wire(r):
    return [w["text"] for w in r["wire"] if w["actor"] in ("host", "device")]


def norm_text(s):
    s = re.sub(r"[0-9a-f]{8,}", "<HEX>", s)
    s = re.sub(r"/\S*run-tmp\S*", "<TMP>", s)
    return s.strip()


def norm_wire(items):
    out = []
    for t in items:
        t = re.sub(r"/\S*run-tmp\S*", "<TMP>", t)
        t = re.sub(r",\d+(?=,|$)", ",<MODE>", t)
        out.append(t)
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("c", help="C adb matrix JSON")
    parser.add_argument("rust", help="adb-rs matrix JSON")
    parser.add_argument("out", nargs="?", help="optional Markdown report")
    parser.add_argument("--expect", action="append", default=[], metavar="CASE=EXIT")
    args = parser.parse_args(argv)
    strict = bool(args.expect)
    try:
        wanted = expectations(args.expect)
        with open(args.c, encoding="utf-8") as f:
            c_rows = json.load(f)
        with open(args.rust, encoding="utf-8") as f:
            r_rows = json.load(f)
        if strict:
            c, c_trace = admit("C", c_rows, wanted)
            r, r_trace = admit("Rust", r_rows, wanted)
            cases = list(wanted)
        else:
            c = {row["case"]: row for row in c_rows}
            r = {row["case"]: row for row in r_rows}
            cases = [case for case in c if case in r]
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"oracle input: {e}", file=sys.stderr)
        return 2

    rows = []
    for case in cases:
        a, b = c[case], r[case]
        aw, bw = wire(a), wire(b)
        if strict:
            wire_equal = c_trace[case] == r_trace[case]
        else:
            aw, bw = norm_wire(aw), norm_wire(bw)
            wire_equal = aw == bw
        diffs = []
        if a["rc"] != b["rc"]:
            diffs.append(f"rc {a['rc']} -> {b['rc']}")
        if not wire_equal:
            diffs.append("wire")
        for stream in ("stdout", "stderr"):
            left, right = a[stream], b[stream]
            if not strict:
                left, right = norm_text(left), norm_text(right)
            if left != right:
                diffs.append(stream)
        row = {
            "case": case,
            "diffs": diffs,
            "c_rc": a["rc"], "r_rc": b["rc"],
            "c_wire": aw, "r_wire": bw,
            "c_stdout": a["stdout"][:400], "r_stdout": b["stdout"][:400],
            "c_stderr": a["stderr"][:400], "r_stderr": b["stderr"][:400],
            "c_argv": a["argv"], "r_argv": b["argv"],
        }
        if strict and not wire_equal:
            row["c_trace"] = c_trace[case]
            row["r_trace"] = r_trace[case]
        rows.append(row)

    md = ["| case | diff | C adb (oracle) | adb-rs |", "|---|---|---|---|"]
    lines = []
    for row in rows:
        if not row["diffs"]:
            continue
        md.append(f"| `{row['case']}` | {', '.join(row['diffs'])} | "
                  f"{' / '.join(row['c_wire']) or '—'} | {' / '.join(row['r_wire']) or '—'} |")
        lines.append(json.dumps(row, ensure_ascii=False))
    out = "\n".join(md)
    print(out)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(out + "\n\n## raw divergences\n\n```jsonl\n" + "\n".join(lines) + "\n```\n")
    same = sum(1 for x in rows if not x["diffs"])
    print(f"\n# cases={len(rows)} identical={same} divergent={len(rows)-same}", file=sys.stderr)
    return 1 if strict and same != len(rows) else 0


if __name__ == "__main__":
    sys.exit(main())
