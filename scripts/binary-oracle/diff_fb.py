#!/usr/bin/env python3
"""Compare C and Rust Fastboot records. With --expect CASE=EXIT, require all
named cases and return 0 (match), 1 (difference), or 2 (invalid evidence).
Without --expect, render a diagnostic for the recorded case roster only.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from fakefastbootd import PARTITIONS, slots_of
from run_fb_matrix import MATRIX, NO_DEVICE_CASES, case_argv

DIGEST = re.compile(r"[0-9a-f]{64}")
HEX = re.compile(r"(?:[0-9a-f]{2})+")
PARTITION_NAMES = {
    name for base in PARTITIONS
    for name in ((f"{base}_a", f"{base}_b") if slots_of(base) else (base,))
}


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


def index_rows(path):
    with path.open(encoding="utf-8") as file:
        rows = json.load(file)
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{path}: expected a nonempty case list")
    result = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("case"), str) or not row["case"]:
            raise ValueError(f"{path}: invalid case record")
        name = row["case"]
        if name in result:
            raise ValueError(f"{path}: duplicate case: {name}")
        label = f"{path}/{name}"
        if (not isinstance(row.get("device_cmds"), list)
                or not all(isinstance(cmd, str) and cmd for cmd in row["device_cmds"])
                or not isinstance(row.get("device_events"), list)
                or not all(isinstance(e, dict) and isinstance(e.get("actor"), str) for e in row["device_events"])
                or not isinstance(row.get("partitions"), dict)
                or not all(isinstance(row.get(stream), str) for stream in ("stdout", "stderr"))
                or not (type(row.get("rc")) is int or row.get("rc") == "TIMEOUT")):
            raise ValueError(f"{label}: malformed result record")
        result[name] = row
    return result


def check_roster(label, actual, expected):
    missing, extra = sorted(expected - actual), sorted(actual - expected)
    if missing or extra:
        raise ValueError(f"{label}: missing cases: {missing}; unexpected cases: {extra}")


def digest_record(value):
    return (isinstance(value, dict) and type(value.get("len")) is int and value["len"] >= 0
            and isinstance(value.get("sha256"), str) and DIGEST.fullmatch(value["sha256"]))


def frame_trace(row, label, needs_device):
    wire = row.get("wire")
    if not isinstance(wire, list):
        raise ValueError(f"{label}: missing wire trace")
    if not needs_device:
        if wire or row["device_cmds"] or row["device_events"] or row["partitions"]:
            raise ValueError(f"{label}: unexpected device activity")
        return []
    trace = []
    for i, event in enumerate(wire):
        if (not digest_record(event) or event.get("actor") not in ("fastboot-rx", "fastboot-tx")
                or not isinstance(event.get("hex"), str) or not HEX.fullmatch(event["hex"])):
            raise ValueError(f"{label}: malformed wire event {i}")
        raw = bytes.fromhex(event["hex"])
        if len(raw) != event["len"] or hashlib.sha256(raw).hexdigest() != event["sha256"]:
            raise ValueError(f"{label}: wire event {i} does not match its length/digest")
        if i >= 2 and event["actor"] == "fastboot-tx":
            if len(raw) < 8 or int.from_bytes(raw[:8], "big") != len(raw) - 8:
                raise ValueError(f"{label}: malformed peer frame {i}")
            raw = raw[8:]
        trace.append((event["actor"], raw))
    if trace[:2] != [("fastboot-tx", b"FB01"), ("fastboot-rx", b"FB01")]:
        raise ValueError(f"{label}: missing FB01 handshake")
    if (len(trace) < 4 or trace[2][0] != "fastboot-rx" or not row["device_cmds"]
            or trace[2][1].decode("utf-8", "replace").rstrip("\0") != row["device_cmds"][0]):
        raise ValueError(f"{label}: no matching Fastboot command captured")
    if trace[-1][0] != "fastboot-tx" or trace[-1][1][:4] not in (b"OKAY", b"FAIL"):
        raise ValueError(f"{label}: incomplete terminal trace")
    return trace


def admit(row, label, name, expected_rc):
    if type(row["rc"]) is not int or row["rc"] != expected_rc:
        raise ValueError(f"{label}: expected exit {expected_rc}, got {row['rc']!r}")
    if "trace_error" in row:
        raise ValueError(f"{label}: trace error: {row['trace_error']}")
    argv, scenario = MATRIX[name]
    if row.get("scenario") != scenario:
        raise ValueError(f"{label}: scenario does not match the matrix")
    needs_device = name not in NO_DEVICE_CASES
    port, directory = row.get("port"), row.get("case_dir")
    if ((needs_device and (type(port) is not int or not 0 < port <= 65535))
            or (not needs_device and port is not None)
            or not isinstance(directory, str) or not Path(directory).is_absolute()
            or row.get("argv") != case_argv(argv, Path(directory), port)):
        raise ValueError(f"{label}: argv/endpoint does not match the matrix")
    trace = frame_trace(row, label, needs_device)
    if trace and expected_rc == 0:
        # AOSP deliberately exits zero for a remote FAIL on unknown getvar.
        expected_status = b"FAIL" if name == "getvar-unknown" else b"OKAY"
        if not trace[-1][1].startswith(expected_status):
            raise ValueError(f"{label}: missing expected terminal {expected_status.decode()}")
    if needs_device and (row["partitions"].keys() != PARTITION_NAMES
                         or not all(digest_record(x) for x in row["partitions"].values())):
        raise ValueError(f"{label}: incomplete partition snapshot")
    if "fetched" not in row:
        raise ValueError(f"{label}: missing fetch evidence field")
    if name == "fetch-boot-out" and expected_rc == 0:
        data = PARTITIONS["boot"][1]
        if row["fetched"] != {"len": len(data), "sha256": hashlib.sha256(data).hexdigest()}:
            raise ValueError(f"{label}: fetch output does not match the complete fixture image")
    elif row["fetched"] is not None and not digest_record(row["fetched"]):
        raise ValueError(f"{label}: malformed fetch output digest")
    return trace


def norm_time(text):
    # Mask only the C driver's elapsed-time fields, not general numbers/hex.
    text = re.sub(r"(?m)^(Finished\. Total time: )\d+\.\d{3}s$", r"\g<1><TIME>", text)
    return re.sub(r"(?m)(OKAY \[) *\d+\.\d{3}s\]$", r"\g<1><TIME>]", text)


def compare(a, b, traces=None):
    diffs = []
    if a["device_cmds"] != b["device_cmds"] or (traces is not None and traces[0] != traces[1]):
        diffs.append("wire")
    for field, diff in (("device_events", "side"), ("partitions", "state"), ("fetched", "fetched"), ("rc", "rc")):
        if a.get(field) != b.get(field):
            diffs.append(diff)
    for stream in ("stdout", "stderr"):
        left, right = a[stream], b[stream]
        if traces is not None:
            left, right = norm_time(left), norm_time(right)
        else:
            left, right = left.strip(), right.strip()
        if left != right:
            diffs.append(stream)
    if "trace_error" in a or "trace_error" in b:
        diffs.append("trace-error")
    return diffs


def report(rows):
    table = ["| case | diff | C fastboot | fastboot-rs |", "|---|---|---|---|"]
    details = []
    for name, diffs, a, b in rows:
        if not diffs:
            continue
        left, right = (" / ".join(row["device_cmds"]) or "—" for row in (a, b))
        table.append(f"| `{name}` | {', '.join(diffs)} | {left} | {right} |")
        details.append(f"### {name} [{', '.join(diffs)}]")
        for label, row in (("C", a), ("Rust", b)):
            fields = {key: row[key] for key in ("rc", "device_cmds", "device_events", "partitions", "fetched", "trace_error") if key in row}
            fields.update(stdout=row["stdout"][:400], stderr=row["stderr"][:400])
            details.append(f"- {label}: {json.dumps(fields, ensure_ascii=False)}")
        details.append("")
    return "\n".join(table), "\n".join(details)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("c", type=Path)
    parser.add_argument("rust", type=Path)
    parser.add_argument("out", type=Path, nargs="?")
    parser.add_argument("--expect", action="append", default=[], metavar="CASE=EXIT")
    args = parser.parse_args(argv)
    try:
        wanted = expectations(args.expect)
        c, rust = index_rows(args.c), index_rows(args.rust)
        if wanted:
            check_roster("C", c.keys(), wanted.keys())
            check_roster("Rust", rust.keys(), wanted.keys())
        else:
            check_roster("Rust vs C", rust.keys(), c.keys())
        rows = []
        for name in wanted or c:
            a, b = c[name], rust[name]
            traces = (admit(a, f"C/{name}", name, wanted[name]),
                      admit(b, f"Rust/{name}", name, wanted[name])) if wanted else None
            rows.append((name, compare(a, b, traces), a, b))
        table, details = report(rows)
        if args.out:
            with args.out.open("x" if wanted else "w", encoding="utf-8") as file:
                file.write(f"{table}\n\n## detail\n\n{details}\n")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Fastboot oracle input: {error}", file=sys.stderr)
        return 2
    print(table)
    same = sum(not diffs for _, diffs, _, _ in rows)
    print(f"\n# cases={len(rows)} identical={same} divergent={len(rows) - same}", file=sys.stderr)
    return 1 if wanted and same != len(rows) else 0


if __name__ == "__main__":
    sys.exit(main())
