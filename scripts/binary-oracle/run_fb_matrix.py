#!/usr/bin/env python3
"""Capture CLI results and peer evidence from a private FB01 loopback fixture.

usage: run_fb_matrix.py <client-binary> <out.json> [case ...]
Every device case explicitly targets its own TCP listener. ``devices`` is not
in this matrix: the stock client would enumerate physical USB devices.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
NO_DEVICE_CASES = {"help", "bad-flag"}
FILES = {
    "BOOTIMG": "boot.img",
    "MAGICIMG": "magic.img",
    "AVBIMG": "avb.img",
    "BIGIMG": "big.img",
    "FETCHOUT": "fetched.bin",
}

# name, argv template, scenario
CASES = [
    ("help", ["--help"], {}),
    ("bad-flag", ["--not-a-flag"], {}),
    ("getvar-version", ["getvar", "version"], {}),
    ("getvar-product", ["getvar", "product"], {}),
    ("getvar-all", ["getvar", "all"], {}),
    ("getvar-unknown", ["getvar", "no-such-var"], {}),
    ("getvar-partition-size", ["getvar", "partition-size:boot"], {}),
    ("flash-boot", ["flash", "boot", "BOOTIMG"], {}),
    ("flash-boot-slot-b", ["flash", "boot_b", "BOOTIMG"], {}),
    ("flash-raw", ["flash:raw", "boot", "MAGICIMG"], {}),
    ("flash-avb", ["flash", "boot", "AVBIMG"], {}),
    ("flash-boot-strict", ["flash", "boot", "BOOTIMG"], {"strict_slots": True}),
    ("erase-boot-strict", ["erase", "boot"], {"strict_slots": True}),
    ("flash-too-big", ["flash", "init_boot", "BIGIMG"], {}),
    ("flash-fail", ["flash", "boot", "BOOTIMG"], {"fail_flash": True}),
    ("flash-short-data", ["flash", "boot", "BOOTIMG"], {"short_data": True}),
    ("flash-download-fail", ["flash", "boot", "BOOTIMG"], {"fail_after_download": True}),
    ("erase-boot", ["erase", "boot"], {}),
    ("erase-unknown", ["erase", "nosuchpart"], {}),
    ("fetch-boot", ["fetch", "boot"], {}),
    ("fetch-boot-out", ["fetch", "boot", "FETCHOUT"], {}),
    ("set-active-b", ["--set-active=b"], {}),
    ("reboot-bootloader", ["reboot-bootloader"], {}),
    ("reboot", ["reboot"], {}),
    ("oem-device-info", ["oem", "device-info"], {}),
    ("continue", ["continue"], {}),
    ("flashing-get-unlock-ability", ["flashing", "get_unlock_ability"], {}),
    ("snapshot-status", ["snapshot-update"], {}),
    ("gsi-status", ["gsi", "status"], {}),
    ("s-serial-getvar", ["-s", "tcp:127.0.0.1:PORT", "getvar", "product"], {}),
]



MATRIX = {name: (argv, scenario) for name, argv, scenario in CASES}


def case_argv(argv, case_dir, port):
    target = f"tcp:127.0.0.1:{port}"
    result = [str(case_dir / FILES[arg]) if arg in FILES else arg for arg in argv]
    if result[:2] == ["-s", "tcp:127.0.0.1:PORT"]:
        result[1] = target
        return result
    return ["-s", target, *result] if port is not None else result


def wait_ready(dev, case_dir):
    ready = case_dir / "ready"
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if dev.poll() is not None:
            raise RuntimeError(f"fake peer exited before readiness: {dev.returncode}")
        if ready.is_file():
            text = ready.read_text(encoding="ascii")
            if text.isdecimal() and 0 < int(text) <= 65535:
                return int(text)
            raise RuntimeError(f"invalid fake peer port: {text!r}")
        time.sleep(0.02)
    raise RuntimeError("fake peer did not become ready")


def read_jsonl(path):
    with path.open(encoding="utf-8") as file:
        return [json.loads(line) for line in file]


def run_case(binary, name, argv, scenario, work, listen_port):
    case_dir = work / name
    case_dir.mkdir()
    (case_dir / "home").mkdir()
    (case_dir / FILES["BOOTIMG"]).write_bytes(bytes(range(256)) * 4)
    (case_dir / FILES["MAGICIMG"]).write_bytes(b"K" * 4096)
    (case_dir / FILES["AVBIMG"]).write_bytes(b"Z" * 960 + b"AVBf" + b"\xa5" * 60)
    (case_dir / FILES["BIGIMG"]).write_bytes(b"X" * 9000)

    env = dict(os.environ)
    for var in ("ANDROID_SERIAL", "ANDROID_PRODUCT_OUT", "FB_FIXED_PORT"):
        env.pop(var, None)
    env.update(HOME=str(case_dir / "home"), TMPDIR=str(case_dir))
    rec = {"case": name, "scenario": scenario, "binary": str(binary),
           "case_dir": str(case_dir), "port": None, "wire": [], "device_cmds": [],
           "device_events": [], "partitions": {}, "fetched": None}
    dev = None
    with (case_dir / "peer.log").open("x", encoding="utf-8") as peer_log:
        try:
            if name not in NO_DEVICE_CASES:
                dev = subprocess.Popen(
                    [sys.executable, "-B", str(HERE / "fakefastbootd.py"),
                     str(listen_port), str(case_dir), json.dumps(scenario), "--once"],
                    stdout=peer_log, stderr=subprocess.STDOUT,
                )
                rec["port"] = wait_ready(dev, case_dir)
            rec["argv"] = case_argv(argv, case_dir, rec["port"])
            try:
                result = subprocess.run(
                    [str(binary), *rec["argv"]], cwd=case_dir, env=env,
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
                )
                rc, stdout, stderr = result.returncode, result.stdout, result.stderr
            except subprocess.TimeoutExpired as error:
                rc, stdout, stderr = "TIMEOUT", error.stdout or b"", error.stderr or b""
            rec.update(rc=rc, stdout=stdout.decode("utf-8", "replace"),
                       stderr=stderr.decode("utf-8", "replace"))
            if dev is not None:
                # Read only after the one-shot peer has exited and closed its logs.
                try:
                    if dev.wait(timeout=3) != 0:
                        raise ValueError(f"fake peer exited {dev.returncode}")
                    rec["wire"] = read_jsonl(case_dir / "transcript.jsonl")
                    for event in read_jsonl(case_dir / "device.jsonl"):
                        if event["actor"] == "cmd":
                            rec["device_cmds"].append(event["text"])
                        else:
                            rec["device_events"].append(event)
                    rec["partitions"] = json.loads((case_dir / "partitions.json").read_text(encoding="utf-8"))
                    if not rec["wire"] or not rec["device_cmds"]:
                        raise ValueError("no Fastboot command captured")
                except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
                    rec["trace_error"] = str(error)
        finally:
            if dev is not None and dev.poll() is None:
                dev.kill()
                dev.wait()
    fetchout = case_dir / FILES["FETCHOUT"]
    if fetchout.is_file():
        data = fetchout.read_bytes()
        rec["fetched"] = {"len": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return rec


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("binary", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("case", nargs="*")
    args = parser.parse_args(argv)
    cases = args.case or list(MATRIX)
    if len(set(cases)) != len(cases):
        parser.error("duplicate case selection")
    unknown = sorted(set(cases) - MATRIX.keys())
    if unknown:
        parser.error(f"unknown case(s) requested: {', '.join(unknown)}")
    binary = args.binary.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error(f"not an executable file: {binary}")
    if args.out.exists() or args.out.is_symlink():
        parser.error(f"output already exists: {args.out}")
    try:
        listen_port = int(os.environ.get("FB_FIXED_PORT", "0"))
        if not 0 <= listen_port <= 65535:
            raise ValueError("FB_FIXED_PORT must be in 0..65535")
        root = Path(os.environ.get("BINARY_ORACLE_WORK", HERE / "work")).resolve()
        root.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="fb-", dir=root))
        results = []
        for name in cases:
            print(f"--- {name}", flush=True)
            args_for_case, scenario = MATRIX[name]
            results.append(run_case(binary, name, args_for_case, scenario, work, listen_port))
        with args.out.open("x", encoding="utf-8") as file:
            json.dump(results, file, indent=1)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Fastboot fixture: {error}", file=sys.stderr)
        return 2
    print(f"wrote {args.out} ({len(results)} cases); traces in {work}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
