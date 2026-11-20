#!/usr/bin/env python3
"""Compare the real fastboot-rs CLI with an Android 17 vendor_boot byte oracle.

Only synthetic images and an ephemeral 127.0.0.1 peer are used. The peer
records writes before judging them, and never contacts an Android target.
Use only trusted local executables. `--reference` is the adjacent C++ adapter
linked with AOSP's vendor_boot_img_utils.cpp (see README).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
from threading import Thread

from framing import FastbootTcp, Transcript


PAGE = 4096
SIZE = 8 * PAGE
FETCH_LIMIT = 2 * PAGE
HEADER_BYTES = {3: 2112, 4: 2128}
FRAGMENTS = ((b"first", 1, b"A" * 513), (b"demo", 2, b"B" * 137), (b"last", 3, b"C" * 849))
DTB = b"fixture DTB segment\x00\x01"
BOOTCONFIG = b'androidboot.fixture="loopback"\n'
FOOTER = struct.pack(">4sIIQQQ28s", b"AVBf", 1, 0, SIZE - PAGE, SIZE - PAGE, 0, bytes(28))


@dataclass(frozen=True)
class Case:
    name: str
    version: int = 4
    fragment: str = "demo"
    dtb: bool = False
    fault: str | None = None
    diagnostic: str | None = None
    partition: str = "vendor_boot"
    target: str = "vendor_boot_b"
    slot: str | None = None


CASES = (
    Case("v3-default", 3, "default"),
    Case("v4-default", 4, "default"),
    Case("v4-named"),
    Case("v3-default-dtb", 3, "default", True),
    Case("v4-named-dtb", dtb=True),
    Case("v4-last", fragment="last"),
    Case("v4-explicit-a", partition="vendor_boot_a", target="vendor_boot_a", slot="a"),
    Case("v4-noslot", fault="noslot", target="vendor_boot"),
    Case("v3-no-named", 3, diagnostic="requires vendor_boot v4"),
    Case("v4-missing", fragment="missing", diagnostic="was not found"),
    Case("v4-duplicate", fault="duplicate", diagnostic="duplicate vendor ramdisk name"),
    Case("v4-inconsistent-offset", fault="offset", diagnostic="noncontiguous vendor ramdisk table"),
    Case("v4-table-size", fault="table-size", diagnostic="vendor ramdisk table size"),
    Case("v4-truncated", fault="truncated", diagnostic="exceeds image"),
    Case("v4-wont-fit", fault="too-big", diagnostic="does not fit"),
    Case("v4-fetch-fails", fault="fetch-fail", diagnostic="fixture fetch rejected"),
    Case("v4-small-download", fault="small-download", diagnostic="max-download-size"),
    Case("v4-post-download-fail", fault="download-fail", diagnostic="fixture download rejected"),
    Case("v4-short-download", fault="short-download", diagnostic="download accepted"),
    Case("v4-slot-conflict", fault="slot-conflict", partition="vendor_boot_b", slot="a",
         diagnostic="conflicts with --slot"),
    Case("v4-slot-unsupported", fault="noslot", slot="a", diagnostic="--slot cannot be honored"),
)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def round_page(n):
    return (n + PAGE - 1) // PAGE * PAGE


def padded(data, pad):
    return data + bytes([pad]) * (round_page(len(data)) - len(data))


def input_image(case):
    """Independent serialized sections, not VendorBootBuilder round-tripping."""
    head = bytearray(HEADER_BYTES[case.version])
    struct.pack_into("<8s5I", head, 0, b"VNDRBOOT", case.version, PAGE, 0x10008000, 0x11000000,
                     sum(len(piece) for _, _, piece in FRAGMENTS))
    head[28:36] = b"fixture\x00"
    head[40] = 0xA7  # Opaque header bytes must survive; rebuilding strings would lose them.
    struct.pack_into("<I16sIIQ", head, 2076, 0x10000100, b"loopback", len(head), len(DTB), 0x11300000)
    sequence = b"".join(piece for _, _, piece in FRAGMENTS)
    table = bytearray()
    length = 0
    if case.version == 4:
        for index, (name, kind, piece) in enumerate(FRAGMENTS):
            if case.fault == "duplicate" and index == 2:
                name = b"demo"
            offset = length - 1 if index == 1 and case.fault == "offset" else length
            table += struct.pack("<III32s16I", len(piece), offset, kind, name, *(index * 100 + i for i in range(16)))
            length += len(piece)
        table_size = len(table) + 1 if case.fault == "table-size" else len(table)
        struct.pack_into("<4I", head, 2112, table_size, 3, 108, len(BOOTCONFIG))
    data = padded(head, 0x19) + padded(sequence, 0x21) + padded(DTB, 0x31)
    if case.version == 4:
        data += padded(table, 0x41) + padded(BOOTCONFIG, 0x51)
    if case.fault == "truncated":
        return data[:4 * PAGE + 3]
    return data + b"\x69" * (SIZE - len(data) - len(FOOTER)) + FOOTER


def make_args(case, directory):
    replace = b"fragment replacement\x00\xff" * (2000 if case.fault == "too-big" else 223)
    ramdisk = directory / "new-ramdisk.bin"
    ramdisk.write_bytes(replace)
    dtb = directory / "new-dtb.bin" if case.dtb else None
    if dtb:
        dtb.write_bytes(b"different DTB bytes\x00" * 231)  # Moves later pages.
    return ramdisk, dtb


def run_client(binary, name, directory, case, ramdisk, dtb, initial, expected):
    home = directory / f"{name}-home"
    home.mkdir()
    env = {k: v for k, v in os.environ.items() if k not in ("ANDROID_SERIAL", "ANDROID_PRODUCT_OUT", "LD_PRELOAD", "LD_AUDIT")}
    env.update(HOME=str(home), TMPDIR=str(directory))
    proof = Transcript(directory / f"{name}-wire.jsonl")
    state = {"actions": [], "errors": [], "connected": False, "read": 0, "writes": 0, "payload_bytes": 0}
    committed = None

    def serve(listener):
        nonlocal committed
        try:
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                return  # check_run requires a connection unless this case is pre-connect.
            state["connected"] = True
            with conn:
                conn.settimeout(3)
                peer = FastbootTcp(conn, proof)
                if not peer.handshake():
                    raise ValueError("wrong FB01 preamble")
                data = None
                while (raw := peer.read_msg()) is not None:
                    cmd = raw.decode("ascii")
                    if cmd.startswith("getvar:"):
                        variable = cmd[7:]
                        val = {
                            "has-slot:vendor_boot": "no" if case.fault == "noslot" else "yes",
                            "current-slot": "b",
                            "slot-count": "2",
                            "max-fetch-size": f"0x{FETCH_LIMIT:x}",
                            f"partition-size:{case.target}": f"0x{len(initial):x}",
                            "max-download-size": "0x800" if case.fault == "small-download" else "0x100000",
                        }.get(variable)
                        if val is None and variable.startswith("is-logical:"):
                            val = "no"
                        peer.write_msg("OKAY" + val if val is not None else "FAILnot supported")
                        continue
                    state["actions"].append(cmd)
                    if cmd.startswith("fetch:"):
                        _, part, offset, count = cmd.split(":")
                        offset, count = int(offset, 16), int(count, 16)
                        if part != case.target or offset != state["read"] or count != min(FETCH_LIMIT, len(initial) - offset):
                            raise ValueError(f"wrong fetch range or slot: {cmd}")
                        piece = initial[offset:offset + count]
                        peer.write_msg(f"DATA{count:08x}")
                        peer.write_msg(piece)
                        state["read"] += len(piece)
                        if case.fault == "fetch-fail" and offset:
                            peer.write_msg("FAILfixture fetch rejected")
                        else:
                            peer.write_msg("OKAY")
                    elif cmd.startswith("download:"):
                        if (expected is None or data is not None or state["read"] != len(initial)
                                or int(cmd.partition(":")[2], 16) != len(initial)):
                            peer.write_msg("FAILfixture refused download before validated full image")
                            continue
                        if case.fault == "short-download":
                            peer.write_msg(f"DATA{len(initial)-1:08x}")
                            if (frame := peer.read_msg()) is not None:
                                state["payload_bytes"] += len(frame)
                                raise ValueError("payload after short DATA acknowledgement")
                            break
                        peer.write_msg(f"DATA{len(initial):08x}")
                        payload = bytearray()
                        while len(payload) < len(initial):
                            frame = peer.read_msg()
                            if not frame or len(frame) > len(initial) - len(payload):
                                raise ValueError("bad repacked payload extent")
                            payload += frame
                        data = bytes(payload)
                        state["payload_bytes"] += len(data)
                        (directory / f"{name}-download.img").write_bytes(data)
                        if data != expected:
                            peer.write_msg("FAILfixture: repack differs from AOSP")
                        elif case.fault == "download-fail":
                            peer.write_msg("FAILfixture download rejected")
                        else:
                            peer.write_msg("OKAY")
                    elif (cmd == f"flash:{case.target}" and data is not None and data == expected
                          and case.diagnostic is None and committed is None):
                        committed = data
                        state["writes"] += 1
                        peer.write_msg("OKAY")
                    else:
                        peer.write_msg("FAILunexpected write or command")
        except (OSError, ValueError) as error:
            state["errors"].append(str(error))

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(3)
        host, port = listener.getsockname()
        argv = [str(binary), "-s", f"tcp:{host}:{port}"]
        if dtb:
            argv += ["--dtb", str(dtb)]
        if case.slot:
            argv += [f"--slot={case.slot}"]
        argv += ["flash", f"{case.partition}:{case.fragment}", str(ramdisk)]
        worker = Thread(target=serve, args=(listener,))
        worker.start()
        try:
            proc = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=9)
        finally:
            worker.join()
    proof.f.close()
    state.update(rc=proc.returncode, written_sha256=digest(committed) if committed else None)
    (directory / f"{name}-stdout").write_bytes(proc.stdout)
    (directory / f"{name}-stderr").write_bytes(proc.stderr)
    (directory / f"{name}-result.json").write_text(json.dumps(state, indent=2) + "\n")
    return state, committed, proc.stderr


def check_run(case, state, committed, stderr, initial, expected):
    fetches = [f"fetch:{case.target}:0x{offset:08x}:0x{min(FETCH_LIMIT, len(initial) - offset):08x}"
               for offset in range(0, len(initial), FETCH_LIMIT)]
    pre_connect = case.fault == "slot-conflict"
    if pre_connect or (case.fault == "noslot" and case.slot):
        fetches = []
    elif case.fault == "fetch-fail":
        fetches = fetches[:2]
    if case.diagnostic is None or case.fault in ("download-fail", "short-download"):
        fetches += [f"download:{len(initial):08x}"]
    if case.diagnostic is None:
        fetches.append(f"flash:{case.target}")
    want_payload = len(initial) if case.diagnostic is None or case.fault == "download-fail" else 0
    if (state["errors"] or state["actions"] != fetches or state["connected"] == pre_connect
            or state["payload_bytes"] != want_payload):
        return f"wrong trace: {state}; expected {fetches}"
    if case.diagnostic is None:
        if state["rc"] or state["writes"] != 1 or committed != expected:
            return f"did not write the byte-exact AOSP image: {state}, {stderr[-200:]!r}"
    elif state["rc"] != 1 or committed is not None or case.diagnostic.encode() not in stderr:
        return f"expected rejection {case.diagnostic!r}: {state}, {stderr[-200:]!r}"
    return None


def run(args):
    args.output.mkdir(mode=0o700)
    binaries = {"rust": args.rust, "reference": args.reference, "c": args.c_fastboot}
    bindings = {
        "binaries": {k: {"path": str(p), "sha256": digest(p.read_bytes())} for k, p in binaries.items() if p is not None},
        "runner_sha256": digest(Path(__file__).read_bytes()),
        "framing_sha256": digest(Path(__file__).with_name("framing.py").read_bytes()),
        "cases": [case.name for case in CASES],
    }
    (args.output / "binding.json").write_text(json.dumps(bindings, indent=2) + "\n")
    failures = 0
    for case in CASES:
        directory = args.output / case.name
        directory.mkdir()
        initial = bytes(input_image(case))
        ramdisk, dtb = make_args(case, directory)
        expected = None
        if case.diagnostic is None or case.fault in ("download-fail", "short-download"):
            reference = directory / "aosp-reference.img"
            reference.write_bytes(initial)
            ref_argv = [str(args.reference), str(reference), case.fragment, str(ramdisk)]
            if dtb:
                ref_argv.append(str(dtb))
            subprocess.run(ref_argv, check=True, timeout=5)
            expected = reference.read_bytes()
            if len(expected) != len(initial) or expected == initial or not expected.endswith(FOOTER):
                raise ValueError(f"{case.name}: C++ reference did not produce the expected kind of image")
        for name, binary in (("c", args.c_fastboot), ("rust", args.rust)):
            # The historical C executable has no vendor_boot --dtb support.
            # Use it for the shared no-DTB, current-slot cases only.
            if binary is None or (name == "c" and (case.dtb or case.diagnostic is not None or case.slot or case.fault)):
                continue
            state, committed, stderr = run_client(binary, name, directory, case, ramdisk, dtb, initial, expected)
            error = check_run(case, state, committed, stderr, initial, expected)
            failures += error is not None
            print(f"{'FAIL' if error else 'PASS'} {name}/{case.name}" + (f": {error}" if error else ""), flush=True)
    return int(failures != 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--c-fastboot", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    for key in ("rust", "reference", "c_fastboot", "output"):
        path = getattr(args, key)
        if path is not None:
            setattr(args, key, path.resolve())
    raise SystemExit(run(args))
