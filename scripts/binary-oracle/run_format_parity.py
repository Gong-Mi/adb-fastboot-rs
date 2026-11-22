#!/usr/bin/env python3
"""Compare host-generated Fastboot filesystems on private FB01 loopback peers.

Requires trusted C/Rust clients, Android mkfs helpers, and independent
simg2img/e2fsck/fsck.f2fs. Never opens USB, mounts an image or writes a device.
Image UUIDs/timestamps/path text are not a byte-parity contract for mkfs.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys

MIB = 1024 * 1024


@dataclass(frozen=True)
class Case:
    name: str
    args: tuple
    fs: str = "ext4"
    capacity: int = 64 * MIB
    size: int = 64 * MIB
    limit: int = 8 * MIB
    slotted: bool = False
    target: str = "userdata"
    reported_type: str = "ext4"
    fault: str = ""
    marker: str = ""


POSITIVES = (
    Case("ext4", ("format", "userdata")),
    Case("ext4-current-slot-split", ("format", "userdata"), limit=20480,
         slotted=True, target="userdata_b"),
    Case("ext4-size-override", ("format::0x2000000", "userdata"), size=32 * MIB),
    Case("ext4-explicit-type-and-slot", ("--slot", "b", "format:ext4", "userdata"),
         slotted=True, target="userdata_b", reported_type="raw"),
    Case("f2fs", ("format", "userdata"), "f2fs", 128 * MIB, 128 * MIB, reported_type="f2fs"),
    Case("ext4-fs-options", ("--fs-options=casefold,projid", "format", "userdata")),
    Case("f2fs-fs-options", ("format:f2fs", "userdata", "--fs-options=casefold,compress"),
         "f2fs", 128 * MIB, 128 * MIB, reported_type="f2fs"),
)
NEGATIVES = (
    Case("slot-conflict", ("--slot", "a", "format", "userdata_b"), marker="conflicts with --slot=a"),
    Case("unknown-type", ("format:btrfs", "userdata"), marker="unsupported format filesystem"),
    Case("over-capacity", ("format::0x8000000", "userdata"), marker="exceeds partition-size"),
    Case("ambiguous-slot", ("format", "userdata"), fault="ambiguous-slot", marker="invalid has-slot:"),
    Case("bad-block-size", ("format", "userdata"), fault="bad-block-size", marker="invalid erase-block-size"),
    Case("preflight-data", ("format", "userdata"), fault="preflight-data", marker="Data(1)"),
    Case("missing-helper", ("format", "userdata"), fault="missing-helper", marker="no Android ext4 formatter found"),
    Case("helper-fails", ("format", "userdata"), fault="helper-fails", marker="exit status: 17"),
    Case("helper-wrong-span", ("format", "userdata"), fault="helper-wrong-span", marker="geometry does not match"),
    Case("helper-wrong-filesystem", ("format", "userdata"), fault="helper-wrong-filesystem", marker="expected ext4 superblock"),
    Case("no-split-fits", ("format", "userdata"), limit=100, marker="too small"),
    Case("short-negotiation", ("format", "userdata"), fault="short-negotiation", marker="expected DATA"),
    Case("post-data", ("format", "userdata"), fault="post-data", marker="unexpected terminal response"),
    Case("late-flash-fail", ("format", "userdata"), limit=20480, fault="late-flash-fail", marker="fixture write rejected"),
)


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(path):
    with path.open("rb") as file:
        engine = hashlib.sha256()
        while block := file.read(MIB):
            engine.update(block)
        return engine.hexdigest()


def exact(conn, n):
    data = bytearray()
    while len(data) < n:
        try:
            block = conn.recv(n - len(data))
        except ConnectionResetError:
            if not data:
                return None
            raise
        if not block:
            require(not data, "partial TCP frame")
            return None
        data.extend(block)
    return bytes(data)


def read_frame(conn):
    header = exact(conn, 8)
    if header is None:
        return None
    size, = struct.unpack(">Q", header)
    require(0 < size <= 16 * MIB, f"unexpected FB01 frame size {size}")
    data = exact(conn, size)
    require(data is not None, "missing FB01 payload")
    return data


def send(conn, data):
    conn.sendall(struct.pack(">Q", len(data)) + data)


def serve(listener, directory, case):
    trace = {"connected": False, "commands": [], "downloads": [], "writes": []}
    try:
        conn, address = listener.accept()
    except TimeoutError:
        return trace
    with conn:
        trace["connected"] = True
        require(address[0] == "127.0.0.1", f"not a loopback peer: {address}")
        conn.settimeout(20)
        require(exact(conn, 4) == b"FB01", "client did not speak FB01")
        conn.sendall(b"FB01")
        values = {
            "has-slot:userdata": "yes" if case.slotted else "no",
            "current-slot": "_b",
            "slot-count": "2",
            "erase-block-size": "40000" if case.fs == "ext4" else "0",
            "logical-block-size": "1000" if case.fs == "ext4" else "0",
            "max-download-size": f"0x{case.limit:x}",
            f"is-logical:{case.target}": "no",
            f"partition-type:{case.target}": case.reported_type,
            f"partition-size:{case.target}": f"0x{case.capacity:x}",
        }
        if case.fault == "ambiguous-slot":
            values["has-slot:userdata"] = "unknown"
        if case.fault == "bad-block-size":
            values["erase-block-size"] = "C000"
        pending = None
        while (raw := read_frame(conn)) is not None:
            command = raw.decode("ascii")
            trace["commands"].append(command)
            if command.startswith("getvar:"):
                variable = command[7:]
                if case.fault == "preflight-data" and variable == "logical-block-size":
                    send(conn, b"DATA00000001")
                elif variable in values:
                    send(conn, ("OKAY" + values[variable]).encode("ascii"))
                else:
                    send(conn, b"FAILunsupported variable")
            elif command.startswith("download:"):
                require(pending is None, "started another download without completing flash")
                require(len(command) == 17, f"malformed download: {command}")
                size = int(command[9:], 16)
                require(0 < size <= case.limit, f"download {size} exceeds advertised limit {case.limit}")
                if case.fault == "short-negotiation":
                    send(conn, f"DATA{size - 1:08x}".encode("ascii"))
                    trace["after_short"] = read_frame(conn) is not None
                    break
                send(conn, f"DATA{size:08x}".encode("ascii"))
                data = bytearray()
                while len(data) < size:
                    frame = read_frame(conn)
                    require(frame is not None, "incomplete download")
                    data.extend(frame)
                require(len(data) == size, "download exceeded negotiated length")
                path = directory / f"download-{len(trace['downloads']):03}.sparse"
                path.write_bytes(data)
                trace["downloads"].append({"file": path.name, "len": size, "sha256": digest(path)})
                pending = path.name
                send(conn, b"DATA00000001" if case.fault == "post-data" else b"OKAY")
            elif command.startswith("flash:"):
                require(command == f"flash:{case.target}" and pending is not None,
                        f"wrong partition or flash without a complete download: {command}")
                trace["writes"].append(command)
                pending = None
                send(conn, b"FAILfixture write rejected" if case.fault == "late-flash-fail" else b"OKAY")
            else:
                send(conn, b"FAILfixture does not support this operation")
    return trace


def stub_helpers(directory, case, witness):
    script_dir = directory / "test helpers"
    script_dir.mkdir()
    if case.fault == "missing-helper":
        return script_dir
    # Test-only failure producers, not filesystem oracles. The real CLI must
    # consume their exit/image and must remove its private output directory.
    output = b""
    if case.fault.startswith("helper-wrong-"):
        block = bytearray(4096)
        wrong_span = case.fault == "helper-wrong-span"
        if wrong_span:
            block[1080:1082] = b"\x53\xef"
        blocks = case.size // 4096 - int(wrong_span)
        output = (struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, 28, 12, 4096, blocks, 2, 0)
                  + struct.pack("<HHII", 0xCAC1, 0, 1, 4108) + block
                  + struct.pack("<HHII", 0xCAC3, 0, blocks - 1, 12))
    script = script_dir / "mke2fs.android"
    script.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\n"
        f"Path({str(witness)!r}).write_text('called')\n"
        f"Path('format.img').write_bytes(bytes.fromhex({output.hex()!r}))\n"
        f"raise SystemExit({17 if case.fault == 'helper-fails' else 0})\n", encoding="utf-8")
    script.chmod(0o700)
    return script_dir


def run_client(binary, directory, helpers, case):
    directory.mkdir()
    home, tmp = (directory / name for name in ("home", "tmp"))
    home.mkdir()
    tmp.mkdir()
    witness = directory / "helper-called"
    if case.fault == "missing-helper" or case.fault.startswith("helper-"):
        helpers = stub_helpers(directory, case, witness)
    env = os.environ.copy()
    for key in ("ANDROID_SERIAL", "ANDROID_PRODUCT_OUT", "FB_FIXED_PORT", "LD_PRELOAD", "LD_AUDIT"):
        env.pop(key, None)
    env.update(HOME=str(home), TMPDIR=str(tmp), TMP=str(tmp), TEMP=str(tmp), FASTBOOT_FS_TOOLS=str(helpers), LC_ALL="C")
    if case.name == "ext4":
        # Exercise installed-tool discovery on the ordinary CLI route as well
        # as the explicit tool directory used by the remaining cases.
        env.pop("FASTBOOT_FS_TOOLS")
        env["PATH"] = str(helpers) + os.pathsep + env.get("PATH", "")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        argv = [str(binary), "-s", f"tcp:127.0.0.1:{listener.getsockname()[1]}", *case.args]
        with ThreadPoolExecutor(max_workers=1) as pool:
            peer = pool.submit(serve, listener, directory, case)
            with (directory / "client.log").open("wb") as log:
                output = subprocess.run(argv, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                                        stdout=log, stderr=subprocess.STDOUT, timeout=45)
            trace = peer.result()
    trace.update(rc=output.returncode, argv=argv, helper_witness=witness.is_file(),
                 staging_left=sorted(x.name for x in tmp.glob("fastboot-format-*")))
    (directory / "trace.json").write_text(json.dumps(trace, indent=2), encoding="utf-8")
    return trace


def verify_positive(trace, directory, case, label, tools):
    require(trace["rc"] == 0 and not trace["staging_left"], f"format did not complete/clean up: {directory}")
    operations = [c for c in trace["commands"] if not c.startswith("getvar:")]
    require(len(operations) == 2 * len(trace["downloads"]) and trace["downloads"], f"incomplete transaction: {directory}")
    inputs = []
    for i, item in enumerate(trace["downloads"]):
        require(operations[2*i:2*i+2] == [f"download:{item['len']:08x}", f"flash:{case.target}"],
                f"wrong write sequence: {directory}")
        path = directory / item["file"]
        with path.open("rb") as file:
            magic, major, _, _, _, block, blocks, _, _ = struct.unpack("<IHHHHIIII", file.read(28))
        require((magic, major, block, block * blocks) == (0xED26FF3A, 1, 4096, case.size),
                f"sparse geometry mismatch: {directory}")
        inputs.append(path)
    require(case.limit > 20480 or len(inputs) > 1, f"expected split downloads: {directory}")
    raw = directory / "reconstructed.raw"
    subprocess.run([str(tools.simg2img), *map(str, inputs), str(raw)], check=True, timeout=30)
    require(raw.is_file() and not raw.is_symlink() and raw.stat().st_size == case.size, f"wrong reconstructed size: {directory}")
    with raw.open("rb") as file:
        file.seek(1024)
        superblock = file.read(4096)
    if case.fs == "ext4":
        require(superblock[56:58] == b"\x53\xef", f"not ext4: {directory}")
        schema = {
            "blocks": struct.unpack_from("<I", superblock, 4)[0],
            "block_shift": struct.unpack_from("<I", superblock, 24)[0],
            "inode_size": struct.unpack_from("<H", superblock, 88)[0],
            "features": list(struct.unpack_from("<III", superblock, 92)),
            "raid_stride": struct.unpack_from("<H", superblock, 356)[0],
            "raid_stripe_width": struct.unpack_from("<I", superblock, 368)[0],
        }
        require(schema["blocks"] * 4096 == case.size and schema["block_shift"] == 2,
                "ext4 superblock has wrong extent")
        stride = (schema["raid_stride"], schema["raid_stripe_width"])
        # AOSP fs.cpp passes -E twice for casefold; mke2fs.c keeps only the
        # last -E. Rust deliberately combines the options to preserve both.
        expected_stride = (0, 0) if case.name == "ext4-fs-options" and label == "c" else (2, 64)
        require(stride == expected_stride, f"wrong ext4 geometry {stride}, expected {expected_stride}: {directory}")
        if case.name == "ext4-fs-options":
            require(schema["inode_size"] == 512 and schema["features"][1] & 0x20000,
                    "ext4 projid/casefold features not carried by the image")
        argv = [tools.e2fsck, "-fn", raw]
    else:
        require(superblock[:4] == b"\x10\x20\xf5\xf2", f"not f2fs: {directory}")
        schema = {"log_blocksize": struct.unpack_from("<I", superblock, 16)[0]}
        argv = [tools.fsck_f2fs, "--dry-run", "--no-kernel-check", raw]
    before = digest(raw)
    with (directory / "fsck.log").open("wb") as log:
        subprocess.run(list(map(str, argv)), stdout=log, stderr=subprocess.STDOUT, check=True, timeout=30)
    require(digest(raw) == before, f"checker modified {raw}")
    if case.fs == "f2fs":
        log = (directory / "fsck.log").read_text(encoding="utf-8", errors="replace")
        line = next((l for l in log.splitlines() if "superblock features =" in l), None)
        require(line is not None and "[FSCK] other corrupted bugs" in log, f"fsck.f2fs did not check the complete filesystem: {directory}")
        schema["features"] = line.split("=", 1)[1].strip()
        if case.name == "f2fs-fs-options":
            require({"casefold", "compression"} <= set(schema["features"].split()),
                    "f2fs casefold/compression options not carried by the image")
    (directory / "reconstructed.json").write_text(json.dumps({"sha256": before, "size": case.size, "fs": case.fs, "geometry": schema}, indent=2), encoding="utf-8")
    if case.name == "ext4-fs-options":
        # Both values were checked above and retained in reconstructed.json.
        return {k: v for k, v in schema.items() if k not in {"raid_stride", "raid_stripe_width"}}
    return schema


def verify_negative(trace, directory, case):
    log = (directory / "client.log").read_text(encoding="utf-8", errors="replace")
    require(trace["rc"] == 1 and case.marker in log and not trace["staging_left"], f"wrong failure for {case.name}: {trace}\n{log[-700:]}")
    operations = [cmd for cmd in trace["commands"] if not cmd.startswith("getvar:")]
    if case.name in ("slot-conflict", "unknown-type"):
        require(not trace["connected"], f"{case.name}: opened a transport before validation")
    elif case.fault == "short-negotiation":
        require(len(operations) == 1 and not trace["downloads"] and trace.get("after_short") is False,
                "short negotiation was followed by payload/write")
    elif case.fault == "post-data":
        require(len(operations) == 1 and len(trace["downloads"]) == 1 and not trace["writes"],
                "unexpected terminal DATA was followed by flash")
    elif case.fault == "late-flash-fail":
        require(len(operations) == 2 and len(trace["downloads"]) == len(trace["writes"]) == 1,
                "flash rejection was followed by another sparse write")
    else:
        require(not operations, f"{case.name}: write despite failed preflight: {operations}")
    if case.fault.startswith("helper-"):
        require(trace["helper_witness"], f"{case.name}: failure did not reach helper")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("rust", "c", "tools-dir", "mke2fs-conf", "simg2img", "e2fsck", "fsck-f2fs", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args()
    try:
        require(hasattr(os, "geteuid") and os.geteuid() != 0, "run the format oracle unprivileged")
        paths = {k: v.resolve(strict=True) for k, v in vars(args).items() if k != "output"}
        for k, v in paths.items():
            setattr(args, k, v)
        args.output.mkdir(mode=0o700)
        output = args.output.resolve()
        c_dir = output / "c-tools"
        c_dir.mkdir()
        c_binary = c_dir / "fastboot"
        shutil.copy2(args.c, c_binary)
        shutil.copy2(args.mke2fs_conf, c_dir / "mke2fs.conf")
        for tool in ("mke2fs.android", "make_f2fs"):
            shutil.copy2(args.tools_dir / tool, c_dir / tool)
        # AOSP packs the same helper under mke2fs, android-tools may use mke2fs.android.
        (c_dir / "mke2fs").symlink_to("mke2fs.android")
        inputs = [p for k, p in paths.items() if k != "tools_dir"]
        inputs += [c_binary, c_dir / "mke2fs.conf"]
        inputs += [d / name for d in (args.tools_dir, c_dir) for name in ("mke2fs.android", "make_f2fs")]
        (output / "inputs.json").write_text(json.dumps({str(p): digest(p) for p in inputs}, indent=2), encoding="utf-8")
        for case in POSITIVES:
            schemas = []
            for label, binary in (("c", c_binary), ("rust", args.rust)):
                directory = output / f"{label}-{case.name}"
                trace = run_client(binary, directory, args.tools_dir, case)
                schemas.append(verify_positive(trace, directory, case, label, args))
            require(schemas[0] == schemas[1], f"{case.name}: differences in filesystem superblock: {schemas}")
            print(f"PASS C/Rust {case.name}", flush=True)
        for case in NEGATIVES:
            directory = output / f"rust-{case.name}"
            verify_negative(run_client(args.rust, directory, args.tools_dir, case), directory, case)
            print(f"PASS Rust refusal {case.name}", flush=True)
        print(f"format oracle pairs={len(POSITIVES)} refusals={len(NEGATIVES)} evidence={output}")
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"format oracle: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
