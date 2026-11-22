#!/usr/bin/env python3
"""Exercise a real USB-enabled fastboot-rs CLI against user-space usbfs I/O.

PRoot hides the host USB paths. Descriptor/sysfs reads use ordinary files;
usbfs ioctl results and disposable per-device partitions are modeled, not
kernel USB. Use only locally trusted build artifacts. No root or external
device needed.
"""

import argparse
from collections import deque
import errno
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time


ROOT_VIEWS = {"dev-bus": "/dev/bus", "sys-usb": "/sys/bus/usb", "proc-bus": "/proc/bus"}
PARTITION = "fixture_usbfs"
SHIM = Path(__file__).with_name("usbfs_shim.c")
# USB device, configuration, inactive interface 0, alternate 1, bulk IN/OUT.
# Fastboot ff/42/03 is distinct from ADB (01); avoid the usual 81/02 pair.
DESCRIPTORS = bytes.fromhex(
    "12 01 00 02 00 00 00 40 34 12 78 56 00 01 00 00 01 01 "
    "09 02 29 00 01 01 00 80 32 "
    "09 04 00 00 00 ff 42 03 00 "
    "09 04 00 01 02 ff 42 03 00 "
    "07 05 83 02 40 00 00 "
    "07 05 04 02 40 00 00"
)
PAYLOAD = hashlib.shake_256(b"fastboot usbfs fixture image v1").digest(1024)
OUT_CAP = 256 * 1024
LARGE_PAYLOAD = hashlib.shake_256(b"fastboot usbfs chunk fixture v1").digest(OUT_CAP + len(PAYLOAD))
BOOT_A = b"\xa5" * 4096
BOOT_B = b"\x5a" * 4096
SHORT = 137
CLAIM, CLAIM_FALLBACK, ALT, BULK_IN, BULK_OUT = range(1, 6)
GETVAR = b"getvar:version"
TYPE_QUERY = f"getvar:partition-type:{PARTITION}_a".encode("ascii")
ERASE = f"erase:{PARTITION}_a".encode("ascii")
FLASH = f"flash:{PARTITION}_a".encode("ascii")
CLAIM_ERRORS = {
    "claim-busy": errno.EBUSY,
    "claim-denied": errno.EACCES,
    "claim-disconnected": errno.ENODEV,
    "claim-unsupported": errno.ENOTTY,
    "claim-fallback-denied": errno.ENOTTY,
}
OUT_ERRORS = {
    "flash-zero": 0,
    "flash-disconnect": -errno.ENODEV,
    "flash-interrupted": -errno.EINTR,
    "flash-nomem": -errno.ENOMEM,
    "flash-out-timeout": -errno.ETIMEDOUT,
}
VARS = {
    GETVAR: b"0.4",
    f"getvar:has-slot:{PARTITION}".encode("ascii"): b"yes",
    b"getvar:current-slot": b"a",
    f"getvar:is-logical:{PARTITION}_a".encode("ascii"): b"no",
    f"getvar:partition-size:{PARTITION}_a".encode("ascii"): b"0x1000",
    # Metadata probes may use the base name. The write command must still
    # name a concrete slot; do not let metadata rejection mask transfer bugs.
    f"getvar:is-logical:{PARTITION}".encode("ascii"): b"no",
    f"getvar:partition-size:{PARTITION}".encode("ascii"): b"0x1000",
    b"getvar:max-download-size": b"0x10000000",
    b"getvar:is-userspace": b"no",
}

# Synthetic devices. A is the lower bus/address and must enumerate first, so
# "the CLI operated on the wrong device" failures pin to a specific target.
DEVICE_SPECS = {
    "A": {"node": "usb/249/017", "sysfs": "249-1", "busnum": 249, "devnum": 17, "serial": "FIXTURE-A"},
    "B": {"node": "usb/250/018", "sysfs": "250-1", "busnum": 250, "devnum": 18, "serial": "FIXTURE-B"},
}

SINGLE_DEVICE_CASES = (
    "getvar-short", "getvar-eof", "flash-short", "flash-reject", "select-missing",
    "select-network-conflict", *OUT_ERRORS, "flash-status-timeout", "flash-large",
    *CLAIM_ERRORS, "alt-failure", "probe-disconnected", "probe-unsupported", "probe-data",
)
CANDIDATE_CASES = ("candidate-stable", "candidate-gone", "candidate-replaced",
                   "candidate-serial-changed", "candidate-descriptor-changed")
DUAL_DEVICE_CASES = ("select-a", "select-b", "select-ambiguous", "select-duplicate-serial",
                     *CANDIDATE_CASES)
CASES = SINGLE_DEVICE_CASES + DUAL_DEVICE_CASES
SELECTION_FAILURES = ("select-missing", "select-ambiguous", "select-duplicate-serial",
                      "select-network-conflict")
SELECTION_ERROR_MARKERS = {
    "select-missing": (b"FIXTURE-MISSING", b"no Fastboot USB device"),
    "select-ambiguous": (b"more than one",),
    "select-duplicate-serial": (b"more than one", b"FIXTURE-SAME"),
    "select-network-conflict": (b"network serial", b"tcp:127.0.0.1:5554"),
}


def case_devices(case):
    if case in SINGLE_DEVICE_CASES:
        return [dict(DEVICE_SPECS["A"])]
    if case == "select-duplicate-serial":
        # Both devices advertise the same serial: two matches, no first-pick.
        return [{**DEVICE_SPECS["A"], "serial": "FIXTURE-SAME"},
                {**DEVICE_SPECS["B"], "serial": "FIXTURE-SAME"}]
    if case in DUAL_DEVICE_CASES:
        return [dict(DEVICE_SPECS["A"]), dict(DEVICE_SPECS["B"])]
    raise ValueError(f"unknown case {case}")


def case_payload(case):
    return LARGE_PAYLOAD if case == "flash-large" else PAYLOAD


def case_arguments(case, directory):
    """CLI argv after the global --usb flag (prepended by exec_in_view)."""
    if case == "select-network-conflict":
        return ["-s", "tcp:127.0.0.1:5554", "getvar", "version"]
    if case.startswith(("getvar-", "claim-")) or case == "alt-failure":
        return ["getvar", "version"]
    if case.startswith("probe-"):
        return ["erase", PARTITION]
    image = directory / "input.img"
    image.write_bytes(case_payload(case))
    selector = {
        "select-missing": "FIXTURE-MISSING",
        "select-a": "FIXTURE-A",
        "select-b": "FIXTURE-B",
        "select-duplicate-serial": "FIXTURE-SAME",
    }.get(case)
    if case in CANDIDATE_CASES:
        selector = DEVICE_SPECS["A"]["serial"]
    arguments = ["flash", PARTITION, str(image)]
    if selector:
        arguments = ["-s", selector] + arguments
    return arguments


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def exec_in_view(case_dir, binary, shim, fd, nodes_rel, argv):
    # Run in the same PRoot process tree as the exec, not a separate probe.
    require(os.getuid() != 0 and os.geteuid() != 0, "fixture requires non-root")
    for name, mountpoint in ROOT_VIEWS.items():
        require(os.path.samefile(case_dir / name, mountpoint), f"USB isolation not established: {mountpoint}")
    node_hosts = []
    for rel in nodes_rel.split(":"):
        node = case_dir / "dev-bus" / rel
        view_node = Path("/dev/bus") / rel
        require(stat.S_ISREG(view_node.stat().st_mode) and os.path.samefile(node, view_node),
                f"USB isolation not established: descriptor file {rel}")
        node_hosts.append(node)
    # Do not inherit a serial, home-based auto-connect list, or preloaded shim.
    env = dict(os.environ)
    for key in ("ANDROID_SERIAL", "ANDROID_PRODUCT_OUT"):
        env.pop(key, None)
    env.update(HOME=str(case_dir / "home"), TMPDIR=str(case_dir), LD_PRELOAD=str(shim),
               FASTBOOT_TEST_NODES=":".join(str(n) for n in node_hosts), FASTBOOT_TEST_RPC_FD=fd)
    os.execve(binary, [str(binary), "--usb", *argv], env)


def init_view(case_dir, devices):
    case_dir.mkdir(mode=0o700)
    for spec in devices:
        node = case_dir / "dev-bus" / spec["node"]
        node.parent.mkdir(parents=True, exist_ok=True)
        node.write_bytes(DESCRIPTORS)
        sysfs = case_dir / "sys-usb" / "devices" / spec["sysfs"]
        sysfs.mkdir(parents=True, exist_ok=True)
        for name, value in {"busnum": f"{spec['busnum']}\n", "devnum": f"{spec['devnum']}\n",
                             "serial": f"{spec['serial']}\n"}.items():
            (sysfs / name).write_text(value, encoding="ascii")
    (case_dir / "proc-bus").mkdir(exist_ok=True)
    (case_dir / "home").mkdir(exist_ok=True)


def candidate_paths(directory):
    spec = DEVICE_SPECS["A"]
    return (directory / "dev-bus" / spec["node"],
            directory / "sys-usb" / "devices" / spec["sysfs"] / "serial")


def change_at_discovery(case, directory, proc, deadline):
    node, serial = candidate_paths(directory)
    # The first sysfs serial reader already parsed A's descriptor. A FIFO
    # gives us a rendezvous there without timing the CLI or adding a test hook
    # to it. The original reader receives the old serial on its open fd; a
    # later open sees the regular file installed below.
    while True:
        require(proc.poll() is None and time.monotonic() < deadline,
                "CLI did not reach the candidate discovery rendezvous")
        try:
            writer = os.open(serial, os.O_WRONLY | os.O_NONBLOCK)
            break
        except OSError as error:
            if error.errno != errno.ENXIO:
                raise
            time.sleep(0.005)

    with os.fdopen(writer, "wb") as old_reader:
        before = node.stat()
        original_serial = DEVICE_SPECS["A"]["serial"]
        updated_serial = "FIXTURE-CHANGED" if case == "candidate-serial-changed" else original_serial
        next_serial = serial.with_name("serial-next")
        next_serial.write_text(updated_serial + "\n", encoding="ascii")
        next_serial.replace(serial)
        if case == "candidate-gone":
            node.unlink()
        elif case == "candidate-replaced":
            replacement = directory / "replacement-descriptors"
            replacement.write_bytes(DESCRIPTORS)
            replacement.replace(node)  # Same contents/address; different inode.
        elif case == "candidate-descriptor-changed":
            # Change both packet sizes; the replacement descriptor must still
            # parse and be usable, or the parser would mask the identity check.
            updated = DESCRIPTORS.replace(bytes.fromhex("07 05 83 02 40 00 00"),
                                          bytes.fromhex("07 05 83 02 20 00 00"))
            updated = updated.replace(bytes.fromhex("07 05 04 02 40 00 00"),
                                      bytes.fromhex("07 05 04 02 20 00 00"))
            node.write_bytes(updated)
        after = node.stat() if case != "candidate-gone" else None
        descriptor = node.read_bytes() if after else None
        require(after is None or (before.st_ino != after.st_ino) == (case == "candidate-replaced"),
                "wrong fixture node identity after discovery rendezvous")
        require(after is None or (descriptor != DESCRIPTORS) == (case == "candidate-descriptor-changed"),
                "wrong fixture descriptor after discovery rendezvous")
        old_reader.write((original_serial + "\n").encode("ascii"))
    return {"inode_before": before.st_ino, "inode_after": after.st_ino if after else None,
            "serial_before": original_serial, "serial_after": updated_serial,
            "descriptor_after": digest(descriptor) if after else None}


class Device:
    """Minimal independent bootloader model: data phase is not a command."""

    def __init__(self, case):
        self.case = case
        self.payload = case_payload(case)
        self.download_cmd = f"download:{len(self.payload):08x}".encode("ascii")
        size = 2 * OUT_CAP if case == "flash-large" else len(BOOT_A)
        self.initial_a, self.initial_b = b"\xa5" * size, b"\x5a" * size
        self.claim_attempted = self.claimed = self.alternate = False
        self.waiting_for_payload = self.failed = False
        self.downloaded = bytearray()
        self.pending = deque()
        self.payload_io = []
        self.commands = []
        self.events = []
        self.issues = []
        self.boot_a, self.boot_b = self.initial_a, self.initial_b

    def untouched(self):
        return self.boot_a == self.initial_a and self.boot_b == self.initial_b

    def ioctl(self, op, a, b, timeout, data):
        # ioctl metadata is an independent observable, not supplied by Rust.
        if op == CLAIM:
            require((a, b, timeout) == (0, 0, 0) and not self.claim_attempted,
                    "unexpected disconnect-claim")
            self.claim_attempted = True
            if self.case in CLAIM_ERRORS:
                return -CLAIM_ERRORS[self.case], b""
            self.claimed = True
            return 0, b""
        if op == CLAIM_FALLBACK:
            require((a, b, timeout) == (0, 0, 0) and self.claim_attempted and not self.claimed,
                    "unexpected direct claim")
            if self.case == "claim-unsupported":
                self.claimed = True
                return 0, b""
            original = CLAIM_ERRORS.get(self.case)
            if original is None:
                raise ValueError("direct claim without an injected claim failure")
            return -(errno.EACCES if original == errno.ENOTTY else original), b""
        if op == ALT:
            require(self.claimed and not self.alternate and (a, b, timeout) == (0, 1, 0),
                    "unexpected alternate setting")
            if self.case == "alt-failure":
                return -errno.EIO, b""
            self.alternate = True
            return 0, b""
        require(self.claimed and self.alternate, "bulk before alternate setting")
        if self.failed and self.case == "getvar-eof" and op == BULK_IN:
            self.events.append({"event": "read-after-eof"})
            return -errno.EPIPE, b""
        if self.failed and self.case == "probe-disconnected":
            # Record attempted I/O against the now-detached fixture even if
            # the kernel would refuse it. No replacement device is modeled.
            return -errno.ENODEV, b""
        require(not self.failed, "I/O after terminal device/transfer failure")
        if op == BULK_IN:
            require(a == 0x83 and 0 < b <= 16 * 1024 and timeout > 0, "invalid bulk IN request")
            if not self.pending:
                # Legacy host reads the terminal status after a partial OUT.
                self.events.append({"event": "read-without-status", "received": len(self.downloaded)})
                self.failed = True
                return -errno.ETIMEDOUT, b""
            reply = self.pending.popleft()
            if isinstance(reply, int):
                self.failed = True
                return reply, b""
            require(len(reply) <= b, "host buffers do not hold a complete status")
            if not reply or (reply.startswith(b"FAIL") and self.case != "probe-unsupported"):
                self.failed = True
            return len(reply), reply
        require(op == BULK_OUT and a == 0x04 and 0 < b <= OUT_CAP and timeout > 0,
                "invalid bulk OUT request")
        require(not self.pending, "host sent bytes before reading pending status")
        if self.waiting_for_payload:
            start = len(self.downloaded)
            require(data == self.payload[start:start + OUT_CAP],
                    f"payload request at {start} is not the exact capped suffix")
            if (self.case in OUT_ERRORS or self.case == "flash-short") and start == 0:
                actual = SHORT
            elif self.case == "flash-large" and start == OUT_CAP:
                actual = SHORT
            else:
                actual = OUT_ERRORS.get(self.case, len(data))
            self.payload_io.append({"requested": b, "actual": actual, "sha256": digest(data)})
            if actual <= 0:
                self.failed = True
            else:
                self.downloaded.extend(data[:actual])
            if self.downloaded == self.payload:
                self.waiting_for_payload = False
                if self.case == "flash-reject":
                    self.pending.append(b"FAILfixture rejected download")
                elif self.case == "flash-status-timeout":
                    self.pending.append(-errno.ETIMEDOUT)
                else:
                    self.pending.append(b"OKAY")
        else:
            self.commands.append(data.decode("ascii", errors="backslashreplace"))
            if data in VARS:
                value = VARS[data]
                if data.startswith(b"getvar:partition-size:"):
                    value = f"0x{len(self.initial_a):x}".encode("ascii")
                self.pending.append(b"" if self.case == "getvar-eof" else b"OKAY" + value)
            elif data == TYPE_QUERY and self.case.startswith("probe-"):
                reply = {
                    "probe-disconnected": -errno.ENODEV,
                    "probe-unsupported": b"FAILunsupported",
                    "probe-data": b"DATA00000001",
                }[self.case]
                self.pending.append(reply)
            elif data == ERASE and self.case in ("probe-unsupported", "probe-data"):
                self.boot_a = bytes(len(self.initial_a))
                self.pending.append(b"OKAY")
            elif data == self.download_cmd and not self.downloaded:
                self.waiting_for_payload = True
                self.pending.append(b"DATA" + data.split(b":", 1)[1])
            elif data == FLASH and self.downloaded == self.payload:
                self.boot_a = bytes(self.downloaded) + self.initial_a[len(self.downloaded):]
                self.pending.append(b"OKAY")
            else:
                raise ValueError(f"unexpected command: {data!r}")
            actual = b
        return actual, b""


def check_case(case, devices, rc, stdout, stderr):
    require(b"usbfs fixture:" not in stderr, "ioctl fixture refused a request")
    for device in devices:
        require(not device.issues, f"invalid fixture transcript: {device.issues}")
        require(not device.pending, "host left a status unread")

    if case in CANDIDATE_CASES and case != "candidate-stable":
        prohibit_io = all(not device.events and device.untouched() for device in devices)
        require(prohibit_io, "USB ioctl or partition change after the selected candidate changed")
        require(rc == 1 and b"249/017 disappeared or changed before claim" in stderr,
                f"wrong candidate change diagnostic: rc={rc}, stderr={stderr[:240]!r}")
        return

    if case in SELECTION_FAILURES:
        require(rc == 1, f"selection failure must exit nonzero: rc={rc}, stderr={stderr[:200]!r}")
        for index, device in enumerate(devices):
            require(not device.events and device.untouched(),
                    f"device {index} was touched despite selection failure")
        for marker in SELECTION_ERROR_MARKERS[case]:
            require(marker in stderr, f"missing error context {marker!r}: {stderr[:240]!r}")
        return

    if (case in CLAIM_ERRORS and case != "claim-unsupported") or case == "alt-failure":
        device, = devices
        trace = [(e["op"], e["rc"]) for e in device.events]
        if case == "alt-failure":
            want = [(CLAIM, 0), (ALT, -errno.EIO)]
        elif case == "claim-fallback-denied":
            want = [(CLAIM, -errno.ENOTTY), (CLAIM_FALLBACK, -errno.EACCES)]
        else:
            want = [(CLAIM, -CLAIM_ERRORS[case])]
        require(trace == want, f"claim/alternate failure did not stop at the expected ioctl: {trace}")
        require(rc == 1 and f"(os error {-want[-1][1]})".encode() in stderr,
                f"wrong open failure: rc={rc}, stderr={stderr[:240]!r}")
        require(not device.commands and device.untouched(), "setup failure changed target state")
        return

    active = [d for d in devices if d.events]
    require(len(active) == 1, f"exactly one device must be active, {len(active)} were")
    device = active[0]
    require(device.claimed and device.alternate, "production usbfs path (claim + alternate setting) not reached")
    require(not any(e.get("event") == "read-after-eof" for e in device.events),
            "host read again after zero-length BULK IN")
    require(not any(e.get("event") == "read-without-status" for e in device.events),
            "read before download completed (missing actual short-write suffix)")

    if case.startswith("probe-"):
        expected = [f"getvar:has-slot:{PARTITION}", "getvar:current-slot", TYPE_QUERY.decode()]
        require(device.commands[:3] == expected, "did not reach the optional metadata query")
        statuses = [e for e in device.events if e["op"] == BULK_IN]
        require(len(statuses) >= 3, "did not read the response to the optional metadata query")
        if case == "probe-disconnected":
            require(statuses[2]["rc"] == -errno.ENODEV, "disconnect injection was not consumed")
            require(device.events[-1] is statuses[2] and device.commands == expected,
                    "USB ioctl attempted after the metadata query reported disconnect")
            require(rc == 1 and f"(os error {errno.ENODEV})".encode() in stderr and device.untouched(),
                    f"disconnected session did not stop cleanly: rc={rc}, stderr={stderr[:240]!r}")
        elif case == "probe-data":
            require(statuses[2]["in_hex"] == b"DATA00000001".hex(), "optional DATA was not consumed")
            require(device.events[-1] is statuses[2] and device.commands == expected and device.untouched(),
                    "unexpected DATA allowed further USB I/O or an erase")
            require(rc == 1 and b"Data(1)" in stderr and TYPE_QUERY in stderr,
                    f"wrong optional DATA diagnostic: rc={rc}, stderr={stderr[:240]!r}")
        else:
            require(statuses[2]["in_hex"] == b"FAILunsupported".hex(), "optional FAIL was not consumed")
            require(rc == 0 and device.commands == [*expected, ERASE.decode()],
                    f"optional remote FAIL incorrectly prevented erase: rc={rc}, stderr={stderr[:240]!r}")
            require(device.boot_a == bytes(len(device.initial_a)) and device.boot_b == device.initial_b,
                    "optional remote FAIL case did not erase exactly the selected modeled slot")
        return

    if case.startswith("getvar-") or case == "claim-unsupported":
        require(device.commands == [GETVAR.decode()], "getvar command mismatch")
        if case == "claim-unsupported":
            trace = [(e["op"], e["rc"]) for e in device.events]
            require(trace == [(CLAIM, -errno.ENOTTY), (CLAIM_FALLBACK, 0), (ALT, 0),
                              (BULK_OUT, len(GETVAR)), (BULK_IN, len(b"OKAY0.4"))],
                    f"unsupported claim did not fall back exactly once: {trace}")
        if case == "getvar-eof":
            require(rc == 1 and b"Connection closed by target" in stderr,
                    f"zero-length BULK IN was not treated as EOF: rc={rc}, stderr={stderr[:160]!r}")
        else:
            first = stderr.partition(b"\n")[0]
            require(rc == 0 and stdout == b"" and first == b"version: 0.4",
                    f"short BULK IN corrupted output: rc={rc}, first bytes={first[:32]!r}, length={len(first)}")
        require(device.untouched(), "partition readback mismatch")
        return

    download = device.download_cmd.decode()
    require(device.commands.count(download) == 1, "download negotiation not reached exactly once")
    if case in ("select-a", "select-b", "candidate-stable"):
        expected = int(case == "select-b")
        require(device is devices[expected], f"the CLI operated on the wrong device for {case}")
    if case in ("flash-short", "flash-large", "select-a", "select-b", "candidate-stable"):
        actuals = {"flash-short": [SHORT, len(PAYLOAD) - SHORT],
                   "flash-large": [OUT_CAP, SHORT, len(PAYLOAD) - SHORT]}.get(case, [len(PAYLOAD)])
        require(rc == 0 and device.commands[-1:] == [FLASH.decode()] and device.commands.count(FLASH.decode()) == 1,
                f"no successful flash after complete transfer: rc={rc}, stderr={stderr[:160]!r}")
        want_a = device.payload + device.initial_a[len(device.payload):]
    else:
        require(rc == 1 and device.commands[-1:] == [download],
                f"failure did not stop before flash: rc={rc}, commands={device.commands}")
        want_a = device.initial_a
        if case == "flash-reject":
            actuals = [len(PAYLOAD)]
            require(b"fixture rejected download" in stderr and b"\0" not in stderr,
                    "terminal FAIL was missing or corrupted in CLI diagnostic")
        elif case == "flash-status-timeout":
            actuals = [len(PAYLOAD)]
            last = device.events[-1]
            require((last["op"], last["rc"]) == (BULK_IN, -errno.ETIMEDOUT)
                    and b"status read failed" in stderr and b"timed out" in stderr,
                    f"wrong post-download status failure: {stderr[-240:]!r}")
        else:
            actuals = [SHORT, OUT_ERRORS[case]]
            want_error = OUT_ERRORS[case]
            reason = {
                0: b"USB short write: requested 1024 bytes, transferred 137",
                -errno.ETIMEDOUT: b"timed out",
            }.get(want_error, f"(os error {-want_error})".encode())
            require(b"write to device failed" in stderr and reason in stderr,
                    f"wrong transfer failure diagnostic: {stderr[-240:]!r}")
    require([e["actual"] for e in device.payload_io] == actuals,
            f"wrong payload transfer history: {device.payload_io}")
    require(device.boot_a == want_a and device.boot_b == device.initial_b, "partition readback mismatch")
    for index, other in enumerate(devices):
        if other is not device:
            require(not other.events and other.untouched(), f"non-selected device {index} was touched")


def read_exact(sock, count, deadline, allow_eof=False):
    data = bytearray()
    while len(data) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("fixture I/O deadline expired")
        sock.settimeout(remaining)
        part = sock.recv(count - len(data))
        if not part:
            if not data and allow_eof:
                return None
            raise EOFError("truncated usbfs RPC")
        data.extend(part)
    return bytes(data)


def dispatch(sock, devices, deadline):
    while True:
        header = read_exact(sock, 20, deadline, allow_eof=True)
        if header is None:
            return
        op, node, a, b, timeout = struct.unpack("!5I", header)
        require(node < len(devices), f"unknown fixture device index {node}")
        device = devices[node]
        require(len(device.events) < 100, "too many usbfs requests")
        require(op != BULK_OUT or b <= 256 * 1024, "oversized usbfs RPC")
        request = read_exact(sock, b, deadline) if op == BULK_OUT else b""
        try:
            result, payload = device.ioctl(op, a, b, timeout, request)
        except ValueError as e:
            device.issues.append(str(e))
            result, payload = -errno.EPROTO, b""
        device.events.append({"device": node, "op": op, "a": a, "b": b, "timeout_ms": timeout, "rc": result,
                              "out_hex": request.hex(), "in_hex": payload.hex()})
        sock.sendall(struct.pack("!i", result) + payload)


def proot_command(proot, directory, binary, shim, fd, nodes_rel, arguments, wrong_view=None):
    bindings = [arg for name, virtual in ROOT_VIEWS.items()
                for arg in ("-b", f"{directory / ('wrong-view' if name == wrong_view else name)}:{virtual}")]
    return [proot, *bindings, sys.executable, "-I", "-B", str(Path(__file__).resolve()),
            "--internal-exec", str(directory), str(binary), str(shim), str(fd), nodes_rel, *arguments]


def isolated_env():
    env = dict(os.environ)
    for key in ("LD_PRELOAD", "LD_AUDIT"):
        env.pop(key, None)
    return env


def check_isolation_refusals(proot, output, shim):
    # Even the guard controls bind each USB path to a private tree. They can
    # never reach production CLI execution, because the sentinel doesn't exist.
    directory = output / "isolation-controls"
    init_view(directory, [DEVICE_SPECS["A"]])
    (directory / "wrong-view").mkdir()
    for name, mountpoint in ROOT_VIEWS.items():
        command = proot_command(proot, directory, directory / "must-not-exec", shim, -1,
                                DEVICE_SPECS["A"]["node"], (), name)
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=10, env=isolated_env())
        (directory / f"{name}.stderr").write_bytes(result.stderr)
        message = f"usbfs fixture: USB isolation not established: {mountpoint}\n".encode()
        require(result.returncode == 2 and message in result.stderr.splitlines(keepends=True),
                f"isolation control did not reject {mountpoint}: {result.stderr[:240]!r}")
    print(f"PASS isolation-refusal ({len(ROOT_VIEWS)} wrong private bindings)", flush=True)


def run_case(proot, binary, shim, case, directory):
    specs = case_devices(case)
    init_view(directory, specs)
    discovery = None
    if case in CANDIDATE_CASES:
        _, serial = candidate_paths(directory)
        serial.unlink()
        os.mkfifo(serial, 0o600)
    devices = [Device(case) for _ in specs]
    arguments = case_arguments(case, directory)
    nodes_rel = ":".join(spec["node"] for spec in specs)
    # The child is passed only one end of a new, private socketpair.
    with (directory / "stdout").open("wb") as out, (directory / "stderr").open("wb") as err:
        peer, child = socket.socketpair()
        with peer, child:
            command = proot_command(proot, directory, binary, shim, child.fileno(), nodes_rel, arguments)
            with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                  start_new_session=True, pass_fds=(child.fileno(),), env=isolated_env()) as proc:
                child.close()
                deadline = time.monotonic() + 10
                error = None
                try:
                    if case in CANDIDATE_CASES:
                        discovery = change_at_discovery(case, directory, proc, deadline)
                    dispatch(peer, devices, deadline)
                    proc.wait(timeout=max(0.1, deadline - time.monotonic()))
                except (OSError, EOFError, ValueError, subprocess.TimeoutExpired) as e:
                    error = f"fixture execution: {e}"
                finally:
                    if proc.poll() is None:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        proc.wait()
    stdout = (directory / "stdout").read_bytes()
    stderr = (directory / "stderr").read_bytes()
    if error is None:
        try:
            check_case(case, devices, proc.returncode, stdout, stderr)
        except ValueError as e:
            error = str(e)
    device_views = [{"node": spec["node"], "serial": spec["serial"], "claimed": device.claimed,
                     "commands": device.commands, "payload_io": device.payload_io, "issues": device.issues,
                     "slot_a_sha256": digest(device.boot_a), "slot_b_sha256": digest(device.boot_b),
                     "ioctls": device.events} for spec, device in zip(specs, devices)]
    result = {"case": case, "status": "FAIL" if error else "PASS", "detail": error, "rc": proc.returncode,
              "devices": device_views}
    if discovery is not None:
        result["discovery"] = discovery
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"{result['status']} {case}" + (f": {error}" if error else ""), flush=True)
    return error is not None


def run(binary, output, cases):
    proot = shutil.which("proot")
    require(proot, "proot is required; refusing to run without USB path isolation")
    require(not any(c in ":!" or c.isspace() for c in str(output)), "invalid PRoot/LD_PRELOAD path")
    require(os.getuid() != 0 and os.geteuid() != 0, "fixture requires non-root")
    require(binary.is_file() and os.access(binary, os.X_OK), "expected a trusted, executable fastboot-rs binary")
    require(not binary.stat().st_mode & (stat.S_ISUID | stat.S_ISGID), "fixture refuses setuid/setgid binaries")
    shim = output / "usbfs_shim.so"
    cc = shlex.split(os.environ.get("CC", "cc"))
    require(cc, "CC must select a native C compiler")
    subprocess.run([*cc, "-Wall", "-Wextra", "-Werror", "-std=c11", "-O2", "-shared", "-fPIC",
                    "-Wl,-z,defs", str(SHIM), "-o", str(shim)], check=True, timeout=30)
    binding = {"binary": str(binary), "binary_sha256": digest(binary.read_bytes()),
               "runner_sha256": digest(Path(__file__).read_bytes()), "shim_source_sha256": digest(SHIM.read_bytes()),
               "shim_binary_sha256": digest(shim.read_bytes()), "cases": list(cases), "proot": proot}
    (output / "binding.json").write_text(json.dumps(binding, indent=2) + "\n", encoding="utf-8")
    print(f"fastboot-rs={binary} sha256={binding['binary_sha256']}", flush=True)
    check_isolation_refusals(proot, output, shim)
    failed = sum(run_case(proot, binary, shim, c, output / c) for c in cases)
    print(f"userspace-usbfs executed={len(cases)} failed={failed}")
    return int(failed != 0)


def main():
    if sys.argv[1:2] == ["--internal-exec"]:
        work, binary, shim, fd, nodes_rel, *args = sys.argv[2:]
        exec_in_view(Path(work), Path(binary), Path(shim), fd, nodes_rel, args)
        return 2
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--output", type=Path, help="keep evidence in a new directory")
    parser.add_argument("--case", action="append", choices=CASES)
    args = parser.parse_args()
    cases = args.case or CASES
    require(len(set(cases)) == len(cases), "duplicate fixture case")
    if args.output:
        args.output.mkdir(mode=0o700)
        return run(args.binary.resolve(), args.output.resolve(), cases)
    with tempfile.TemporaryDirectory(prefix="fastboot-usbfs-") as tmp:
        return run(args.binary.resolve(), Path(tmp).resolve(), cases)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        print(f"usbfs fixture: {e}", file=sys.stderr)
        sys.exit(2)
