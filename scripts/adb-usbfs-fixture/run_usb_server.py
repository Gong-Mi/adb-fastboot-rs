#!/usr/bin/env python3
"""Run the real adb-rs CLI and server against isolated userspace usbfs URBs.

No kernel USB or physical device is used. PRoot guards both executables' USB
views; the test-only shim accepts ioctls only on the one regular descriptor
file. The peer below independently checks ADB and Shell v2 framing.
"""
import argparse
from collections import deque
import errno
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

ROOTS = {"dev-bus": "/dev/bus", "sys-usb": "/sys/bus/usb", "proc-bus": "/proc/bus"}
if Path("/system/bin/linker64").is_file():
    # Guard Android-specific fallback host-key paths as well as USB nodes.
    ROOTS.update({"sdcard": "/sdcard", "misc-adb": "/data/misc/adb"})
NODE = "usb/249/017"
SERIAL = b"ADB-URB-FIXTURE"
BANNER = b"device::product=private_fixture;features=cmd,abb_exec,shell_v2\0"
DESCRIPTORS = bytes.fromhex(
    "12 01 00 02 00 00 00 40 34 12 78 56 00 01 00 00 01 01 "
    "09 02 20 00 01 01 00 80 32 "
    "09 04 03 00 02 ff 42 01 00 "
    "07 05 83 02 40 00 00 "
    "07 05 04 02 40 00 00"
)
CLAIM, OUT, IN, DISCARD, CLOSED, LEGACY, ALT = range(1, 8)
REMOTE = 79
APK = bytes(range(128))
SPLIT = b"different split fixture"
LOG_SERVICE = b"shell,v2,TERM=xterm,raw:export ANDROID_LOG_TAGS='FixtureTag:I'; exec logcat '-d' 'FixtureTag:I'\0"
REPORT_SERVICE = b"shell,v2,TERM=xterm,raw:bugreport\0"
HOLD_SERVICE = b"exec:hold-fixture\0"
SYNC_SERVICE = b"sync:\0"
STAGING = b"/data/local/tmp/base.apk"
STAGED_INSTALL = b"exec:pm install -r '/data/local/tmp/base.apk'\0"
STAGED_CLEANUP = b"exec:rm '/data/local/tmp/base.apk' </dev/null\0"


def pm(*args):
    return b"\0".join((b"abb_exec:package", *(str(a).encode() for a in args), b""))


INSTALL_SERVICE = pm("install", "-r", "-S", len(APK))
UNINSTALL_SERVICE = pm("uninstall", "org.example.fixture")
SPLIT_CREATE = pm("install-create", "-S", len(APK) + len(SPLIT), "-r")
SPLIT_BASE = pm("install-write", "-S", len(APK), 61, "base.apk", "-")
SPLIT_WRITE = pm("install-write", "-S", len(SPLIT), 61, "split.apk", "-")
SPLIT_COMMIT = pm("install-commit", 61)
INPUTS = {INSTALL_SERVICE: APK, SPLIT_BASE: APK, SPLIT_WRITE: SPLIT}
SYNC_FILES = {b"/remote/.dot": b"dot fixture", b"/remote/sub/a": b"nested file" * 17}


def require(ok, what):
    if not ok:
        raise ValueError(what)


def frame(cmd, source, dest, payload=b""):
    value = int.from_bytes(cmd, "little")
    return struct.pack("<6I", value, source, dest, len(payload), sum(payload), value ^ 0xffffffff) + payload


def shell(tag, payload):
    return struct.pack("<BI", tag, len(payload)) + payload


class Peer:
    def __init__(self, plan, short=False, legacy=False, push=False):
        self.plan = deque(plan)
        self.events = []
        self.errors = []
        self.outcomes = []
        self.claimed = False
        self.closed = threading.Event()
        self.ready = False
        self.pending = deque()
        self.deliver = deque()
        self.header = None
        self.finished = None
        self.host = None
        self.expect_zlp = False
        self.short = short
        self.legacy = legacy
        self.push = push
        self.files = {STAGING: APK} if push else SYNC_FILES
        self.received = bytearray()
        self.sync_runs = 0
        self.sync_seen = []
        self.sync_stream = bytearray()
        self.sync_path = None
        self.sync_done = False
        self.sync_close_at = None
        self.sync_peer_closed = False

    def enqueue(self, cmd, payload=b""):
        packet = frame(cmd, REMOTE, self.host, payload)
        self.pending.extend((packet[:11], packet[11:]))

    def next_reply(self):
        if self.deliver:
            self.enqueue(b"WRTE", self.deliver.popleft())
        elif self.finished != SYNC_SERVICE:
            self.enqueue(b"CLSE")

    def sync(self, payload):
        self.sync_stream.extend(payload)
        while len(self.sync_stream) >= 8:
            cmd, value = struct.unpack_from("<4sI", self.sync_stream)
            n = 0 if cmd in (b"DONE", b"QUIT") else value
            require(n <= 64 * 1024, "oversized SYNC record")
            if len(self.sync_stream) < 8 + n:
                return
            body = bytes(self.sync_stream[8:8+n])
            del self.sync_stream[:8+n]
            require(not self.sync_done, "another SYNC record after terminal response")
            if cmd == b"STAT":
                require(self.push and body == STAGING and not self.sync_seen, "unexpected staging STAT")
                self.enqueue(b"WRTE", b"STAT" + bytes(12))
            elif cmd == b"SEND":
                path, comma, mode = body.rpartition(b",")
                require(self.sync_path is None and path in self.files and path not in self.sync_seen
                        and comma and mode.isdigit(), "bad SYNC SEND")
                self.sync_path = path
                self.received.clear()
            elif cmd == b"DATA":
                require(self.sync_path is not None, "SYNC DATA without SEND")
                self.received.extend(body)
                require(self.files[self.sync_path].startswith(self.received), "wrong SYNC DATA bytes")
            elif cmd == b"DONE":
                require(self.sync_path is not None and self.received == self.files[self.sync_path], "incomplete SYNC file")
                self.sync_seen.append(self.sync_path)
                self.sync_path = None
                if self.sync_runs == 2:
                    self.sync_done = True
                    self.enqueue(b"WRTE", b"FAIL\x06\0\0\0denied")
                else:
                    self.enqueue(b"WRTE", b"OKAY\0\0\0\0")
            elif cmd == b"QUIT":
                require(self.sync_runs == 1 and set(self.sync_seen) == set(self.files) and value == 0, "wrong SYNC QUIT")
                self.sync_done = True
                # Model the daemon closing only after its service has processed
                # QUIT. This is not instant; the successful CLI has to wait.
                self.sync_close_at = time.monotonic() + 0.2
            else:
                raise ValueError(f"unknown SYNC record {cmd!r}")

    def message(self, cmd, source, dest, payload):
        if cmd == b"CNXN":
            require(not self.ready and self.host is None and payload.startswith(b"host::"), "wrong USB CNXN")
            self.ready = True
            raw = frame(b"CNXN", 0x01000001, 1024 * 1024, BANNER)
            self.pending.extend((raw[:7], b"", raw[7:24], raw[24:]))
        elif cmd == b"OPEN":
            require(self.ready and self.host is None and source != 0 and dest == 0, "OPEN outside owned device connection")
            require(self.plan and payload == self.plan.popleft(), f"wrong OPEN: {payload!r}")
            self.host = source
            self.finished = payload
            self.received.clear()
            if payload == REPORT_SERVICE and self.short:
                raise ValueError("unexpected delivered short OPEN")
            self.enqueue(b"OKAY")
            if payload == LOG_SERVICE:
                line = shell(1, b"private log line\n")
                self.deliver.extend((line[:3], line[3:], shell(2, b"private diagnostic\n"), shell(3, b"\0")))
                self.next_reply()
            elif payload in (UNINSTALL_SERVICE, SPLIT_COMMIT, STAGED_INSTALL):
                if payload == STAGED_INSTALL:
                    require(self.outcomes == [SYNC_SERVICE] and self.sync_seen == [STAGING], "pm opened before staging completed")
                self.deliver.append(b"Success\n")
                self.next_reply()
            elif payload == STAGED_CLEANUP:
                require(self.outcomes == [SYNC_SERVICE, STAGED_INSTALL], "cleanup before staged install completed")
                self.next_reply()
            elif payload == SPLIT_CREATE:
                self.deliver.append(b"Success: created install session [61]\n")
                self.next_reply()
            elif payload == REPORT_SERVICE:
                self.deliver.append(shell(1, b"partial report"))
                self.next_reply()  # clean ADB close is still not a Shell v2 exit
            elif payload == SYNC_SERVICE:
                self.sync_runs += 1
                self.sync_seen.clear()
                self.sync_done = False
                self.sync_close_at = None
                self.sync_peer_closed = False
                self.sync_path = None
                self.sync_stream.clear()
            else:
                require(payload in INPUTS or payload == HOLD_SERVICE, "unknown fixture service")
        else:
            require((source, dest) == (self.host, REMOTE), "stream identity changed")
            if cmd == b"WRTE":
                self.enqueue(b"OKAY")
                if self.finished == SYNC_SERVICE:
                    self.sync(payload)
                else:
                    want = INPUTS.get(self.finished)
                    self.received.extend(payload)
                    require(want is not None and want.startswith(self.received), "wrong streamed APK")
                    if self.received == want:
                        self.deliver.append(b"Success\n")
                        self.next_reply()
            elif cmd == b"OKAY":
                require(not payload, "unexpected delayed ACK mode")
                self.next_reply()
            elif cmd == b"CLSE":
                if self.finished == SYNC_SERVICE:
                    require(self.sync_done and not self.sync_stream and self.sync_path is None, "SYNC closed before terminal record")
                    require(self.sync_runs != 1 or self.sync_peer_closed, "CLI closed before daemon's SYNC QUIT shutdown")
                require(not payload and not self.pending, "closed with peer output pending")
                self.outcomes.append(self.finished)
                self.host = None
            else:
                raise ValueError(f"unexpected USB ADB command {cmd!r}")

    def output(self, data):
        if self.expect_zlp:
            require(not data, "missing USB OUT ZLP")
            self.expect_zlp = False
            self.message(*self.header, self.finished_payload)
            self.header = None
            return 0
        if self.header is None:
            require(len(data) == 24, "USB header must be its own OUT URB")
            cmd, source, dest, length, checksum, magic = struct.unpack("<4s5I", data)
            require(magic == int.from_bytes(cmd, "little") ^ 0xffffffff, "bad OUT frame magic")
            if length == 0:
                require(checksum == 0, "bad empty-frame checksum")
                self.message(cmd, source, dest, b"")
            else:
                self.header = (cmd, source, dest)
                self.length, self.checksum = length, checksum
            return len(data)
        require(len(data) == self.length and self.checksum in (0, sum(data)), "wrong OUT payload length/checksum")
        if self.short and self.header[0] == b"OPEN":
            require(self.plan and data == self.plan.popleft() and not self.outcomes, "unexpected short-write target")
            self.outcomes.append(b"short-open")
            return len(data) - 1
        if len(data) % 64 == 0:
            self.expect_zlp = True
            self.finished_payload = data
        else:
            self.message(*self.header, data)
            self.header = None
        return len(data)

    def ioctl(self, op, endpoint, length, data):
        if op == CLAIM:
            require(not self.claimed and endpoint == 3, "wrong or double claim")
            self.claimed = True
            self.closed.clear()
        else:
            require(self.claimed, "URB without fixture claim")
        if op == OUT:
            require(endpoint == 4 and len(data) == length, "wrong OUT endpoint/length")
            return self.output(data), b""
        if op == IN:
            require(endpoint == 0x83 and length % 64 == 0, "wrong IN endpoint/packet alignment")
            if self.sync_close_at is not None and time.monotonic() >= self.sync_close_at:
                self.sync_close_at = None
                self.sync_peer_closed = True
                self.enqueue(b"CLSE")
            if not self.pending:
                return -errno.EAGAIN, b""
            got = self.pending.popleft()
            require(len(got) <= length, "oversized IN completion")
            return len(got), got
        if op == CLOSED:
            require(not self.pending and not self.deliver and not self.expect_zlp, "close before fixture data drained")
            self.claimed = self.ready = False
            self.header = self.host = self.finished = None
        elif op == LEGACY:
            require(self.legacy, "legacy synchronous USB was used")
            return -errno.ENOTTY, b""
        elif op == DISCARD:
            require(endpoint in (4, 0x83), "discard of wrong endpoint")
        elif op != CLAIM:
            raise ValueError(f"unexpected ioctl {op}")
        return 0, b""

    def serve(self, sock):
        with sock:
            while True:
                msg = sock.recv(65549)
                if not msg:
                    break
                op, endpoint, length = struct.unpack_from("!3I", msg)
                try:
                    rc, data = self.ioctl(op, endpoint, length, msg[12:])
                except ValueError as exc:
                    self.errors.append(str(exc))
                    rc, data = -errno.EPROTO, b""
                if rc != -errno.EAGAIN:
                    self.events.append([op, endpoint, length, rc, msg[12:].hex(), data.hex()])
                if op == CLOSED and rc == 0:
                    self.closed.set()
                try:
                    sock.sendall(struct.pack("!i", rc) + data)
                except (BrokenPipeError, ConnectionResetError):
                    break


def in_view(root, binary, shim, rpc_fd, argv):
    require(os.getuid() != 0 and os.geteuid() != 0, "fixture requires non-root")
    for name, guest in ROOTS.items():
        require(os.path.samefile(root / name, guest), f"USB view mismatch: {guest}")
    node = root / "dev-bus" / NODE
    guest_node = Path("/dev/bus") / NODE
    require(stat.S_ISREG(guest_node.stat().st_mode) and os.path.samefile(node, guest_node), "USB fixture node mismatch")
    env = dict(os.environ, HOME=str(root / "home"), TMPDIR=str(root), PATH=str(root / "no-tools"), TERM="xterm", ANDROID_LOG_TAGS="FixtureTag:I",
               ADB_MDNS="0", ADB_EMU="0", ADB_INSTALL_DEFAULT_INCREMENTAL="0", LD_PRELOAD=str(shim),
               ADB_USB_FIXTURE_NODE=str(node), ADB_USB_FIXTURE_RPC=rpc_fd)
    for key in ("ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_PORT", "ANDROID_ADB_SERVER_ADDRESS", "ANDROID_SERIAL",
                "ADB_VENDOR_KEYS", "ANDROID_USER_HOME", "ANDROID_SDK_HOME", "ADB_TRACE"):
        env.pop(key, None)
    os.execve(binary, [binary, *argv], env)


def proot_cmd(root, binary, shim, rpc, args, wrong=False):
    binds = [a for name, path in ROOTS.items()
             for a in ("-b", f"{root / ('wrong' if wrong and name == 'dev-bus' else name)}:{path}")]
    return ["proot", *binds, sys.executable, "-I", "-B", str(Path(__file__).resolve()),
            "--internal-exec", str(root), str(binary), str(shim), str(rpc), *args]


def run_cmd(cmd, env, timeout):
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True, env=env) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
            raise
        return proc.returncode, stdout, stderr


def read_exact(s, n):
    result = bytearray()
    while len(result) < n:
        part = s.recv(n - len(result))
        if not part:
            raise EOFError("smart-socket envelope was truncated")
        result.extend(part)
    return bytes(result)


def query(port, service):
    with socket.create_connection(("127.0.0.1", port), timeout=1) as sock:
        sock.sendall(f"{len(service):04x}".encode() + service)
        tag = read_exact(sock, 4)
        n = int(read_exact(sock, 4), 16)
        return tag, read_exact(sock, n)


def select_usb(sock):
    sock.sendall(b"000ehost:tport:usb")
    require(read_exact(sock, 4) == b"OKAY", "USB tport selection failed")
    return int.from_bytes(read_exact(sock, 8), "little")


def bind_usb(port):
    with socket.create_connection(("127.0.0.1", port), timeout=1) as sock:
        return select_usb(sock)


def request_service(sock, name):
    sock.sendall(f"{len(name):04x}".encode() + name)
    status = read_exact(sock, 4)
    return status, read_exact(sock, int(read_exact(sock, 4), 16)) if status == b"FAIL" else b""


def run(root, binary, shim, mode):
    env = dict(os.environ)
    for key in ("LD_PRELOAD", "LD_AUDIT", "PROOT_BIND", "PROOT_ROOTFS"):
        env.pop(key, None)
    node = root / "dev-bus" / NODE
    node.parent.mkdir(parents=True)
    node.write_bytes(DESCRIPTORS)
    dev = root / "sys-usb/devices/249-1"
    dev.mkdir(parents=True)
    for name, data in {"busnum": b"249\n", "devnum": b"17\n", "serial": SERIAL + b"\n"}.items():
        (dev / name).write_bytes(data)
    for name in ROOTS.keys() | {"home", "no-tools", "wrong"}:
        (root / name).mkdir(exist_ok=True)
    control = run_cmd(proot_cmd(root, root / "must-not-exec", shim, -1, [], wrong=True), env, 10)
    require(control[0] == 2 and b"USB view mismatch: /dev/bus" in control[2], f"bad isolation control: {control!r}")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    legacy = mode == "legacy-red"
    short = mode == "short-open"
    services = {
        "legacy-red": [], "short-open": [REPORT_SERVICE], "identity": [HOLD_SERVICE, LOG_SERVICE],
        "push-install": [SYNC_SERVICE, STAGED_INSTALL, STAGED_CLEANUP],
        "services": [INSTALL_SERVICE, SPLIT_CREATE, SPLIT_BASE, SPLIT_WRITE, SPLIT_COMMIT,
                     UNINSTALL_SERVICE, LOG_SERVICE, REPORT_SERVICE, SYNC_SERVICE, SYNC_SERVICE],
    }[mode]
    peer = Peer(services, short=short, legacy=legacy, push=mode == "push-install")
    link, inherited = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server_args = ["-P", str(port), "server", "nodaemon"]
    results = []
    passed = False
    transport_id = replacement_id = None
    with (root / "server.log").open("wb") as log, inherited:
        with subprocess.Popen(proot_cmd(root, binary, shim, inherited.fileno(), server_args),
                              stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env,
                              pass_fds=(inherited.fileno(),), start_new_session=True) as server:
            inherited.close()
            watcher = threading.Thread(target=peer.serve, args=(link,), daemon=True)
            watcher.start()
            try:
                end = time.monotonic() + 12
                while True:
                    require(server.poll() is None and time.monotonic() < end, "private USB server did not publish the fixture")
                    try:
                        if query(port, b"host:devices") == (b"OKAY", SERIAL + b"\tdevice\n"):
                            break
                    except (OSError, EOFError):
                        pass
                    time.sleep(0.03)
                transport_id = bind_usb(port)
                require(transport_id > 0, "invalid transport ID")
                feature_query = f"host-transport-id:{transport_id}:features".encode()
                capability = query(port, feature_query)
                require(capability[0] == b"OKAY", "transport-scoped capability query failed")
                if not legacy:
                    require(set(capability[1].split(b",")) == {b"cmd", b"abb_exec", b"shell_v2"}, "CNXN features not bound to USB ID")
                def cli(*args, selector=("-d",)):
                    rc, stdout, stderr = run_cmd(proot_cmd(root, binary, shim, -1, ["-P", str(port), *selector, *args]), env, 12)
                    results.append({"args": args, "selector": selector, "rc": rc, "out": stdout.decode(errors="replace"), "err": stderr.decode(errors="replace")})
                    require(b"adb USB fixture:" not in stderr, f"CLI attempted direct USB: {stderr!r}")
                    return rc, stdout, stderr
                report = root / "report"
                report.write_bytes(b"previous report")
                if legacy or short:
                    rc, stdout, err = cli("bugreport", str(report))
                    require(rc == 1 and report.read_bytes() == b"previous report", f"unexpected report result {rc} {stdout!r} {err!r}")
                    if legacy:
                        # Legacy code before the USB port never negotiates shell_v2
                        # up front. exec-out must actually reach its sync BULK ioctl.
                        rc, _, err = cli("exec-out", "cat")
                        require(rc == 1 and any(e[0] == LEGACY for e in peer.events), f"did not reach legacy USB path: {err!r}")
                    else:
                        require(b"USB OUT completion" in err and peer.outcomes == [b"short-open"], f"short OUT not reported: {err!r}")
                        require(sum(e[0] == CLAIM for e in peer.events) == sum(e[0] == CLOSED for e in peer.events) == 1,
                                "short OUT did not close the exclusive owner")
                elif mode == "push-install":
                    apk = root / "base.apk"
                    apk.write_bytes(APK)
                    rc, out, err = cli("install", "--no-incremental", "--no-streaming", str(apk))
                    require(rc == 0 and b"Push install succeeded" in out and peer.outcomes == services, f"push install: {err!r}")
                    require(bind_usb(port) == transport_id
                            and sum(e[0] == CLAIM for e in peer.events) == sum(e[0] == CLOSED for e in peer.events) == 3,
                            "staged transfer and cleanup did not stay on one attachment")
                elif mode == "identity":
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as held:
                        require(select_usb(held) == transport_id, "held transport changed")
                        require(request_service(held, HOLD_SERVICE[:-1]) == (b"OKAY", b""), "cannot hold USB service")
                        rc, out, err = cli("logcat", "-d", "FixtureTag:I")
                        require(rc == 1 and not out and b"USB transport busy" in err, f"second USB owner admitted: {err!r}")
                        held.shutdown(socket.SHUT_WR)
                        require(not held.recv(1), "USB owner did not close")
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as selected:
                        require(select_usb(selected) == transport_id, "concurrent refusal broke selected ID")
                        replacement = node.with_name("replacement")
                        replacement.write_bytes(DESCRIPTORS)
                        require(node.stat().st_ino != replacement.stat().st_ino, "fixture replacement reused inode")
                        replacement.replace(node)
                        tag, detail = request_service(selected, b"exec:must-not-open")
                        require(tag == b"FAIL" and detail, f"old USB selector followed new device: {tag!r} {detail!r}")
                    until = time.monotonic() + 9
                    while replacement_id is None:
                        require(time.monotonic() < until, "replacement was not registered")
                        if query(port, b"host:devices") == (b"OKAY", SERIAL + b"\tdevice\n"):
                            replacement_id = bind_usb(port)
                        else:
                            time.sleep(0.05)
                    require(replacement_id != transport_id, "new attachment reused old ID")
                    rc, out, err = cli("logcat", "-d", "FixtureTag:I")
                    require((rc, out, err) == (0, b"private log line\n", b"private diagnostic\n"), f"replacement failed: {err!r}")
                    require(peer.outcomes == services and sum(e[0] == CLAIM for e in peer.events) == 2,
                            "unexpected claims or service opens across replacement")
                else:
                    apk = root / "base.apk"
                    apk.write_bytes(APK)
                    rc, out, err = cli("install", "--no-incremental", str(apk))
                    require(rc == 0 and b"Streamed install succeeded" in out, f"install failed: {err!r}")
                    split = root / "split.apk"
                    split.write_bytes(SPLIT)
                    rc, out, err = cli("install-multiple", "--no-incremental", str(apk), str(split))
                    require(rc == 0 and b"Install-multiple succeeded" in out, f"split install failed: {err!r}")
                    require(bind_usb(port) == transport_id, "transport ID changed after one completed service")
                    rc, out, err = cli("uninstall", "org.example.fixture", selector=("-s", SERIAL.decode()))
                    require(rc == 0 and b"Uninstalled org.example.fixture" in out, f"uninstall failed: {err!r}")
                    rc, out, err = cli("logcat", "-d", "FixtureTag:I")
                    require((rc, out, err) == (0, b"private log line\n", b"private diagnostic\n"), f"logcat stream wrong: {rc} {out!r} {err!r}")
                    rc, out, err = cli("bugreport", str(report))
                    require(rc == 1 and b"before receiving an exit status" in err and report.read_bytes() == b"previous report", f"bugreport lost exit semantics: {err!r}")
                    tree = root / "sync-input"
                    for name, data in SYNC_FILES.items():
                        f = tree / name.decode().removeprefix("/remote/")
                        f.parent.mkdir(parents=True, exist_ok=True)
                        f.write_bytes(data)
                    rc, out, err = cli("sync", str(tree), "/remote")
                    require(rc == 0 and b"Sync complete" in out, f"sync failed: {rc} {err!r}")
                    require(peer.sync_peer_closed and peer.outcomes[-1:] == [SYNC_SERVICE] and not peer.claimed,
                            "successful CLI returned before the device owner's SYNC shutdown")
                    rc, out, err = cli("sync", str(tree), "/remote")
                    require(rc == 1 and b"denied" in err and b"Sync complete" not in out, f"sync ignored remote failure: {err!r}")
                    # The failing CLI is allowed to return once it sees FAIL.
                    # Join the actual owner-close observation separately.
                    require(peer.closed.wait(2), f"failed SYNC did not close USB owner: {peer.errors!r}")
                    require(peer.outcomes == services, f"unmatched routed services: {peer.outcomes!r}")
                    require(sum(e[0] == CLAIM for e in peer.events) == sum(e[0] == CLOSED for e in peer.events) == len(services),
                            "one USB claim and close per service were not observed")
                    require(any(e[0] == OUT and e[2] == 0 for e in peer.events), "aligned APK did not emit an OUT ZLP")
                require(not peer.plan and not peer.errors, f"fixture mismatch: {peer.plan!r}, {peer.errors!r}")
                require(b"adb USB fixture:" not in (root / "server.log").read_bytes(), "shim rejected an unrecorded ioctl")
                passed = True
            finally:
                if server.poll() is None:
                    os.killpg(server.pid, signal.SIGKILL)
                server.wait(timeout=5)
                watcher.join(5)
                require(not watcher.is_alive(), "fixture peer did not terminate")
                (root / "trace.json").write_text(json.dumps({"mode": mode, "pass": passed, "events": peer.events, "cli": results,
                                                               "transport_id": transport_id, "replacement_id": replacement_id,
                                                               "services": [x.hex() for x in peer.outcomes],
                                                               "errors": peer.errors, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}, indent=2) + "\n")
    print(f"{mode}: verified; trace {root / 'trace.json'}")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--internal-exec":
        try:
            _, _, root, binary, shim, rpc, *argv = sys.argv
            in_view(Path(root), binary, shim, rpc, argv)
        except (ValueError, OSError) as exc:
            print(exc, file=sys.stderr)
            return 2
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--mode", choices=("services", "push-install", "short-open", "identity", "legacy-red"), default="services")
    opts = parser.parse_args()
    binary, root = opts.binary.resolve(strict=True), opts.output.resolve()
    require(binary.is_file() and os.access(binary, os.X_OK), "expected local trusted adb-rs ELF")
    require(all(not any(c in ":!\n\r " for c in str(p)) for p in (binary, root)), "unsafe PRoot bind/preload path")
    root.mkdir(mode=0o700)
    shim = root / "urb_shim.so"
    subprocess.run(["clang", "-Wall", "-Wextra", "-Werror", "-std=c11", "-O2", "-shared", "-fPIC", "-pthread", "-Wl,-z,defs",
                    str(Path(__file__).with_name("urb_shim.c").resolve()), "-o", str(shim)], check=True, timeout=30)
    run(root, binary, shim, opts.mode)
    return 0


if __name__ == "__main__":
    sys.exit(main())
