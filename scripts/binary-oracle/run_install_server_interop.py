#!/usr/bin/env python3
"""Interoperability acceptance for install routing over a REAL C adb server.

Composition under test (loopback only, no USB, no real package manager):

    Rust adb-rs --(smart-socket host services + raw forwarding)--> C adb 35.0.2 server
    C adb server --(ADB frames over 127.0.0.1:5555)--> mock adbd (this file)

Why the mock listens on 127.0.0.1:5555: a transport discovered through the
server's loopback emulator band is named "emulator-<port-1>" (client/
transport_local.cpp, getEmulatorSerialString), i.e. a serial WITHOUT a colon.
Only such a serial exercises Rust's explicit-serial server route
(host:tport:serial:<S> -> OKAY + native-endian u64 id -> a second
host-transport-id:<id>:features query socket -> the first device service on
the bound socket -> later services via fresh host:transport-id:<id> sockets).
A "host:port" serial is Rust's direct-adbd selector, and `adb connect`
serials always embed the port, so the emulator band is the only colon-free,
USB-free discovery path. It stays loopback-only and ADB_LOCAL_TRANSPORT_MAX_PORT
shrinks the scan to exactly the mock's port.

Safety gates (all asserted; results land in the evidence directory):
  * uid != 0, so root-owned /dev/bus/usb nodes cannot be opened anyway;
  * ADB_USB=0 -> main.cpp skips usb_init()/libusb::usb_init() entirely;
  * band ports 5557..5585 verified unbound before the server starts;
  * ADB_MDNS=0, ADB_MDNS_AUTO_CONNECT=0; only dotted-quad loopback is used,
    so no DNS and no outbound address is ever contacted;
  * private HOME/TMPDIR/ANDROID_USER_HOME (adbkey material stays inside);
  * a private reserved server port, never 5037;
  * the served "APK" is a deterministic synthetic blob; the mock has no
    package manager, so bytes terminate inside this process.

Exit codes: 0 all checks pass; 1 a check failed; 2 blocked before the
interop could be honestly evaluated (binary/SHA/port/server startup).
"""
import hashlib
import json
import os
import random
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve()
REPO = HERE.parents[2]
DEFAULT_C = Path("/data/data/com.termux/files/home/adb-c-oracle/build/vendor/adb")
EXPECTED_C_SHA256 = "b764dae765da6c8f75fe6fe631f1d80ecf598cb3846211f5a3c8c7bad56fd8b0"
DEFAULT_RUST = REPO / "target/debug/adb-rs"

ADBD_PORT = 5555                      # emulator band -> serial emulator-5554
SERIAL = "emulator-5554"
BAND = range(5557, 5586, 2)           # every other scanned port must be closed
APK_BYTES = 2 * 1024 * 1024 + 512 * 1024 + 4097
PACKAGE = "com.example.loopback.demo"
PROBE_SERVICE = ("abb_exec:settings\0get\0global"
                 "\0enable_adb_incremental_install_default")
DEVICE_BANNER = (b"device::ro.product.name=install-mock;ro.product.model=loopback;"
                 b"ro.product.device=mock;features=cmd,abb_exec,apex,shell_v2,"
                 b"stat_v2,sendrecv_v2\0")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def frame(cmd: bytes, arg0: int, arg1: int, payload: bytes = b"") -> bytes:
    magic = ~int.from_bytes(cmd, "little") & 0xFFFFFFFF
    return struct.pack("<4sIIIII", cmd, arg0, arg1, len(payload),
                       sum(payload) & 0xFFFFFFFF, magic) + payload


def recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        piece = sock.recv(count - len(buf))
        if not piece:
            raise EOFError((len(buf), count))
        buf.extend(piece)
    return bytes(buf)


def recv_msg(sock: socket.socket):
    cmd, arg0, arg1, size, _check, magic = struct.unpack("<4sIIIII", recv_exact(sock, 24))
    assert magic == (~int.from_bytes(cmd, "little") & 0xFFFFFFFF), (cmd, magic)
    assert size <= 1024 * 1024, size
    return cmd, arg0, arg1, recv_exact(sock, size)


class MockAdbd:
    """Device side of the ADB protocol; records every frame and service."""

    def __init__(self, apk_sha: str, apk_size: int):
        self.apk_sha = apk_sha
        self.apk_size = apk_size
        self.lock = threading.Lock()
        self.frames = []
        self.services = []
        self.errors = []
        self.case = "pre"
        self.cnxn_connections = 0
        self.staged = {}

    # -- recording ------------------------------------------------------------
    def log_frame(self, conn_id, direction, cmd, arg0, arg1, payload):
        with self.lock:
            self.frames.append({"t": round(time.time(), 4), "case": self.case,
                                "conn": conn_id, "dir": direction,
                                "cmd": cmd.decode("latin1"), "arg0": arg0,
                                "arg1": arg1, "len": len(payload),
                                "sha256": hashlib.sha256(payload).hexdigest(),
                                "head": payload[:64].hex()})

    def note_service(self, service, **extra):
        with self.lock:
            self.services.append({"t": round(time.time(), 4), "case": self.case,
                                  "service": service, **extra})

    def fail(self, message):
        with self.lock:
            self.errors.append(f"case={self.case}: {message}")

    # -- accept loop -----------------------------------------------------------
    def serve(self, listener):
        conn_id = 0
        while True:
            try:
                conn, addr = listener.accept()
            except OSError:
                return
            conn_id += 1
            if addr[0] != "127.0.0.1":
                self.fail(f"non-loopback peer {addr}")
                conn.close()
                continue
            with self.lock:
                self.cnxn_connections += 1
            conn.settimeout(60)
            try:
                with conn:
                    self.run_transport(conn, conn_id)
            except (EOFError, socket.timeout, OSError) as error:
                # After intentional server shutdown, a clean packet-boundary
                # EOF is expected. Still report a partial frame or earlier EOF.
                if (self.case != "teardown" or not isinstance(error, EOFError)
                        or error.args != ((0, 24),)):
                    self.fail(f"transport connection ended: {error!r}")
            except AssertionError as error:
                self.fail(f"transport protocol assertion: {error!r}")

    # -- one CNXN transport (the C server keeps exactly one) --------------------
    def run_transport(self, conn, conn_id):
        cmd, version, max_payload, banner = recv_msg(conn)
        self.log_frame(conn_id, "in", cmd, version, max_payload, banner)
        assert cmd == b"CNXN", banner[:48]
        self.note_service("CNXN host banner: " + banner.decode(errors="replace"))
        conn.sendall(frame(b"CNXN", 0x01000001, 1 << 20, DEVICE_BANNER))
        self.log_frame(conn_id, "out", b"CNXN", 0x01000001, 1 << 20, DEVICE_BANNER)
        streams = {}
        next_local = 0
        while True:
            cmd, arg0, arg1, body = recv_msg(conn)
            self.log_frame(conn_id, "in", cmd, arg0, arg1, body)
            if cmd == b"OPEN":
                next_local += 1
                stream = self.open_service(body.rstrip(b"\0").decode("latin1", "replace"),
                                           arg0, next_local)
                stream["conn"] = conn
                stream["conn_id"] = conn_id
                streams[arg0] = stream
                conn.sendall(frame(b"OKAY", next_local, arg0))
                self.log_frame(conn_id, "out", b"OKAY", next_local, arg0, b"")
                self.pump(stream)
            elif cmd == b"WRTE":
                stream = streams.get(arg0)
                if stream is None:
                    self.fail(f"WRTE for unknown stream {arg0}")
                    continue
                conn.sendall(frame(b"OKAY", stream["local"], arg0))
                self.log_frame(conn_id, "out", b"OKAY", stream["local"], arg0, b"")
                self.feed(stream, body)
                self.pump(stream)
            elif cmd == b"OKAY":
                # Host-to-device frames carry arg0 = host-local id, so streams
                # (keyed by the host id seen in OPEN) are looked up by arg0.
                stream = streams.get(arg0)
                if stream is not None and stream["awaiting_ack"]:
                    stream["awaiting_ack"] = False
                    self.pump(stream)
            elif cmd == b"CLSE":
                stream = streams.pop(arg0, None)
                # The transport connection must survive per-service closes:
                # every later host:transport-id selection reuses it. Only EOF
                # (kill-server) tears it down. A CLSE answering our own close
                # needs no echo.
                if stream is not None and not stream.get("closed"):
                    conn.sendall(frame(b"CLSE", stream["local"], arg0))
                    self.log_frame(conn_id, "out", b"CLSE", stream["local"], arg0, b"")
            else:
                self.fail(f"unexpected device-bound command {cmd}")

    # -- service dispatch --------------------------------------------------------
    def open_service(self, service, host, local):
        stream = {"host": host, "local": local, "out": [], "close_after": False,
                  "awaiting_ack": False, "buf": bytearray(), "received": bytearray(),
                  "expected": None, "kind": "unknown"}
        if service == PROBE_SERVICE:
            self.note_service("abb_exec settings enable_adb_incremental_install_default")
            stream["kind"] = "probe"
            stream["out"].append(b"0\n")
            stream["close_after"] = True
        elif service.startswith("abb_exec:package\0install\0"):
            args = service.split("\0")
            if args[1:5] != ["install", "-r", "-S", str(self.apk_size)]:
                self.fail(f"install args drifted: {args!r}")
            self.note_service(f"abb_exec package install -r -S {self.apk_size}")
            stream["kind"] = "install-stream"
            stream["expected"] = self.apk_size
            # Closing is armed only once the full -S payload has arrived; the
            # OPEN-time pump must not see an empty out-queue as "done".
            stream["close_after"] = False
        elif service.startswith("abb_exec:package\0uninstall\0"):
            package = service.split("\0")[2]
            if package != PACKAGE:
                self.fail(f"uninstall package {package!r} != {PACKAGE!r}")
            self.note_service(f"abb_exec package uninstall {package}")
            stream["kind"] = "uninstall"
            stream["out"].append(b"Success\n")
            stream["close_after"] = True
        elif service == "sync:":
            self.note_service("sync:")
            stream["kind"] = "sync"
        elif re.fullmatch(r"exec:pm install -r '/data/local/tmp/[^']*'", service):
            path = service.split("'")[1]
            observed = self.staged.get(path)
            if observed != self.apk_sha:
                self.fail(f"exec install of unpushed path {path}: {observed}")
            self.note_service(f"exec pm install {path} staged-sha={observed}")
            stream["kind"] = "exec-pm"
            stream["out"].append(b"Success\n")
            stream["close_after"] = True
        elif re.fullmatch(r"exec:rm '/data/local/tmp/[^']*' </dev/null", service):
            path = service.split("'")[1]
            self.staged.pop(path, None)
            self.note_service(f"exec rm {path}")
            stream["kind"] = "exec-rm"
            stream["close_after"] = True
        else:
            self.fail(f"unexpected device service {service!r}")
            stream["out"].append(b"error: unexpected service\n")
            stream["close_after"] = True
        return stream

    # -- stream payloads -----------------------------------------------------------
    def feed(self, stream, body):
        kind = stream["kind"]
        if kind == "install-stream":
            stream["received"].extend(body)
            if len(stream["received"]) > stream["expected"]:
                self.fail("install stream exceeded the declared -S size")
                return
            if len(stream["received"]) == stream["expected"]:
                digest = hashlib.sha256(bytes(stream["received"])).hexdigest()
                self.note_service(f"install stream complete bytes={stream['expected']} "
                                  f"sha256={digest}")
                if digest != self.apk_sha:
                    self.fail("install stream sha256 != host-side APK")
                stream["out"].append(b"Success\n")
                stream["close_after"] = True
        elif kind == "sync":
            for tag, payload in self.sync_records(stream, body):
                if tag == "STAT":
                    self.note_service(f"sync STAT {payload.decode(errors='replace')}")
                    stream["out"].append(b"STAT" + struct.pack("<III", 0, 0, 0))
                elif tag == "SEND":
                    path, _, mode = payload.partition(b",")
                    stream["sync_path"] = path.decode()
                    if not stream["sync_path"].startswith("/data/local/tmp/"):
                        self.fail(f"sync SEND outside staging: {stream['sync_path']}")
                    stream["sync_mode"] = mode.decode()
                    stream["sync_data"] = bytearray()
                    self.note_service(f"sync SEND {stream['sync_path']} mode={stream['sync_mode']}")
                elif tag == "DATA":
                    stream["sync_data"].extend(payload)
                elif tag == "DONE":
                    data = bytes(stream["sync_data"])
                    digest = hashlib.sha256(data).hexdigest()
                    self.staged[stream["sync_path"]] = digest
                    self.note_service(f"sync DONE path={stream['sync_path']} "
                                      f"mtime={payload} bytes={len(data)} sha256={digest}")
                    if digest != self.apk_sha or len(data) != self.apk_size:
                        self.fail("sync push bytes do not match the host-side APK")
                    stream["out"].append(b"OKAY\0\0\0\0")
                elif tag == "QUIT":
                    if payload or stream["close_after"]:
                        self.fail("malformed or duplicate SYNC QUIT")
                    self.note_service("sync QUIT")
                    # adbd exits file_sync_service on QUIT (Android 17),
                    # without closing the registered device transport.
                    stream["close_after"] = True
                else:
                    self.fail(f"unexpected sync record {tag}")
        elif body:
            self.fail(f"unexpected input bytes on {kind}: {body[:32]!r}")

    @staticmethod
    def sync_records(stream, data):
        stream["buf"].extend(data)
        buf = stream["buf"]
        events = []
        while len(buf) >= 8:
            tag = bytes(buf[:4])
            field = struct.unpack_from("<I", buf, 4)[0]
            if tag == b"DONE":
                del buf[:8]
                events.append(("DONE", field))     # V1: the length word carries mtime
                continue
            assert field <= 1024 * 1024, (tag, field)
            if len(buf) < 8 + field:
                break
            payload = bytes(buf[8:8 + field])
            del buf[:8 + field]
            events.append((tag.decode("latin1"), payload))
        return events

    def pump(self, stream):
        conn, conn_id = stream["conn"], stream["conn_id"]
        while stream["out"] and not stream["awaiting_ack"]:
            payload = stream["out"].pop(0)
            conn.sendall(frame(b"WRTE", stream["local"], stream["host"], payload))
            self.log_frame(conn_id, "out", b"WRTE", stream["local"], stream["host"], payload)
            stream["awaiting_ack"] = True
        if (stream["close_after"] and not stream["out"] and not stream["awaiting_ack"]
                and not stream.get("closed")):
            stream["closed"] = True
            conn.sendall(frame(b"CLSE", stream["local"], stream["host"]))
            self.log_frame(conn_id, "out", b"CLSE", stream["local"], stream["host"], b"")


def smart_request(port: int, service: str, timeout: float = 5.0) -> str:
    payload = service.encode()
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(f"{len(payload):04x}".encode() + payload)
        status = recv_exact(sock, 4)
        length = int(recv_exact(sock, 4), 16)
        data = recv_exact(sock, length) if length else b""
        assert status == b"OKAY", (service, status, data)
        return data.decode(errors="replace")


def devices_lines(port: int):
    return [line for line in smart_request(port, "host:devices-l").splitlines() if line]


def device_is_online(line: str) -> bool:
    fields = line.split()
    return len(fields) >= 2 and fields[0] == SERIAL and fields[1] == "device"


def main():
    c_adb = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else DEFAULT_C
    rust = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else DEFAULT_RUST
    out = Path(sys.argv[3]).resolve() if len(sys.argv) > 3 else (
        REPO / f"target/verification/c-server-interop.{secrets.token_hex(3)}")

    checks = []

    def check(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)[:400]})

    if os.getuid() == 0:
        print("BLOCKED: harness must not run as root (USB-node guard)", file=sys.stderr)
        return 2
    blob = c_adb.read_bytes()
    c_sha = hashlib.sha256(blob).hexdigest()
    if c_sha != EXPECTED_C_SHA256:
        print(f"BLOCKED: C adb sha256 mismatch: {c_sha}", file=sys.stderr)
        return 2
    check("c-binary-sha256", True, c_sha)
    version = subprocess.run([str(c_adb), "version"], capture_output=True, text=True,
                             timeout=10).stdout
    check("c-binary-version-35.0.2", "35.0.2" in version, version.strip())
    if not rust.is_file():
        print(f"BLOCKED: rust binary missing: {rust}", file=sys.stderr)
        return 2
    rust_sha = sha256_file(rust)
    check("rust-binary-sha256", True, rust_sha)

    # Loopback guard: the mock owns 5555 and the rest of the scan band is closed.
    try:
        mock_listener = socket.socket()
        # SO_REUSEADDR only bypasses TIME_WAIT, never a live listener: a real
        # occupant of 5555 still fails the bind below.
        mock_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        mock_listener.bind(("127.0.0.1", ADBD_PORT))
    except OSError as error:
        print(f"BLOCKED: 127.0.0.1:{ADBD_PORT} is not free ({error}); refusing to "
              "displace it for emulator-band discovery", file=sys.stderr)
        return 2
    mock_listener.listen(8)
    occupied = []
    for probe_port in BAND:
        with socket.socket() as sock:
            sock.settimeout(0.3)
            try:
                sock.connect(("127.0.0.1", probe_port))
                occupied.append(probe_port)
            except OSError:
                pass
    if occupied:
        print(f"BLOCKED: emulator-band loopback ports occupied: {occupied}",
              file=sys.stderr)
        return 2
    check("loopback-band-exclusive", True,
          f"only 5555 bound; scan capped by ADB_LOCAL_TRANSPORT_MAX_PORT={ADBD_PORT}")

    with socket.socket() as reserver:
        reserver.bind(("127.0.0.1", 0))
        server_port = reserver.getsockname()[1]
    check("server-port-private", server_port not in (5037, 5555), server_port)

    out.mkdir(parents=0o700, exist_ok=False)
    home = out / "home"
    home.mkdir(mode=0o700)
    (out / "ports.txt").write_text(
        f"c_server_port={server_port}\nadbd_mock_port={ADBD_PORT}\nserial={SERIAL}\n")

    rng = random.Random(20261122)
    apk = out / "base.apk"
    body = (b"ADB-RS INSTALL-ROUTING INTEROP FIXTURE - NOT A REAL PACKAGE\n"
            + rng.randbytes(APK_BYTES - 60))
    apk.write_bytes(body)
    apk_sha = hashlib.sha256(body).hexdigest()
    check("apk-fixture", len(body) == APK_BYTES, f"{apk} sha256={apk_sha} size={APK_BYTES}")

    git = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                         capture_output=True, text=True, timeout=10).stdout.strip()
    status = subprocess.run(["git", "-C", str(REPO), "status", "--short"],
                            capture_output=True, text=True, timeout=10).stdout
    (out / "tree-state.txt").write_text(
        f"baseline={git}\nc_sha256={c_sha}\nrust_sha256={rust_sha}\n"
        f"git status --short:\n{status}")

    mock = MockAdbd(apk_sha, APK_BYTES)
    threading.Thread(target=mock.serve, args=(mock_listener,), daemon=True).start()

    base_env = {k: v for k, v in os.environ.items()
                if not k.startswith(("ADB_", "ANDROID_ADB_", "ANDROID_SERIAL",
                                     "ANDROID_USER_HOME", "ANDROID_SDK_HOME"))}
    server_env = dict(base_env, HOME=str(home), TMPDIR=str(home),
                      ANDROID_USER_HOME=str(home), ADB_USB="0", ADB_MDNS="0",
                      ADB_MDNS_AUTO_CONNECT="0",
                      ADB_LOCAL_TRANSPORT_MAX_PORT=str(ADBD_PORT),
                      ADB_TRACE="all")
    server_log = (out / "server.log").open("xb")
    try:
        daemon = subprocess.Popen([str(c_adb), "-L", f"tcp:{server_port}",
                                   "server", "nodaemon"], env=server_env, cwd=home,
                                  stdin=subprocess.DEVNULL, stdout=server_log,
                                  stderr=server_log)
    except OSError as error:
        print(f"BLOCKED: cannot start C server: {error}", file=sys.stderr)
        return 2

    case_results = {}
    transport_id = None
    features = ""
    fatal = None
    try:
        devices = []
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            assert daemon.poll() is None, "C server died during startup"
            try:
                devices = devices_lines(server_port)
                if any(device_is_online(line) for line in devices):
                    break
            except (OSError, EOFError, AssertionError):
                pass
            time.sleep(0.1)
        single = len(devices) == 1 and device_is_online(devices[0])
        check("c-server-discovers-loopback-mock", single, devices)
        if single:
            for word in devices[0].split():
                if word.startswith("transport_id:"):
                    transport_id = int(word.split(":")[1])
        check("transport-id-assigned", transport_id not in (None, 0), transport_id)

        fd_dir = f"/proc/{daemon.pid}/fd"
        observed_fds = {}
        vanished = []
        for fd in sorted(os.listdir(fd_dir), key=int):
            try:
                observed_fds[fd] = os.readlink(f"{fd_dir}/{fd}")
            except FileNotFoundError:
                # Device-readiness query sockets can close between enumeration
                # and readlink. Preserve the observation without losing the run.
                vanished.append(fd)
        assert daemon.poll() is None and observed_fds, "C server disappeared during FD inspection"
        (out / "server-fds.txt").write_text("\n".join(
            [f"{fd} -> {target}" for fd, target in observed_fds.items()]
            + [f"{fd} -> (closed during enumeration)" for fd in vanished]))
        targets = list(observed_fds.values())
        check("server-opens-no-usb-nodes",
              not any("bus/usb" in target or "usb" in target.lower().split("/")[-1]
                      for target in targets),
              "see server-fds.txt")

        features = smart_request(server_port,
                                 f"host-transport-id:{transport_id}:features").strip("\0")
        check("features-roundtrip",
              all(feature in features.split(",") for feature in
                  ("cmd", "abb_exec", "shell_v2")), features)

        def run_case(name, args, expect, timeout=120):
            mock.case = name
            argv = [str(rust), "-P", str(server_port), "-s", SERIAL] + args
            (out / f"{name}.command").write_text(" ".join(argv) + "\n")
            try:
                result = subprocess.run(argv, env=dict(base_env, HOME=str(home)),
                                        cwd=home, capture_output=True, text=True,
                                        timeout=timeout)
            except subprocess.TimeoutExpired:
                check(f"{name}:rc", False, f"timeout after {timeout}s")
                case_results[name] = {"argv": argv[1:], "rc": "timeout"}
                return
            (out / f"{name}.rc").write_text(f"{result.returncode}\n")
            (out / f"{name}.log").write_text(
                f"rc={result.returncode}\nstdout:\n{result.stdout}\n"
                f"stderr:\n{result.stderr}\n")
            case_results[name] = {"argv": argv[1:], "rc": result.returncode,
                                  "stdout": result.stdout, "stderr": result.stderr}
            check(f"{name}:rc", result.returncode == 0,
                  f"rc={result.returncode} stderr={result.stderr.strip()[:300]}")
            entries = [e for e in mock.services if e["case"] == name]
            for label, ok in expect(entries, result):
                check(f"{name}:{label}", ok)
            after = devices_lines(server_port)
            check(f"{name}:device-still-single",
                  len(after) == 1 and device_is_online(after[0]), after)

        def expect_install(entries, result):
            services = [e["service"] for e in entries]
            return [
                ("probe-service-served", any(s.startswith("abb_exec settings")
                                             for s in services)),
                ("install-service", any(s.startswith("abb_exec package install")
                                        for s in services)),
                ("stream-full-apk-sha", any(s.startswith("install stream complete")
                                            and f"sha256={apk_sha}" in s for s in services)),
                ("stdout", "Performing Streamed Install" in result.stdout
                           and "[adb-rs] Streamed install succeeded" in result.stdout),
                ("no-push-fallback", "Performing Push Install" not in result.stdout),
                ("order-probe-then-install",
                 [i for i, s in enumerate(services) if s.startswith(("abb_exec settings",
                                                                     "abb_exec package install"))]
                 == [0, 1]),
            ]

        def expect_uninstall(entries, result):
            services = [e["service"] for e in entries]
            return [
                ("uninstall-service", any(
                    s.startswith(f"abb_exec package uninstall {PACKAGE}") for s in services)),
                ("stdout", result.stdout.startswith("Success")
                           and f"Uninstalled {PACKAGE}" in result.stdout),
            ]

        def expect_push(entries, result):
            services = [e["service"] for e in entries]
            return [
                ("sync-opened", "sync:" in services),
                ("stat-answered", any(s.startswith("sync STAT") for s in services)),
                ("pushed-full-apk-sha", any(s.startswith("sync DONE")
                                            and f"sha256={apk_sha}" in s for s in services)),
                ("sync-quit-before-pm", "sync QUIT" in services and any(
                    s.startswith("exec pm install") for s in services[services.index("sync QUIT") + 1:])),
                ("exec-pm", any(s.startswith("exec pm install") for s in services)),
                ("exec-rm", any(s.startswith("exec rm") for s in services)),
                ("stdout", "Performing Push Install" in result.stdout
                           and "[adb-rs] Push install succeeded" in result.stdout),
            ]

        run_case("install-stream-auto", ["install", str(apk)], expect_install)
        run_case("uninstall-auto", ["uninstall", PACKAGE], expect_uninstall)
        run_case("install-push",
                 ["install", "--no-streaming", "--no-incremental", str(apk)], expect_push)

        check("single-adbd-connection", mock.cnxn_connections == 1,
              f"connections={mock.cnxn_connections}; a second one would prove "
              "something bypassed the C server and dialed adbd directly")
        check("mock-no-errors", not mock.errors, mock.errors)
        check("server-kept-one-device", len(devices_lines(server_port)) == 1,
              devices_lines(server_port))
    except Exception as error:
        import traceback
        fatal = f"{type(error).__name__}: {error}"
        (out / "fatal-traceback.txt").write_text(traceback.format_exc())
        check("fatal", False, fatal)
    finally:
        mock.case = "teardown"  # post-run EOF on the killed transport is expected
        daemon.terminate()
        try:
            daemon.wait(timeout=6)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait(timeout=6)
        server_log.close()
        mock_listener.close()

    for name in case_results:
        print(f"[{name}] services: "
              f"{[e['service'] for e in mock.services if e['case'] == name]}")

    passed = all(item["ok"] for item in checks)
    summary = {
        "c_adb": str(c_adb), "c_sha256": c_sha, "rust_adb": str(rust),
        "rust_sha256": rust_sha, "git_baseline": git, "evidence": str(out),
        "c_server_port": server_port, "adbd_loopback_port": ADBD_PORT,
        "serial": SERIAL, "c_server_transport_id": transport_id,
        "apk": {"path": str(apk), "size": APK_BYTES, "sha256": apk_sha},
        "isolation": {
            "uid_nonroot": True, "ADB_USB": "0",
            "ADB_LOCAL_TRANSPORT_MAX_PORT": str(ADBD_PORT),
            "ADB_MDNS": "0", "ADB_MDNS_AUTO_CONNECT": "0",
            "ADB_EMU": ("loopback emulator scan enabled on purpose: it is the only "
                        "colon-free (explicit-serial) discovery path without USB; "
                        "scan capped to the mock port, band verified exclusive"),
            "HOME": str(home),
            "device": "mock adbd; no package manager exists, bytes never install",
        },
        "server_features_reply": features,
        "fatal": fatal,
        "cases": case_results, "checks": checks, "mock_errors": mock.errors,
        "pass": passed,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    with (out / "adbd_frames.jsonl").open("w") as handle:
        for entry in mock.frames:
            handle.write(json.dumps(entry) + "\n")
    with (out / "adbd_services.jsonl").open("w") as handle:
        for entry in mock.services:
            handle.write(json.dumps(entry) + "\n")
    print(json.dumps({"pass": passed, "evidence": str(out),
                      "failed_checks": [c["name"] for c in checks if not c["ok"]]},
                     indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
