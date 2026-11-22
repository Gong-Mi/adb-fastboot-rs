"""Exercise the report and strict exit status through their actual CLI."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest


SCRIPT = Path(__file__).with_name("diff_report.py").resolve()
PULL_SHA256 = hashlib.sha256(b"data").hexdigest()


def wire_event(actor, payload):
    return {"conn": 1, "actor": actor, "hex": payload.hex(), "text": payload.decode("ascii")}


def devices():
    return {
        "case": "devices", "argv": ["devices"], "rc": 0,
        "stdout": "emulator-5554\tdevice\n", "stderr": "",
        "wire": [wire_event("host", b"host:devices")],
    }


def pull():
    return {
        "case": "pull", "argv": ["pull", "/data/local/tmp/x", "DST"],
        "rc": 0, "stdout": "", "stderr": "",
        "wire": [wire_event("host", b"host:transport-any"),
                 wire_event("device", b"sync:"), wire_event("sync-path", b"/data/local/tmp/x")],
        "pulled_exists": True, "pulled_sha256": PULL_SHA256,
    }


class OracleGateTest(unittest.TestCase):
    def run_gate(self, c_rows, rust_rows, *flags):
        with tempfile.TemporaryDirectory(prefix="adb-oracle-gate-") as directory:
            work = Path(directory)
            (work / "c.json").write_text(json.dumps(c_rows), encoding="utf-8")
            (work / "rust.json").write_text(json.dumps(rust_rows), encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "c.json", "rust.json", *flags],
                cwd=work, capture_output=True, text=True, timeout=10,
            )

    def assert_rejected(self, result, reason):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(reason, result.stderr + result.stdout)

    def test_matching_complete_roster_passes(self):
        rows = [devices(), pull()]
        r = self.run_gate(rows, list(reversed(rows)), "--expect", "devices=0", "--expect", "pull=0")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("cases=2 identical=2 divergent=0", r.stderr)

    def test_report_mode_still_exits_zero_on_a_difference(self):
        row = devices()
        r = self.run_gate([row], [{**row, "rc": 1}])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("divergent=1", r.stderr)

    def test_common_missing_case_is_not_a_pass(self):
        r = self.run_gate([devices()], [devices()], "--expect", "devices=0", "--expect", "pull=0")
        self.assert_rejected(r, "missing cases: pull")

    def test_empty_inputs_are_not_a_pass(self):
        self.assert_rejected(self.run_gate([], [], "--expect", "devices=0"), "missing cases: devices")

    def test_extra_case_is_not_a_pass(self):
        self.assert_rejected(
            self.run_gate([devices(), pull()], [devices()], "--expect", "devices=0"),
            "unexpected cases: pull",
        )

    def test_duplicate_row_is_not_silently_overwritten(self):
        row = devices()
        self.assert_rejected(
            self.run_gate([row], [row, row], "--expect", "devices=0"), "duplicate case: devices",
        )

    def test_duplicate_expected_case_is_rejected(self):
        row = devices()
        self.assert_rejected(
            self.run_gate([row], [row], "--expect", "devices=0", "--expect", "devices=0"),
            "duplicate expectation: devices",
        )

    def test_both_clients_failing_does_not_pass_a_success_case(self):
        row = {**devices(), "rc": 1}
        self.assert_rejected(self.run_gate([row], [row], "--expect", "devices=0"), "expected exit 0")

    def test_expected_cli_failure_can_pass(self):
        row = {"case": "unknown-command", "argv": ["frobnicate"], "rc": 1,
               "stdout": "", "stderr": "unknown command", "wire": []}
        r = self.run_gate([row], [row], "--expect", "unknown-command=1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("cases=1 identical=1 divergent=0", r.stderr)

    def test_timeout_is_not_an_exit_status(self):
        row = {**devices(), "rc": "TIMEOUT"}
        self.assert_rejected(self.run_gate([row], [row], "--expect", "devices=0"), "expected exit 0")

    def test_mislabeled_case_cannot_pass_with_matching_argv(self):
        row = {**devices(), "argv": ["version"]}
        self.assert_rejected(self.run_gate([row], [row], "--expect", "devices=0"), "argv does not match")

    def test_socket_case_requires_a_nonempty_request_trace(self):
        row = {**devices(), "wire": []}
        self.assert_rejected(self.run_gate([row], [row], "--expect", "devices=0"), "no request captured")

    def test_successful_pull_requires_the_actual_output(self):
        row = pull()
        row.pop("pulled_sha256")
        self.assert_rejected(self.run_gate([row], [row], "--expect", "pull=0"), "pulled_sha256")

    def test_wrong_pull_content_fails_even_when_both_clients_agree(self):
        row = {**pull(), "pulled_sha256": hashlib.sha256(b"bad!").hexdigest()}
        self.assert_rejected(self.run_gate([row], [row], "--expect", "pull=0"), "pull payload digest")

    def test_different_sync_path_is_a_wire_difference(self):
        correct = pull()
        mutant = copy.deepcopy(correct)
        mutant["wire"][-1] = wire_event("sync-path", b"/data/local/tmp/y")
        self.assert_rejected(self.run_gate([correct], [mutant], "--expect", "pull=0"), "wire")

    def test_semantic_hex_output_is_not_normalized_away(self):
        correct = {**devices(), "stdout": "0123456789abcdef\tdevice\n"}
        mutant = {**correct, "stdout": "fedcba9876543210\tdevice\n"}
        self.assert_rejected(self.run_gate([correct], [mutant], "--expect", "devices=0"), "stdout")

    def test_corrupt_trace_is_not_admitted(self):
        row = {**devices(), "trace_error": "malformed server trace line 2"}
        self.assert_rejected(self.run_gate([row], [row], "--expect", "devices=0"), "malformed server trace")

    def test_records_produced_by_the_loopback_runner_reach_the_strict_gate(self):
        # Synthetic client only: neither the system adb nor either product binary is launched.
        # The corrupt capture changes the local file, without changing command, wire, or exit code.
        probe = textwrap.dedent(r'''
            import os
            from pathlib import Path
            import socket
            import struct
            import sys

            kind, remote, output = sys.argv[1:]
            assert kind == "pull"
            with socket.create_connection(("127.0.0.1", int(os.environ["ANDROID_ADB_SERVER_PORT"])), 3) as sock:
                with sock.makefile("rwb", buffering=0) as stream:
                    def read_exact(size):
                        out = bytearray()
                        while len(out) < size:
                            chunk = stream.read(size - len(out))
                            if not chunk:
                                raise EOFError("truncated fixture response")
                            out += chunk
                        return bytes(out)

                    for request in (b"host:transport-any", b"sync:"):
                        sock.sendall(f"{len(request):04x}".encode() + request)
                        assert read_exact(4) == b"OKAY"
                    path = remote.encode()
                    sock.sendall(struct.pack("<4sI", b"RECV", len(path)) + path)
                    tag, size = struct.unpack("<4sI", read_exact(8))
                    assert tag == b"DATA"
                    data = read_exact(size)
                    assert read_exact(8) == b"DONE\x00\x00\x00\x00"
                    sock.sendall(b"QUIT" + b"\x00" * 4)
                    assert stream.read(1) == b"", "fixture should close on QUIT"
            if os.environ["ORACLE_FIXTURE_CORRUPT"] == "yes":
                data += b"x" * 100
            Path(output).write_bytes(data)
        ''')
        with tempfile.TemporaryDirectory(prefix="adb-oracle-runner-") as directory:
            work = Path(directory)
            client = work / "client.py"
            client.write_text(f"#!{sys.executable}\n" + probe, encoding="utf-8")
            client.chmod(0o700)
            observed = []
            for label, corrupt in (("left", "no"), ("right", "no"), ("corrupt", "yes")):
                output = work / f"{label}.json"
                env = {**os.environ, "BINARY_ORACLE_WORK": str(work / label),
                       "ORACLE_FIXTURE_CORRUPT": corrupt}
                run = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT.with_name("run_matrix.py")), str(client),
                     str(output), "pull"], cwd=work, env=env, capture_output=True, text=True, timeout=14,
                )
                self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
                records = json.loads(output.read_text(encoding="utf-8"))
                self.assertEqual([r["case"] for r in records], ["pull"])
                self.assertEqual(records[0]["rc"], 0, records[0]["stderr"])
                expected = b"data" + (b"x" * 100 if corrupt == "yes" else b"")
                self.assertEqual(records[0]["pulled_sha256"], hashlib.sha256(expected).hexdigest())
                observed.append(records)
            left, right, corrupt = observed
            self.assertEqual(self.run_gate(left, right, "--expect", "pull=0").returncode, 0)
            self.assertEqual(left[0]["wire"], corrupt[0]["wire"])
            self.assert_rejected(self.run_gate(left, corrupt, "--expect", "pull=0"), "pull payload digest")


if __name__ == "__main__":
    unittest.main()
