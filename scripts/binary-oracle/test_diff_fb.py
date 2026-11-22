#!/usr/bin/env python3
"""Exercise the real Fastboot matrix producer and diff CLI, with no devices."""
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
PRODUCER = HERE / "run_fb_matrix.py"
DIFF = HERE / "diff_fb.py"
CLIENT = HERE / "examples" / "fake_fastboot_client.py"
CASES = ("getvar-version", "getvar-product", "flash-boot", "fetch-boot-out")


def run(script, *args, env):
    return subprocess.run([sys.executable, "-B", str(script), *map(str, args)],
                          env=env, text=True, capture_output=True, timeout=15)


class FastbootGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="diff-fb-")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.env = os.environ.copy()
        cls.env.pop("FB_FIXED_PORT", None)
        cls.env.update(BINARY_ORACLE_WORK=str(cls.root / "work"),
                       PYTHONPYCACHEPREFIX=str(cls.root / "pycache"))
        cls.c, cls.r = cls.root / "c.json", cls.root / "r.json"
        for result in (cls.c, cls.r):
            p = run(PRODUCER, CLIENT, result, *CASES, env=cls.env)
            if p.returncode:
                raise AssertionError(f"matrix producer: {p.stdout}\n{p.stderr}")
        cls.rows = json.loads(cls.r.read_text(encoding="utf-8"))

    def gate(self, c, r, *values, code, contains):
        report = self.root / (self._testMethodName + ".md")
        expect = [arg for value in values for arg in ("--expect", value)]
        p = run(DIFF, c, r, report, *expect, env=self.env)
        self.assertEqual(p.returncode, code, p.stdout + p.stderr)
        self.assertIn(contains, p.stdout + p.stderr)
        self.assertEqual(report.is_file(), code != 2)
        return p

    def rows_with(self, modify):
        rows = copy.deepcopy(self.rows)
        replacement = modify(rows)
        path = self.root / (self._testMethodName + ".json")
        path.write_text(json.dumps(rows if replacement is None else replacement), encoding="utf-8")
        return path

    def strict(self, c, r, code, contains):
        return self.gate(c, r, *(name + "=0" for name in CASES), code=code, contains=contains)

    def test_independent_loopback_records_match(self):
        a = json.loads(self.c.read_text(encoding="utf-8"))
        self.assertNotEqual([x["case_dir"] for x in a], [x["case_dir"] for x in self.rows])
        self.assertEqual([x["case"] for x in self.rows], list(CASES))
        self.strict(self.c, self.r, 0, "identical=4 divergent=0")

    def test_both_sides_omit_a_case(self):
        p = self.rows_with(lambda rows: rows[:-1])
        self.strict(p, p, 2, "missing cases: ['fetch-boot-out']")

    def test_duplicate_record_is_not_merged_into_one(self):
        p = self.rows_with(lambda rows: rows + rows[:1])
        self.strict(self.c, p, 2, "duplicate case: getvar-version")

    def test_extra_record_is_not_ignored(self):
        p = self.rows_with(lambda rows: rows + [{**rows[0], "case": "extra"}])
        self.strict(p, p, 2, "unexpected cases: ['extra']")

    def test_wrong_exit_when_both_sides_agree(self):
        p = self.rows_with(lambda rows: rows[0].update(rc=1))
        self.strict(p, p, 2, "expected exit 0, got 1")

    def test_empty_trace_not_evidence(self):
        p = self.rows_with(lambda rows: rows[0].update(wire=[]))
        self.strict(p, p, 2, "missing FB01 handshake")

    def test_error_record_not_evidence(self):
        p = self.rows_with(lambda rows: rows[0].update(trace_error="injected failed capture"))
        self.strict(self.c, p, 2, "trace error: injected failed capture")

    def test_handshake_and_request_without_terminal_is_not_complete(self):
        p = self.rows_with(lambda rows: rows[0].update(wire=rows[0]["wire"][:-1]))
        self.strict(self.c, p, 2, "no matching Fastboot command captured")

    def test_wire_payload_difference_is_not_ignored(self):
        def mutate(rows):
            event = rows[0]["wire"][-1]
            data = bytes.fromhex(event["hex"])
            self.assertTrue(data.endswith(b"OKAY0.4"))
            data = data[:-1] + b"5"
            event.update(hex=data.hex(), sha256=hashlib.sha256(data).hexdigest())
        p = self.rows_with(mutate)
        self.strict(self.c, p, 1, "| `getvar-version` | wire |")

    def test_full_partition_digest_not_just_printed_prefix(self):
        def mutate(rows):
            image = next(row for row in rows if row["case"] == "flash-boot")["partitions"]["boot_a"]
            digest = image["sha256"]
            image["sha256"] = digest[:-1] + ("1" if digest[-1] == "0" else "0")
        p = self.rows_with(mutate)
        self.strict(self.c, p, 1, "| `flash-boot` | state |")

    def test_successful_fetch_requires_the_complete_independent_fixture_image(self):
        def mutate(rows):
            fetched = rows[-1]["fetched"]
            self.assertEqual(fetched["len"], 4096)
            digest = fetched["sha256"]
            fetched["sha256"] = digest[:-1] + ("1" if digest[-1] == "0" else "0")
        p = self.rows_with(mutate)
        self.strict(p, p, 2, "fetch output does not match the complete fixture image")

    def test_peer_file_digest_is_not_replaced_by_a_matching_wire_trace(self):
        p = self.rows_with(lambda rows: rows[-1].update(fetched=None))
        self.strict(self.c, p, 2, "fetch output does not match the complete fixture image")

    def test_common_remote_failure_cannot_pass_as_successful_getvar(self):
        def mutate(rows):
            event = rows[0]["wire"][-1]
            data = bytes.fromhex(event["hex"])
            self.assertEqual(data[8:], b"OKAY0.4")
            data = data[:8] + b"FAILbad"
            event.update(hex=data.hex(), sha256=hashlib.sha256(data).hexdigest())
        p = self.rows_with(mutate)
        self.strict(p, p, 2, "missing expected terminal OKAY")

    def test_stdout_difference_returns_one_in_strict_mode(self):
        p = self.rows_with(lambda rows: rows[0].update(stdout="0.5\n"))
        self.strict(self.c, p, 1, "| `getvar-version` | stdout |")

    def test_argv_cannot_redirect_to_a_different_peer(self):
        p = self.rows_with(lambda rows: rows[0]["argv"].__setitem__(1, "tcp:127.0.0.1:1"))
        self.strict(self.c, p, 2, "argv/endpoint does not match")

    def test_diagnostic_reports_but_does_not_gate(self):
        p = self.rows_with(lambda rows: rows[0].update(rc=1))
        self.gate(self.c, p, code=0, contains="| `getvar-version` | rc |")

    def test_device_discovery_is_not_a_loopback_case(self):
        out = self.root / "no-device-discovery.json"
        p = run(PRODUCER, CLIENT, out, "devices", env=self.env)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("unknown case(s) requested: devices", p.stderr)
        self.assertFalse(out.exists())

    def test_busy_listener_fails_before_client_start(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            env = dict(self.env, FB_FIXED_PORT=str(listener.getsockname()[1]))
            out = self.root / "no-capture.json"
            p = run(PRODUCER, CLIENT, out, "getvar-version", env=env)
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("before readiness", p.stderr)
            self.assertFalse(out.exists())
            listener.settimeout(0.1)
            with self.assertRaises(TimeoutError):
                listener.accept()


if __name__ == "__main__":
    unittest.main()
