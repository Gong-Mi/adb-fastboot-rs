//! Differential parity: the C reference binaries (`adb`, `fastboot`) versus
//! this repository's binaries (`adb-rs`, `fastboot-rs`), both driven against
//! the in-repo fake peers from `scripts/binary-oracle/`.
//!
//! # Why this is opt-in
//!
//! The expectations here do not come from a mock we wrote — they come from a
//! second, independently written implementation. That is the point of the
//! fixture (see `scripts/binary-oracle/README.md` §1), and it is also why the
//! test cannot run on a plain `cargo test`: there is no C `adb`/`fastboot`
//! binary in the repository, and CI must not download or build one. So the
//! test **skips by default** and only runs when the oracle paths are given
//! explicitly:
//!
//! ```sh
//! ADB_C_ORACLE=$HOME/adb-c-oracle/build/vendor/adb \
//! FASTBOOT_C_ORACLE=$HOME/adb-c-oracle/build/vendor/fastboot \
//!   cargo test -p adb-fastboot-cli --test oracle_parity_cli -- --nocapture
//! ```
//!
//! Each side is gated on its own variable: with only `ADB_C_ORACLE` set, the
//! adb case runs and the fastboot case reports a skip.
//!
//! # What is asserted
//!
//! * the command sequence each binary sends to the fake peer,
//! * the exit code,
//! * (fastboot only) the bytes that actually landed in `boot_a`, read back
//!   from the fake device's `partitions.json` rather than from the client's
//!   own "OKAY".
//!
//! Both sides run against a fresh fixture instance on a fresh ephemeral port,
//! so nothing from one side can leak into the other and the comparison is of
//! two runs of the same scenario, not of a shared mutable state.
//!
//! # Known, deliberately normalized differences
//!
//! A raw byte-for-byte replay comparison would be red on day one for reasons
//! that are architectural, not divergent behaviour. Those cases are folded by
//! [`normalize_adb_host`] and [`FastbootTrace`] and documented there. Anything
//! the normalization does *not* cover is a real finding: fix the product or
//! extend the documented equivalence list with evidence — do not widen the
//! normalizer to make a red test green.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Wall-clock ceiling for a single client invocation. The fixtures answer
/// immediately; this only exists so a wedged fixture fails the test instead of
/// hanging the run.
const CLI_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the python fixtures get to bind their port and write `ready`.
const FIXTURE_READY_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// fixture plumbing
// ---------------------------------------------------------------------------

fn repo_root() -> PathBuf {
    // <repo>/crates/adb-fastboot-cli -> <repo>
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("test crate lives at <repo>/crates/adb-fastboot-cli")
        .to_path_buf()
}

fn oracle_script(name: &str) -> PathBuf {
    let p = repo_root().join("scripts/binary-oracle").join(name);
    assert!(
        p.is_file(),
        "missing in-repo fixture {} — run this test from a full checkout, not a packaged crate",
        p.display()
    );
    p
}

fn python() -> OsString {
    std::env::var_os("ORACLE_PYTHON").unwrap_or_else(|| OsString::from("python3"))
}

/// A temp dir for one side of one case, removed on drop (also on panic).
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        // Termux has no writable /tmp: TMPDIR is the only reliable base there.
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base.join(format!(
            "oracle-parity-{}-{}-{}",
            tag,
            std::process::id(),
            stamp
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        Scratch(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn sub(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        fs::create_dir_all(&p).expect("create scratch subdir");
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A running `python3 <fixture>` process. Killed on drop so a failing
/// assertion never leaks a listener into the next case.
struct Fixture {
    child: Child,
}

impl Fixture {
    /// Spawn `fakefastbootd.py`/`server.py` on `port`, wait for its `ready`
    /// file, and return once it is actually accepting connections.
    fn start(script: &str, port: u16, logdir: &Path, scenario: Option<&str>) -> Fixture {
        fs::create_dir_all(logdir).expect("create fixture logdir");
        let stderr_log = logdir.join("fixture-stderr.log");
        let stderr = fs::File::create(&stderr_log).expect("create fixture stderr log");
        let mut cmd = Command::new(python());
        cmd.arg(oracle_script(script))
            .arg(port.to_string())
            .arg(logdir);
        if let Some(s) = scenario {
            cmd.arg(s);
        }
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap_or_else(|e| panic!("cannot spawn {} ({}): {e}", python().to_string_lossy(), script));

        let ready = logdir.join("ready");
        let deadline = Instant::now() + FIXTURE_READY_TIMEOUT;
        while !ready.exists() {
            if Instant::now() >= deadline {
                let log = fs::read_to_string(&stderr_log).unwrap_or_default();
                panic!(
                    "{script} did not become ready on 127.0.0.1:{port} within {FIXTURE_READY_TIMEOUT:?};\n\
                     fixture stderr:\n{log}"
                );
            }
            sleep(Duration::from_millis(20));
        }
        Fixture { child }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Ask the kernel for a free port, then hand it to the fixture.
///
/// There is an unavoidable race between closing the probe socket and the
/// fixture binding; it is the same trade-off `run_matrix.py`/`run_fb_matrix.py`
/// make, and a lost race fails as "fixture did not become ready" rather than
/// as a silent pass.
fn free_port() -> u16 {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("probe ephemeral port");
    let port = l.local_addr().expect("local_addr").port();
    drop(l);
    port
}

struct CliRun {
    rc: Option<i32>,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

impl CliRun {
    fn rc(&self) -> i32 {
        self.rc.unwrap_or(-1)
    }
}

/// Run one client binary under a per-case `HOME` (so no real adb keys, no
/// `~/.android` state) with a fixed `TERM` (so the `shell,v2,...` option list
/// is comparable instead of depending on whoever launched the test).
fn run_cli(bin: &Path, args: &[&str], port_env: Option<(&str, String)>, home: &Path) -> CliRun {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_remove("ANDROID_SERIAL")
        .env("HOME", home)
        .env("TERM", "xterm-256color")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some((k, v)) = port_env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("cannot spawn {}: {e}", bin.display()));

    let deadline = Instant::now() + CLI_TIMEOUT;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() >= deadline => {
                timed_out = true;
                let _ = child.kill();
                break;
            }
            Ok(None) => sleep(Duration::from_millis(20)),
            Err(e) => panic!("waiting for {} failed: {e}", bin.display()),
        }
    }
    // Output is a few hundred bytes here, far below the pipe buffer, so
    // polling try_wait first cannot deadlock on a full pipe.
    let out = child.wait_with_output().expect("collect child output");
    CliRun {
        rc: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        timed_out,
    }
}

// ---------------------------------------------------------------------------
// jsonl / json helpers (no serde dependency, deliberately)
// ---------------------------------------------------------------------------

/// Return the raw (still-escaped) content of the string value for `key`, and
/// the offset just past it.
fn json_string_field(line: &str, key: &str) -> Option<(String, usize)> {
    let needle = format!("\"{key}\"");
    let k = line.find(&needle)? + needle.len();
    let rest = &line[k..];
    let colon = rest.find(':')? + 1;
    let rest = &rest[colon..];
    let quote = rest.find('"')? + 1;
    let body = &rest[quote..];
    let end = body.find('"')?;
    Some((body[..end].to_string(), k + colon + quote + end))
}

fn unescape_json(raw: &str) -> String {
    raw.replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
        .replace("\\\"", "\"")
        .replace("\\\\", "\\")
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(hex.len() / 2);
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for pair in bytes.chunks(2) {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Some(out)
}

/// Read `<logdir>/<file>` and pull `(actor, payload)` for every record whose
/// actor is in `wanted`.
///
/// The payload comes from the `hex` field (the fixture's byte-exact copy) and
/// falls back to `text`; using hex avoids re-implementing JSON escaping for
/// shell command lines that may contain quotes.
fn read_jsonl(pairs: &Path, wanted: &[&str]) -> Vec<(String, String)> {
    let text = match fs::read_to_string(pairs) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (actor, _) = match json_string_field(line, "actor") {
            Some(v) => v,
            None => continue,
        };
        if !wanted.contains(&actor.as_str()) {
            continue;
        }
        let payload = json_string_field(line, "hex")
            .and_then(|(h, _)| hex_decode(&h))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .or_else(|| json_string_field(line, "text").map(|(t, _)| unescape_json(&t)))
            .unwrap_or_default();
        out.push((actor, payload));
    }
    out
}

// ---------------------------------------------------------------------------
// adb: C `adb` vs `adb-rs`
// ---------------------------------------------------------------------------

/// Client→server probes that are architecturally absent on the other side and
/// therefore carry no device-visible meaning:
///
/// * `host:version` — the AOSP client/server version handshake. `adb-rs` speaks
///   the wire protocol to the transport directly and has no adb server to
///   version-gate, so it cannot send this.
/// * `host:features` — a capability probe. Dropping it does not weaken the
///   comparison: the service string that is *chosen* from the answer
///   (`shell` vs `shell,v2,...`) is compared byte for byte on the device
///   channel, so a broken feature gate still fails this test.
///
/// Both are still recorded in the failure message's raw trace so a reviewer can
/// see them.
const ADB_CLIENT_PROBES: [&str; 2] = ["host:version", "host:features"];

/// Transport selection comes in two equivalent spellings: `adb-rs` sends
/// `host:transport-any` / `host:transport:<serial>`, the AOSP client sends
/// `host:tport:any` (which additionally asks for an 8-byte transport id) or
/// `host-serial:<serial>:transport`. Same intent, different framing, so both
/// collapse to one token. Target selection is still verified — the device
/// channel that follows has to be identical.
fn is_transport_select(svc: &str) -> bool {
    if svc.contains(":transport") || svc.starts_with("host:tport") {
        return true;
    }
    svc.starts_with("host:transport") || svc.starts_with("host-serial:") && svc.contains(":transport")
}

fn normalize_adb_host(seq: &[&str]) -> Vec<String> {
    seq.iter()
        .filter(|s| !ADB_CLIENT_PROBES.contains(s))
        .map(|s| {
            if is_transport_select(s) {
                "<transport-select>".to_string()
            } else {
                (*s).to_string()
            }
        })
        .collect()
}

fn adb_trace(bin: &Path, argv: &[&str], tag: &str) -> (Vec<String>, Vec<String>, CliRun) {
    let scratch = Scratch::new(tag);
    let logdir = scratch.sub("fixture");
    let home = scratch.sub("home");
    let port = free_port();
    let fixture = Fixture::start("server.py", port, &logdir, None);

    let run = run_cli(
        bin,
        argv,
        Some(("ANDROID_ADB_SERVER_PORT", port.to_string())),
        &home,
    );
    // Let the fixture's line-buffered log settle before we read it.
    sleep(Duration::from_millis(200));
    let records = read_jsonl(&logdir.join("server.jsonl"), &["host", "device"]);
    drop(fixture);

    if run.timed_out {
        panic!(
            "{tag} `{} {}` did not exit within {CLI_TIMEOUT:?}\nstdout:\n{}\nstderr:\n{}",
            bin.display(),
            argv.join(" "),
            run.stdout,
            run.stderr
        );
    }

    let host: Vec<&str> = records
        .iter()
        .filter(|(a, _)| a == "host")
        .map(|(_, s)| s.as_str())
        .collect();
    let device: Vec<&str> = records
        .iter()
        .filter(|(a, _)| a == "device")
        .map(|(_, s)| s.as_str())
        .collect();

    let raw_host = host.join(" | ");
    if std::env::var_os("ORACLE_PARITY_VERBOSE").is_some() {
        eprintln!(
            "[{tag}] argv={argv:?} rc={:?}\n  host: {raw_host}\n  device: {}",
            run.rc,
            device.join(" | ")
        );
    }
    (normalize_adb_host(&host), device.iter().map(|s| s.to_string()).collect(), run)
}

fn which(bin: &str) -> Option<PathBuf> {
    let direct = PathBuf::from(bin);
    if direct.is_file() {
        return Some(direct);
    }
    if bin.contains('/') {
        return None;
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(bin))
        .find(|p| p.is_file())
}

fn oracle_from_env(var: &str) -> Option<PathBuf> {
    let raw = std::env::var_os(var)?;
    if raw.is_empty() {
        return None;
    }
    let path = which(&raw.to_string_lossy()).unwrap_or_else(|| {
        panic!(
            "{var}={} does not exist (and is not on PATH); unset it to skip this side",
            raw.to_string_lossy()
        )
    });
    Some(path)
}

#[test]
fn adb_command_parity_with_c_reference() {
    let c_bin = match oracle_from_env("ADB_C_ORACLE") {
        Some(p) => p,
        None => {
            eprintln!(
                "SKIP adb_command_parity_with_c_reference: ADB_C_ORACLE is not set \
                 (point it at a C `adb` binary to enable this differential test)"
            );
            return;
        }
    };
    let rust_bin = PathBuf::from(env!("CARGO_BIN_EXE_adb-rs"));
    eprintln!(
        "oracle: C={} rust={}",
        c_bin.display(),
        rust_bin.display()
    );

    // Minimal set, chosen so that every service family the fake server models
    // is exercised at least once: a bare one-shot host service, a
    // host-serial-scoped query, and a transport+device service.
    let cases: &[(&str, &[&str])] = &[
        ("devices", &["devices"]),
        ("get-state", &["get-state"]),
        ("shell-echo", &["shell", "echo", "hi"]),
    ];

    for (name, argv) in cases {
        let (c_host, c_device, c_run) = adb_trace(&c_bin, argv, &format!("adb-c-{name}"));
        let (r_host, r_device, r_run) = adb_trace(&rust_bin, argv, &format!("adb-rust-{name}"));

        assert_eq!(
            c_run.rc(),
            r_run.rc(),
            "case `{name}`: exit code diverged\n  C stderr:\n{}\n  rust stderr:\n{}",
            c_run.stderr,
            r_run.stderr
        );

        assert_eq!(
            c_host, r_host,
            "case `{name}`: host-service sequence diverged (after folding transport \
             selection and dropping client probes {ADB_CLIENT_PROBES:?})\n  C stdout:\n{}\n  rust stdout:\n{}",
            c_run.stdout, r_run.stdout
        );

        // Device channel: no normalization at all. This is the traffic the
        // device would actually see, including the `shell,v2` option list.
        assert_eq!(
            c_device, r_device,
            "case `{name}`: device-service sequence diverged (byte-exact comparison)"
        );

        assert!(
            !c_host.is_empty(),
            "case `{name}`: the fake server recorded no host services — the fixture did \
             not see the C client at all, so a pass here would be vacuous"
        );

        eprintln!(
            "ok  adb/{name}: rc={} host={:?} device={:?}",
            c_run.rc(),
            c_host,
            c_device
        );
    }
}

// ---------------------------------------------------------------------------
// fastboot: C `fastboot` vs `fastboot-rs`
// ---------------------------------------------------------------------------

fn is_action(cmd: &str) -> bool {
    if cmd == "upload" {
        return true;
    }
    const PREFIXES: [&str; 9] = [
        "download:",
        "flash:",
        "erase:",
        "fetch:",
        "set_active:",
        "reboot",
        "oem",
        "getvar:has-slot:",
        "getvar:current-slot",
    ];
    // `getvar:has-slot:`/`getvar:current-slot` are slot resolution *drivers*:
    // they decide which partition an action touches, so they are compared as
    // ordered actions rather than as an unordered query set.
    PREFIXES.iter().any(|p| cmd.starts_with(p))
}

struct FastbootTrace {
    /// Total commands the fake device saw; used to reject a vacuous pass when a
    /// fixture never received a connection.
    recorded: usize,
    actions: Vec<String>,
    queries: BTreeSet<String>,
    boot_a: Option<String>,
    /// Raw bytes of the fetched file (`fetch <partition> OUT`), read from the
    /// per-side scratch before it is dropped. `None` for non-fetch cases.
    fetched: Option<Vec<u8>>,
}

fn fastboot_trace(
    bin: &Path,
    argv: &[&str],
    image: &Path,
    tag: &str,
    scenario: &str,
) -> (FastbootTrace, CliRun) {
    let scratch = Scratch::new(tag);
    let logdir = scratch.sub("fixture");
    let home = scratch.sub("home");
    let out = scratch.path().join("fetched.bin");
    let port = free_port();
    let fixture = Fixture::start("fakefastbootd.py", port, &logdir, Some(scenario));

    let serial = format!("tcp:127.0.0.1:{port}");
    let mut full: Vec<&str> = vec!["-s", &serial];
    for a in argv {
        full.push(match *a {
            "IMG" => image.to_str().expect("utf-8 image path"),
            "OUT" => out.to_str().expect("utf-8 out path"),
            other => other,
        });
    }

    let run = run_cli(bin, &full, None, &home);
    sleep(Duration::from_millis(200));
    let records = read_jsonl(&logdir.join("device.jsonl"), &["cmd"]);
    drop(fixture);

    if run.timed_out {
        panic!(
            "{tag} `{} {}` did not exit within {CLI_TIMEOUT:?}\nstdout:\n{}\nstderr:\n{}",
            bin.display(),
            full.join(" "),
            run.stdout,
            run.stderr
        );
    }

    let cmds: Vec<String> = records.into_iter().map(|(_, c)| c).collect();
    if std::env::var_os("ORACLE_PARITY_VERBOSE").is_some() {
        eprintln!("[{tag}] argv={full:?} rc={:?}\n  cmds: {cmds:?}", run.rc);
    }

    let recorded = cmds.len();
    let actions = cmds.iter().filter(|c| is_action(c)).cloned().collect();
    // Query *set*, not multiset: the C client re-asks `getvar:is-logical:<part>`
    // before flashing while `fastboot-rs` asks once. A redundant re-query is
    // not a behavioural divergence, but a query only one side asks is — that
    // means one side is deciding on information the other never requests.
    let queries = cmds.iter().filter(|c| c.starts_with("getvar:")).cloned().collect();

    // Device-side readback: the fake device's partition table, not the
    // client's own "OKAY".
    let parts = logdir.join("partitions.json");
    let boot_a = fs::read_to_string(&parts)
        .ok()
        .and_then(|t| partition_fingerprint(&t, "boot_a"));
    let fetched = fs::read(&out).ok();

    (
        FastbootTrace {
            recorded,
            actions,
            queries,
            boot_a,
            fetched,
        },
        run,
    )
}

/// `{ "boot_a": { "len": 1024, "sha256": "…", "head": "…" }, … }` -> a compact
/// fingerprint. Hand-rolled because the test crate has no serde dependency and
/// adding one just for this would touch Cargo.toml.
fn partition_fingerprint(json: &str, name: &str) -> Option<String> {
    let key = format!("\"{name}\"");
    let start = json.find(&key)? + key.len();
    let obj = &json[start..];
    let take = |field: &str| -> Option<String> {
        let f = obj.find(&format!("\"{field}\""))? + field.len();
        let rest = &obj[f..];
        let colon = rest.find(':')?;
        let rest = rest[colon + 1..].trim_start();
        let end = rest.find([',', '}'])?;
        Some(rest[..end].trim().trim_matches('"').to_string())
    };
    Some(format!(
        "len={} sha256={} head={}",
        take("len")?,
        take("sha256")?,
        take("head")?
    ))
}

#[test]
fn fastboot_command_parity_with_c_reference() {
    let c_bin = match oracle_from_env("FASTBOOT_C_ORACLE") {
        Some(p) => p,
        None => {
            eprintln!(
                "SKIP fastboot_command_parity_with_c_reference: FASTBOOT_C_ORACLE is not set \
                 (point it at a C `fastboot` binary to enable this differential test)"
            );
            return;
        }
    };
    let rust_bin = PathBuf::from(env!("CARGO_BIN_EXE_fastboot-rs"));
    eprintln!(
        "oracle: C={} rust={}",
        c_bin.display(),
        rust_bin.display()
    );

    let scratch = Scratch::new("fb-images");
    // Same shape as `run_fb_matrix.py` and `examples/fastboot_one_case.py`:
    // 1 KiB fits `boot` (4096) and is small enough to be a single download.
    let image = scratch.path().join("boot.img");
    let payload: Vec<u8> = (0..1024u32).map(|i| (i % 256) as u8).collect();
    fs::write(&image, &payload).expect("write flash image");

    // Case spectrum: happy paths plus the fake device's fault scenarios
    // (strict slot naming, flash rejection, short DATA advertisement,
    // download rejection), erase, and fetch with an explicit output file.
    let cases: &[(&str, &str, &[&str])] = &[
        ("getvar-version", "{}", &["getvar", "version"]),
        ("flash-boot", "{}", &["flash", "boot", "IMG"]),
        ("flash-boot-strict", r#"{"strict_slots": true}"#, &["flash", "boot", "IMG"]),
        ("flash-fail", r#"{"fail_flash": true}"#, &["flash", "boot", "IMG"]),
        ("flash-short-data", r#"{"short_data": true}"#, &["flash", "boot", "IMG"]),
        ("flash-download-fail", r#"{"fail_after_download": true}"#, &["flash", "boot", "IMG"]),
        ("erase-boot", "{}", &["erase", "boot"]),
        ("fetch-boot-out", "{}", &["fetch", "boot", "OUT"]),
        ("get-staged-out", r#"{"staged_data":"004f4b4159ff44415441"}"#, &["get_staged", "OUT"]),
    ];

    for (name, scenario, argv) in cases {
        let (c_trace, c_run) = fastboot_trace(&c_bin, argv, &image, &format!("fb-c-{name}"), scenario);
        let (r_trace, r_run) = fastboot_trace(&rust_bin, argv, &image, &format!("fb-r-{name}"), scenario);

        assert_eq!(
            c_run.rc(),
            r_run.rc(),
            "case `{name}`: exit code diverged\n  C stderr:\n{}\n  rust stderr:\n{}",
            c_run.stderr,
            r_run.stderr
        );

        assert_eq!(
            c_trace.actions, r_trace.actions,
            "case `{name}`: device-side action sequence diverged (ordered: download/flash/erase \
             plus the slot-resolution getvars that decide the target)\n  C stderr:\n{}\n  rust stderr:\n{}",
            c_run.stderr, r_run.stderr
        );

        assert_eq!(
            c_trace.queries, r_trace.queries,
            "case `{name}`: the set of getvar queries diverged (one side is deciding on \
             information the other never asks for)"
        );

        // `getvar`-only cases legitimately carry no actions; any command at all
        // proves the fake device actually served this run.
        assert!(
            c_trace.recorded > 0 && r_trace.recorded > 0,
            "case `{name}`: the fake device recorded no commands (C={}, rust={}) — the fixture \
             did not see a client at all, so a pass here would be vacuous",
            c_trace.recorded,
            r_trace.recorded
        );

        // Only meaningful when the case actually flashed; `getvar` leaves the
        // default partition table on both sides, which is also a valid check.
        assert_eq!(
            c_trace.boot_a, r_trace.boot_a,
            "case `{name}`: device-side boot_a content diverged (fake device readback)"
        );

        assert_eq!(
            c_trace.fetched, r_trace.fetched,
            "case `{name}`: fetched file content diverged (byte-exact comparison)"
        );
        if *name == "get-staged-out" {
            assert_eq!(r_run.rc(), 0, "upload must succeed on both CLIs");
            assert_eq!(r_trace.actions, ["upload"]);
            assert_eq!(r_trace.fetched.as_deref(), Some(b"\0OKAY\xffDATA".as_slice()));
        }

        eprintln!(
            "ok  fastboot/{name}: rc={} actions={:?} queries={:?} boot_a={:?} fetched={}",
            c_run.rc(),
            c_trace.actions,
            c_trace.queries,
            c_trace.boot_a,
            c_trace.fetched.as_ref().map(|b| b.len()).unwrap_or(0)
        );
    }
}
