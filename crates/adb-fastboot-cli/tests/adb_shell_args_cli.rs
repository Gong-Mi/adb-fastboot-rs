//! Executable-CLI regressions for trailing arguments on `shell`, `exec-out`
//! and `exec-in`.
//!
//! AOSP anchors:
//! * `adb shell` parses only its own short options with `getopt("+e:ntTx")`.
//!   The leading `+` stops option parsing at the first non-option, so
//!   `adb shell ls -l` forwards `-l` to the remote shell
//!   (`client/commandline.cpp:714-715, 777-792`).
//! * `adb exec-in` / `adb exec-out` do no option parsing at all: argv[1] is
//!   the program name (raw, even if it starts with `-`), and every following
//!   argument is appended after `escape_arg` (`client/commandline.cpp:1802-1813`).
//!
//! These tests launch the real `adb-rs` binary against a strict fake ADB
//! server. They assert the exact host-service wire strings, not a helper's
//! return value. No system ADB server, USB device or adbd is touched.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const SHELL_ID_STDOUT: u8 = 1;
const SHELL_ID_EXIT: u8 = 3;


/// Expected shell service string for the current environment.
///
/// AOSP `ShellServiceString()` appends `TERM=<getenv("TERM")>` when the shell
/// protocol is used, so the expectation must follow the environment instead of
/// pinning the old TERM-less form.
fn shell_service(cmd: &str) -> &'static str {
    let service = match std::env::var("TERM") {
        Ok(term) => format!("shell,v2,TERM={term},raw:{cmd}"),
        Err(_) => format!("shell,v2,raw:{cmd}"),
    };
    Box::leak(service.into_boxed_str())
}

fn shell_v2_frame(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(id);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn accept_with_deadline(listener: &TcpListener) -> Result<TcpStream, String> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nodelay(true).map_err(|e| e.to_string())?;
                socket
                    .set_read_timeout(Some(Duration::from_secs(8)))
                    .map_err(|e| e.to_string())?;
                socket
                    .set_write_timeout(Some(Duration::from_secs(8)))
                    .map_err(|e| e.to_string())?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("CLI never connected to the fake ADB server".to_string());
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(format!("accept: {error}")),
        }
    }
}

/// Read one `<4 hex length><payload>` host-service request.
fn read_host_request(socket: &mut TcpStream) -> Result<String, String> {
    let mut length = [0u8; 4];
    socket
        .read_exact(&mut length)
        .map_err(|e| format!("read length: {e}"))?;
    let length = std::str::from_utf8(&length)
        .map_err(|e| format!("non-UTF8 length: {e}"))?;
    let length = usize::from_str_radix(length, 16)
        .map_err(|e| format!("invalid hex length {length:?}: {e}"))?;
    let mut payload = vec![0u8; length];
    socket
        .read_exact(&mut payload)
        .map_err(|e| format!("read payload: {e}"))?;
    String::from_utf8(payload).map_err(|e| format!("non-UTF8 request: {e}"))
}


/// Answer the AOSP client handshake requests the CLI sends before its service
/// request — `host:version` (server version check) and `host:features` (device
/// capability set). Both arrive on their own short-lived connection
/// (adb_client.cpp:254-341, :432-448). Returns true when `request` was one of
/// them and has been answered.
fn answer_handshake(socket: &mut TcpStream, request: &str) -> bool {
    let payload = match request {
        "host:version" => format!("{:04x}", 41u32),
        other if other.ends_with(":features") => "cmd,shell_v2".to_string(),
        _ => return false,
    };
    let _ = socket.write_all(b"OKAY");
    let _ = socket.write_all(format!("{:04x}", payload.len()).as_bytes());
    let _ = socket.write_all(payload.as_bytes());
    let _ = socket.shutdown(Shutdown::Both);
    true
}

/// A fake ADB server that accepts exactly `expected_services` in order, then
/// streams `reply` as the device-service byte stream and closes its write side.
/// Returns the requests it actually saw so failures can be attributed.
fn start_fake_server(
    listener: TcpListener,
    expected_services: Vec<String>,
    reply: Vec<u8>,
) -> (thread::JoinHandle<()>, mpsc::Receiver<(Result<(), String>, Vec<String>)>) {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut observed = Vec::new();
        let result = (|| -> Result<(), String> {
            let mut socket = accept_with_deadline(&listener)?;
            for expected in &expected_services {
                let mut got = read_host_request(&mut socket)?;
                // Skip the client handshake connections; they carry no service
                // request and are not part of the expected sequence.
                while answer_handshake(&mut socket, &got) {
                    socket = accept_with_deadline(&listener)?;
                    got = read_host_request(&mut socket)?;
                }
                observed.push(got.clone());
                if &got != expected {
                    return Err(format!("expected service {expected:?}, got {got:?}"));
                }
                socket
                    .write_all(b"OKAY")
                    .map_err(|e| format!("write OKAY: {e}"))?;
                socket.flush().map_err(|e| format!("flush OKAY: {e}"))?;
            }
            socket
                .write_all(&reply)
                .map_err(|e| format!("write reply: {e}"))?;
            socket
                .flush()
                .map_err(|e| format!("flush reply: {e}"))?;
            // Let the client observe clean EOF instead of waiting forever.
            let _ = socket.shutdown(Shutdown::Write);
            Ok(())
        })();
        let _ = tx.send((result, observed));
    });
    (handle, rx)
}

fn run_cli(args: &[String]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_adb-rs"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!(
                "CLI hung: exit={:?} stdout={} stderr={}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

fn assert_wire_case(
    label: &str,
    cli_args: &[&str],
    expected_services: &[&str],
    reply: Vec<u8>,
) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected: Vec<String> = expected_services
        .iter()
        .map(|service| (*service).to_string())
        .collect();
    let (peer, observed) = start_fake_server(listener, expected, reply);

    let mut args: Vec<String> = vec!["-P".to_string(), port.to_string()];
    args.extend(cli_args.iter().map(|arg| (*arg).to_string()));
    let output = run_cli(&args);

    let (peer_result, requests) = observed
        .recv_timeout(Duration::from_secs(15))
        .unwrap_or_else(|e| panic!("{label}: fake server did not finish: {e}"));
    let _ = peer.join();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        peer_result.is_ok(),
        "{label}: wire mismatch: {:?}; observed={requests:?}; exit={:?}; stdout={stdout}; stderr={stderr}",
        peer_result.err(),
        output.status.code()
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{label}: CLI failed; observed={requests:?}; stdout={stdout}; stderr={stderr}"
    );
    output
}

#[test]
fn shell_forwards_trailing_flag_arguments() {
    let mut reply = shell_v2_frame(SHELL_ID_STDOUT, b"total 0\n");
    reply.extend_from_slice(&shell_v2_frame(SHELL_ID_EXIT, &[0]));
    let output = assert_wire_case(
        "shell ls -l",
        &["shell", "ls", "-l"],
        &["host:transport-any", shell_service("ls -l")],
        reply,
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "total 0\n");
}

#[test]
fn shell_double_dash_separator_is_not_forwarded() {
    let mut reply = shell_v2_frame(SHELL_ID_STDOUT, b"ok\n");
    reply.extend_from_slice(&shell_v2_frame(SHELL_ID_EXIT, &[0]));
    let output = assert_wire_case(
        "shell -- ls -l",
        &["shell", "--", "ls", "-l"],
        &["host:transport-any", shell_service("ls -l")],
        reply,
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "ok\n");
}

#[test]
fn shell_separator_allows_dash_prefixed_remote_command() {
    let mut reply = shell_v2_frame(SHELL_ID_STDOUT, b"ok\n");
    reply.extend_from_slice(&shell_v2_frame(SHELL_ID_EXIT, &[0]));
    let output = assert_wire_case(
        "shell -- -command -arg",
        &["shell", "--", "-command", "-arg"],
        &["host:transport-any", shell_service("-command -arg")],
        reply,
    );
    assert_eq!(output.stdout, b"ok\n");
}

#[test]
fn shell_leading_option_still_fails_loudly() {
    // AOSP shell options are not implemented in this CLI. The first token
    // starting with '-' must be rejected, not silently forwarded as a remote
    // command. No fake server is needed: rejection happens before connecting.
    let output = run_cli(&[
        "-P".to_string(),
        "1".to_string(),
        "shell".to_string(),
        "-l".to_string(),
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stderr.contains("unexpected argument '-l'"),
        "stderr={stderr}"
    );
}

fn shell_server_exit_case(reply: Vec<u8>, expected_code: i32, stdout: &[u8], stderr: &[u8]) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (peer, observed) = start_fake_server(listener,
        vec!["host:transport-any".into(), shell_service("echo hi").into()], reply);
    let output = run_cli(&["-P".into(), port.to_string(), "shell".into(), "echo".into(), "hi".into()]);
    let (result, requests) = observed.recv_timeout(Duration::from_secs(15)).unwrap();
    peer.join().unwrap();
    assert!(result.is_ok(), "wire error: {result:?}, requests: {requests:?}");
    assert_eq!(output.status.code(), Some(expected_code), "stderr: {:?}", output.stderr);
    assert_eq!(output.stdout, stdout);
    assert_eq!(output.stderr, stderr);
}

#[test]
fn shell_server_propagates_status_and_separates_stderr() {
    let mut reply = shell_v2_frame(SHELL_ID_STDOUT, b"out\n");
    reply.extend_from_slice(&shell_v2_frame(2, b"err\n"));
    reply.extend_from_slice(&shell_v2_frame(SHELL_ID_EXIT, &[7]));
    shell_server_exit_case(reply, 7, b"out\n", b"err\n");
}

#[test]
fn shell_server_without_exit_frame_returns_255() {
    shell_server_exit_case(shell_v2_frame(SHELL_ID_STDOUT, b"partial\n"), 255, b"partial\n", b"");
}

#[test]
fn shell_missing_explicit_serial_does_not_connect_default_adbd() {
    let default_adbd = TcpListener::bind("127.0.0.1:5555")
        .expect("test requires exclusive ownership of default adbd endpoint");
    default_adbd.set_nonblocking(true).unwrap();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let port = server.local_addr().unwrap().port();
    let peer = thread::spawn(move || {
        let mut socket = accept_with_deadline(&server).unwrap();
        let mut request = read_host_request(&mut socket).unwrap();
        while answer_handshake(&mut socket, &request) {
            socket = accept_with_deadline(&server).unwrap();
            request = read_host_request(&mut socket).unwrap();
        }
        assert_eq!(request, "host:transport:hermes-test-nonexistent-usb-serial-957be6e4");
        let error = b"device not found";
        socket.write_all(format!("FAIL{:04x}", error.len()).as_bytes()).unwrap();
        socket.write_all(error).unwrap();
    });
    let output = run_cli(&[
        "-P".into(), port.to_string(), "-s".into(),
        "hermes-test-nonexistent-usb-serial-957be6e4".into(),
        "shell".into(), "id".into(),
    ]);
    peer.join().unwrap();
    assert!(!output.status.success(), "unexpected success");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("hermes-test-nonexistent-usb-serial-957be6e4"), "{error}");
    assert!(matches!(default_adbd.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
            "CLI connected an unselected device at localhost:5555");

    // Keep the default TCP endpoint as a witness that a selected-server
    // rejection for each newly routed command cannot change the target.
    fn rejecting_server(selector: String) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let thread = thread::spawn(move || {
            let mut selected = accept_with_deadline(&listener).unwrap();
            assert_eq!(read_host_request(&mut selected).unwrap(), selector);
            let error = b"fixture explicitly rejected target";
            selected.write_all(format!("FAIL{:04x}", error.len()).as_bytes()).unwrap();
            selected.write_all(error).unwrap();
        });
        (port, thread)
    }

    let apk = std::env::temp_dir().join(format!("adb-target-test-{}.apk", std::process::id()));
    std::fs::write(&apk, b"fixture").unwrap();
    let path = apk.to_str().unwrap();
    let serial = "hermes-test-nonexistent-usb-serial-957be6e4";
    for args in [
        vec!["install", path],
        vec!["install-multiple", path],
        vec!["install-multi-package", path],
        vec!["uninstall", "org.example.missing"],
        vec!["logcat"],
        vec!["bugreport"],
        vec!["sync", apk.parent().unwrap().to_str().unwrap(), "/fixture"],
    ] {
        let (port, peer) = rejecting_server(format!("host:tport:serial:{serial}"));
        let mut argv = vec!["-P".into(), port.to_string(), "-s".into(), serial.to_owned()];
        argv.extend(args.iter().map(|s| s.to_string()));
        let result = run_cli(&argv);
        peer.join().unwrap();
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success() && error.contains("fixture explicitly rejected target"),
                "{args:?}: {error}");
        assert!(matches!(default_adbd.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
                "{args:?} connected an unselected device");
    }
    let (port, peer) = rejecting_server("host:tport:usb".to_owned());
    let result = run_cli(&["-P".into(), port.to_string(), "-d".into(), "logcat".into()]);
    peer.join().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("fixture explicitly rejected target"));
    assert!(matches!(default_adbd.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));

    // Sideload is still deliberately direct-TCP-only.
    let result = run_cli(&["-s".into(), serial.into(), "sideload".into(), path.into()]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains(serial));
    assert!(matches!(default_adbd.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    std::fs::remove_file(apk).unwrap();
}

#[test]
fn usb_selector_is_sent_for_shell_and_exec() {
    let mut reply = shell_v2_frame(SHELL_ID_STDOUT, b"usb\n");
    reply.extend_from_slice(&shell_v2_frame(SHELL_ID_EXIT, &[0]));
    let result = assert_wire_case("usb shell", &["-d", "shell", "id"],
        &["host:transport-usb", shell_service("id")], reply);
    assert_eq!(result.stdout, b"usb\n");
    let result = assert_wire_case("usb exec-out", &["-d", "exec-out", "id"],
        &["host:transport-usb", "exec:id"], b"out".to_vec());
    assert_eq!(result.stdout, b"out");
    let result = assert_wire_case("usb exec-in", &["-d", "exec-in", "id"],
        &["host:transport-usb", "exec:id"], Vec::new());
    assert!(result.status.success());
}

#[test]
fn serial_overrides_usb_selector_for_shell() {
    let reply = shell_v2_frame(SHELL_ID_EXIT, &[0]);
    assert_wire_case("serial and usb", &["-d", "-s", "chosen-serial", "shell", "id"],
        &["host:transport:chosen-serial", shell_service("id")], reply);
}

#[test]
fn usb_selection_without_server_fails_closed() {
    // Port 1 is used as the unreachable server address by the existing test
    // suite; the production path must not open the first USB device instead.
    for command in ["shell", "exec-in", "exec-out"] {
        let result = run_cli(&["-P".into(), "1".into(), "-d".into(), command.into(), "id".into()]);
        assert!(!result.status.success(), "{command} unexpectedly succeeded");
        assert!(String::from_utf8_lossy(&result.stderr).contains("requires an ADB server"),
            "{command}: {}", String::from_utf8_lossy(&result.stderr));
    }
}

#[test]
fn usb_selection_failure_does_not_fallback() {
    for command in ["shell", "exec-in", "exec-out"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = thread::spawn(move || {
            let mut socket = accept_with_deadline(&listener).unwrap();
            let mut request = read_host_request(&mut socket).unwrap();
            while answer_handshake(&mut socket, &request) {
                socket = accept_with_deadline(&listener).unwrap();
                request = read_host_request(&mut socket).unwrap();
            }
            let error = b"more than one USB device";
            socket.write_all(format!("FAIL{:04x}", error.len()).as_bytes()).unwrap();
            socket.write_all(error).unwrap();
            request
        });
        let result = run_cli(&["-P".into(), port.to_string(), "-d".into(), command.into(), "id".into()]);
        assert_eq!(peer.join().unwrap(), "host:transport-usb", "{command}");
        assert!(!result.status.success(), "{command}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("more than one USB device"),
            "{command}: stderr={}", String::from_utf8_lossy(&result.stderr));
    }
}

#[test]
fn exec_out_escapes_arguments_after_the_program_name() {
    let output = assert_wire_case(
        "exec-out screencap -p",
        &["exec-out", "screencap", "-p"],
        &["host:transport-any", "exec:screencap '-p'"],
        b"PNGDATA".to_vec(),
    );
    assert_eq!(output.stdout, b"PNGDATA");
}

#[test]
fn exec_in_escapes_arguments_after_the_program_name() {
    // Deliberately a different command shape from exec-out: both commands use
    // the same AOSP construction, but this test pins exec-in's own wire bytes
    // rather than asserting the two CLI paths are equal.
    let output = assert_wire_case(
        "exec-in sh -c 'echo hi'",
        &["exec-in", "sh", "-c", "echo hi"],
        &["host:transport-any", "exec:sh '-c' 'echo hi'"],
        b"hi\n".to_vec(),
    );
    assert_eq!(output.stdout, b"hi\n");
}

#[test]
fn exec_out_accepts_a_leading_dash_as_the_program_name() {
    // AOSP has no option parser for exec-in/exec-out; argv[1] may begin with
    // '-' and is appended raw. Only later arguments are escape_arg-quoted.
    let output = assert_wire_case(
        "exec-out -weird-prog -p",
        &["exec-out", "-weird-prog", "-p"],
        &["host:transport-any", "exec:-weird-prog '-p'"],
        b"X".to_vec(),
    );
    assert_eq!(output.stdout, b"X");
}
