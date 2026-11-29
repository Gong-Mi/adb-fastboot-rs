//! Executable-CLI regressions for `adb-rs shell` over a *raw* direct transport.
//!
//! No device and no ADB server: each test binds an ephemeral loopback listener
//! that speaks the ADB message protocol (A_CNXN / A_OPEN / A_OKAY / A_WRTE /
//! A_CLSE) and carries ShellV2 (id + LE u32 length) payloads exactly like
//! adbd's `shell_service_protocol.cpp`. The real `adb-rs` binary is spawned as
//! a child process, so the assertions cover the actual CLI exit code and the
//! real stdout/stderr routing.
//!
//! AOSP semantics being pinned (vendor/adb/client/commandline.cpp
//! read_and_dump_protocol): the process exit code is the remote kIdExit byte,
//! stdout/stderr are demultiplexed, and a ShellV2 packet split across WRTE
//! frames is reassembled (never mistaken for raw bytes).

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use adb_protocol::{
    AdbMessageHeader, ShellV2Packet, ADB_VERSION, A_CLSE, A_CNXN, A_OKAY, A_WRTE,
    MAX_PAYLOAD_V2,
};

/// Point `-P` at a port nothing listens on, so the CLI's "Priority 1" ADB
/// server attempt fails fast and the direct raw transport (our fake adbd) is
/// exercised. Port 1 is privileged and guaranteed dead for a non-root test.
fn dead_server_port() -> u16 {
    1
}

/// Spawn a minimal adbd: check CNXN and the exact shell service, then send
/// ShellV2 bytes and finish by A_CLSE or TCP EOF.
fn spawn_fake_adbd(
    command: &'static str,
    frames: Vec<Vec<u8>>,
    send_close: bool,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        let (mut socket, _) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("adb-rs did not connect to the loopback peer: {e}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        // A fresh private HOME generates a host key before sending CNXN.
        socket
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut hdr_buf = [0u8; 24];
        let mut resp_buf = [0u8; 24];

        // 1. Consume client A_CNXN, answer with a shell_v2-capable banner.
        socket.read_exact(&mut hdr_buf).unwrap();
        let cnxn = AdbMessageHeader::decode(&hdr_buf).unwrap();
        assert_eq!(cnxn.command, A_CNXN);
        let mut cnxn_payload = vec![0u8; cnxn.data_length as usize];
        socket.read_exact(&mut cnxn_payload).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        let banner = b"device::features=shell_v2";
        AdbMessageHeader::new(A_CNXN, ADB_VERSION, MAX_PAYLOAD_V2, banner)
            .encode(&mut resp_buf);
        socket.write_all(&resp_buf).unwrap();
        socket.write_all(banner).unwrap();

        // 2. Expect A_OPEN(shell,v2,raw:...), reply A_OKAY.
        socket.read_exact(&mut hdr_buf).unwrap();
        let open = AdbMessageHeader::decode(&hdr_buf).unwrap();
        assert_eq!(open.command, adb_protocol::A_OPEN);
        let mut open_payload = vec![0u8; open.data_length as usize];
        socket.read_exact(&mut open_payload).unwrap();
        // AOSP ShellServiceString(): `shell,v2[,TERM=<t>],raw:<cmd>`.
        let text = String::from_utf8_lossy(&open_payload);
        let expected_prefix = match std::env::var("TERM") {
            Ok(term) => format!("shell,v2,TERM={term},raw:"),
            Err(_) => "shell,v2,raw:".to_string(),
        };
        assert_eq!(text, format!("{expected_prefix}{command}"));

        AdbMessageHeader::new(A_OKAY, 2, open.arg0, &[]).encode(&mut resp_buf);
        socket.write_all(&resp_buf).unwrap();

        // 3. Emit the caller-supplied ShellV2 byte-stream as separate WRTE frames.
        for frame in &frames {
            AdbMessageHeader::new(A_WRTE, 2, open.arg0, frame).encode(&mut resp_buf);
            socket.write_all(&resp_buf).unwrap();
            socket.write_all(frame).unwrap();
        }

        // 4. End the service without adding any ShellV2 packets.
        if send_close {
            AdbMessageHeader::new(A_CLSE, 2, open.arg0, &[]).encode(&mut resp_buf);
            socket.write_all(&resp_buf).unwrap();
        }
        socket.shutdown(Shutdown::Write).unwrap();

        // Drain the client's A_OKAY/A_CLSE acks until it closes or times out.
        let mut sink = [0u8; 256];
        while let Ok(n) = socket.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
    });
    (port, handle)
}

fn run_cli_shell(adbd_port: u16, command: &[&str]) -> Output {
    let home = PrivateHome::for_case(command[0]);
    let server_port = dead_server_port();
    let serial = format!("127.0.0.1:{adbd_port}");
    let mut args: Vec<String> = vec![
        "-P".into(),
        server_port.to_string(),
        "-s".into(),
        serial,
        "shell".into(),
    ];
    args.extend(command.iter().map(|s| s.to_string()));

    Command::new(env!("CARGO_BIN_EXE_adb-rs"))
        .args(&args)
        .env("HOME", &home.0)
        .env_remove("ADB_VENDOR_KEYS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("failed to spawn adb-rs")
}

fn encode(pkt: &ShellV2Packet) -> Vec<u8> {
    let mut v = Vec::new();
    pkt.encode(&mut v);
    v
}

/// One logical Stdout ShellV2 packet split across two WRTE frames must be
/// reassembled byte-exactly: no header bytes leaked to stdout, no data lost.
#[test]
fn shell_reassembles_stdout_packet_split_across_write_frames() {
    let payload: Vec<u8> = (0..64u8).map(|b| b'A' + (b % 26)).collect();
    let full = encode(&ShellV2Packet::Stdout(&payload));
    let exit0 = encode(&ShellV2Packet::ExitCode(0));

    // Split *inside* the 5-byte header + payload so frame 1 is an incomplete
    // packet. A per-frame parser misreads this; a cross-frame accumulator does not.
    let frames = vec![
        full[..7].to_vec(),
        full[7..].to_vec(),
        exit0,
    ];

    let (port, handle) = spawn_fake_adbd("cat", frames, true);
    let out = run_cli_shell(port, &["cat"]);
    handle.join().unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "unexpected exit; stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout, payload,
        "stdout must be exactly the reassembled payload (got {} bytes)",
        out.stdout.len()
    );
}

/// The remote kIdExit byte must become the CLI's process exit code, and the
/// legacy fixed-text error must not be used.
#[test]
fn shell_propagates_remote_nonzero_exit_code() {
    let frames = vec![
        encode(&ShellV2Packet::Stdout(b"hello\n")),
        encode(&ShellV2Packet::ExitCode(3)),
    ];

    let (port, handle) = spawn_fake_adbd("exit-three", frames, true);
    let out = run_cli_shell(port, &["exit-three"]);
    handle.join().unwrap();

    assert_eq!(
        out.status.code(),
        Some(3),
        "CLI must exit with the remote code; stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"hello\n");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("remote shell exited with code"),
        "must not fold the exit code into fixed error text; stderr={stderr:?}"
    );
}

/// stdout and stderr in the same WRTE frame stay demultiplexed, and a nonzero
/// exit code still propagates.
#[test]
fn shell_splits_stdout_and_stderr_and_keeps_nonzero_exit() {
    let mut frame = Vec::new();
    ShellV2Packet::Stdout(b"out\n").encode(&mut frame);
    ShellV2Packet::Stderr(b"err\n").encode(&mut frame);

    let frames = vec![frame, encode(&ShellV2Packet::ExitCode(2))];

    let (port, handle) = spawn_fake_adbd("mixed", frames, true);
    let out = run_cli_shell(port, &["mixed"]);
    handle.join().unwrap();

    assert_eq!(
        out.status.code(),
        Some(2),
        "CLI must exit with the remote code; stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"out\n", "stdout must carry only Stdout packets");
    assert_eq!(out.stderr, b"err\n", "stderr must carry only Stderr packets");
}

struct PrivateHome(PathBuf);

impl PrivateHome {
    fn for_case(case: &str) -> Self {
        let path = std::env::temp_dir()
            .join(format!("adb-shell-status-{}-{case}", std::process::id()));
        // These commands load a persistent ADB identity before the handshake.
        // Never read or generate keys in the real user's HOME in this fixture.
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn run(&self, port: u16, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_adb-rs"))
            .arg("-s")
            .arg(format!("127.0.0.1:{port}"))
            .args(args)
            .env("HOME", &self.0)
            .env_remove("ADB_VENDOR_KEYS")
            .env_remove("ADB_SERVER_SOCKET")
            .env_remove("ANDROID_ADB_SERVER_PORT")
            .env_remove("ANDROID_LOG_TAGS")
            .stdin(Stdio::null())
            .output()
            .expect("failed to spawn adb-rs")
    }
}

impl Drop for PrivateHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn shell_reply(data: &[u8], status: Option<u8>) -> Vec<Vec<u8>> {
    let mut frame = encode(&ShellV2Packet::Stdout(data));
    if let Some(code) = status {
        // Independent AOSP wire literal: id 3, little-endian length 1.
        frame.extend_from_slice(&[3, 1, 0, 0, 0, code]);
    }
    vec![frame]
}

#[test]
fn shell_status_logcat_rejects_close_without_remote_exit() {
    let home = PrivateHome::for_case("logcat-close");
    for send_close in [true, false] {
        let (port, handle) = spawn_fake_adbd(
            "export ANDROID_LOG_TAGS=''; exec logcat 'FixtureTag:I'",
            shell_reply(b"fixture log\n", None),
            send_close,
        );
        let out = home.run(port, &["logcat", "FixtureTag:I"]);
        handle.join().unwrap();

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.stdout, b"fixture log\n");
        assert_eq!(out.status.code(), Some(1), "send_close={send_close}; {stderr}");
        assert!(stderr.contains("before receiving an exit status"), "{stderr}");
    }
}

#[test]
fn shell_status_logcat_accepts_explicit_success_and_reports_remote_failure() {
    let home = PrivateHome::for_case("logcat-status");
    for (remote, expected) in [(0, 0), (7, 1)] {
        let (port, handle) = spawn_fake_adbd(
            "export ANDROID_LOG_TAGS=''; exec logcat 'FixtureTag:I'",
            shell_reply(b"fixture log\n", Some(remote)),
            true,
        );
        let out = home.run(port, &["logcat", "FixtureTag:I"]);
        handle.join().unwrap();

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.stdout, b"fixture log\n");
        assert_eq!(out.status.code(), Some(expected), "{stderr}");
        if remote != 0 {
            assert!(stderr.contains("remote shell exited with code 7"), "{stderr}");
        }
    }
}

#[test]
fn shell_status_bugreport_only_saves_after_remote_success() {
    let home = PrivateHome::for_case("bugreport-status");
    for (status, name) in [(Some(0), "complete.zip"), (None, "interrupted.zip")] {
        let (port, handle) =
            spawn_fake_adbd("bugreport", shell_reply(b"fixture report", status), true);
        let report = home.0.join(name);
        let out = home.run(port, &["bugreport", report.to_str().unwrap()]);
        handle.join().unwrap();

        let stderr = String::from_utf8_lossy(&out.stderr);
        if status == Some(0) {
            assert_eq!(out.status.code(), Some(0), "{stderr}");
            assert_eq!(std::fs::read(&report).unwrap(), b"fixture report");
        } else {
            assert_eq!((out.status.code(), report.exists()), (Some(1), false), "{stderr}");
            assert!(stderr.contains("before receiving an exit status"), "{stderr}");
        }
    }
}
