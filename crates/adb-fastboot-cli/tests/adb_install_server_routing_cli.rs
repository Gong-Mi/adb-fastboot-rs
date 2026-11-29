//! Executable-CLI coverage for ADB install target resolution.
//!
//! The fake server is independent of the install implementation. It returns
//! an AOSP-shaped tport ID and scoped feature list, then accepts raw forwarded
//! service bytes. No adbd, USB device, APK parser or package manager is used.
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const SERIAL: &str = "device-without-a-tcp-port";
const TRANSPORT_ID: u64 = 0x1122_3344_5566_7788;
const FEATURES: &str = "cmd,abb_exec,apex,shell_v2";

fn request(socket: &mut TcpStream) -> std::io::Result<String> {
    let mut prefix = [0u8; 4];
    socket.read_exact(&mut prefix)?;
    let length = usize::from_str_radix(std::str::from_utf8(&prefix).unwrap(), 16).unwrap();
    let mut payload = vec![0; length];
    socket.read_exact(&mut payload)?;
    Ok(String::from_utf8(payload).unwrap())
}

fn response(socket: &mut TcpStream, payload: &[u8]) {
    write!(socket, "OKAY{:04x}", payload.len()).unwrap();
    socket.write_all(payload).unwrap();
    socket.flush().unwrap();
}

fn install_args(size: usize) -> Vec<String> {
    vec!["install".into(), "-r".into(), "-S".into(), size.to_string()]
}

fn install_service(size: usize) -> String {
    let mut service = String::from("abb_exec:package");
    for arg in install_args(size) {
        service.push('\0');
        service.push_str(&arg);
    }
    service
}

fn command_service(args: &[&str]) -> String {
    let mut service = String::from("abb_exec:package");
    for arg in args {
        service.push('\0');
        service.push_str(arg);
    }
    service
}

fn select_bound(listener: &TcpListener) -> TcpStream {
    select_bound_with_features(listener, FEATURES)
}

fn select_bound_with_features(listener: &TcpListener, features: &str) -> TcpStream {
    let (mut selected, _) = listener.accept().unwrap();
    selected
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(
        request(&mut selected).unwrap(),
        format!("host:tport:serial:{SERIAL}")
    );
    selected.write_all(b"OKAY").unwrap();
    selected.write_all(&TRANSPORT_ID.to_ne_bytes()).unwrap();
    selected.flush().unwrap();
    let (mut query, _) = listener.accept().unwrap();
    assert_eq!(
        request(&mut query).unwrap(),
        format!("host-transport-id:{TRANSPORT_ID}:features")
    );
    response(&mut query, features.as_bytes());
    selected
}

fn read_service(selected: &mut TcpStream, expected: &str) {
    let actual = request(selected)
        .unwrap_or_else(|error| panic!("waiting for service {expected:?}: {error}"));
    assert_eq!(actual, expected);
    selected.write_all(b"OKAY").unwrap();
    selected.flush().unwrap();
}

fn command_reply(selected: &mut TcpStream, expected: &str, output: &[u8]) {
    read_service(selected, expected);
    selected.write_all(output).unwrap();
    selected.shutdown(std::net::Shutdown::Write).unwrap();
    // A smart socket carries one service; the following request is expected
    // on the original selected socket only if the service has been closed.
    // The fake server closes this forwarding connection after each response.
}

fn read_exact_file(selected: &mut TcpStream, expected: &[u8]) {
    let mut received = vec![0u8; expected.len()];
    selected.read_exact(&mut received).unwrap();
    assert_eq!(received, expected);
}

fn fixture(tag: &str) -> (PathBuf, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!(
        "adb-install-routing-{tag}-{}-{:?}",
        std::process::id(),
        thread::current().id()
    ));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("base.apk");
    let bytes = b"private loopback APK fixture, not an Android package".to_vec();
    fs::write(&path, &bytes).unwrap();
    (path, bytes)
}

fn run_cli(server_port: u16, serial: &str, command: &[&str]) -> Output {
    let mut process = Command::new(env!("CARGO_BIN_EXE_adb-rs"));
    process
        .arg("-P")
        .arg(server_port.to_string())
        .arg("-s")
        .arg(serial)
        .args(command)
        // Disable any implicit incremental mode and host auth/device state.
        .env("ADB_INSTALL_DEFAULT_INCREMENTAL", "0")
        .env("HOME", std::env::temp_dir())
        .env_remove("ADB_SERVER_SOCKET")
        .env_remove("ANDROID_ADB_SERVER_PORT")
        .env_remove("ANDROID_SERIAL");
    process.output().unwrap()
}

fn text(output: &Output) -> String {
    format!(
        "status={}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// One server selection, one independent feature-query socket, and one
/// install service on the original selection socket. The unselected/default
/// TCP endpoint is never contacted by the production CLI.
#[test]
fn explicit_serial_installs_through_the_bound_server_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let trace = Arc::new(Mutex::new(Vec::<String>::new()));
    let server_trace = Arc::clone(&trace);
    let server = thread::spawn(move || {
        let (mut selected, _) = listener.accept().unwrap();
        selected
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let selector = request(&mut selected).unwrap();
        assert_eq!(selector, format!("host:tport:serial:{SERIAL}"));
        server_trace.lock().unwrap().push(selector);
        selected.write_all(b"OKAY").unwrap();
        selected.write_all(&TRANSPORT_ID.to_ne_bytes()).unwrap();
        selected.flush().unwrap();

        let (mut query, _) = listener.accept().unwrap();
        let feature_request = request(&mut query).unwrap();
        assert_eq!(
            feature_request,
            format!("host-transport-id:{TRANSPORT_ID}:features")
        );
        server_trace.lock().unwrap().push(feature_request);
        response(&mut query, FEATURES.as_bytes());
        drop(query);

        let (apk, bytes) = fixture("server");
        let service = request(&mut selected).unwrap();
        assert_eq!(service, install_service(bytes.len()));
        server_trace.lock().unwrap().push(service);
        selected.write_all(b"OKAY").unwrap();
        selected.flush().unwrap();

        let mut received = Vec::new();
        let mut buffer = [0u8; 1024];
        let deadline = Instant::now() + Duration::from_secs(5);
        while received.len() < bytes.len() && Instant::now() < deadline {
            let count = selected.read(&mut buffer).unwrap();
            assert_ne!(count, 0, "EOF before the declared APK size");
            received.extend_from_slice(&buffer[..count]);
        }
        assert_eq!(received, bytes);
        selected.write_all(b"Success\n").unwrap();
        selected.shutdown(std::net::Shutdown::Write).unwrap();
        // The client reads to the forwarded service EOF.
        let mut trailing = [0u8; 1];
        let _ = selected.read(&mut trailing);
        drop(apk);
    });

    let (apk, _) = fixture("cli");
    let output = run_cli(
        port,
        SERIAL,
        &["install", "--no-incremental", apk.to_str().unwrap()],
    );
    server.join().unwrap();
    assert!(output.status.success(), "{}", text(&output));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Streamed install succeeded"),
        "{}",
        text(&output)
    );
    let trace = trace.lock().unwrap();
    assert_eq!(trace.len(), 3);
    assert_eq!(trace[0], format!("host:tport:serial:{SERIAL}"));
    assert_eq!(
        trace[1],
        format!("host-transport-id:{TRANSPORT_ID}:features")
    );
    assert!(trace[2].starts_with("abb_exec:package\0install\0"));
    let _ = fs::remove_dir_all(apk.parent().unwrap());
}

#[test]
fn install_multiple_streams_both_splits_before_committing_the_bound_session() {
    let (base, base_bytes) = fixture("splits-on-server");
    let dir = base.parent().unwrap();
    let split = dir.join("split_config.apk");
    let split_bytes = b"second split fixture, with different bytes";
    fs::write(&split, split_bytes).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = thread::spawn(move || {
        let mut selected = select_bound(&listener);
        let total = (base_bytes.len() + split_bytes.len()).to_string();
        command_reply(
            &mut selected,
            &command_service(&["install-create", "-S", &total, "-r"]),
            b"Success: created install session [61]\n",
        );
        for (name, bytes) in [("base.apk", base_bytes.as_slice()), ("split_config.apk", split_bytes.as_slice())] {
            let mut selected = select_same_id(&listener);
            let size = bytes.len().to_string();
            read_service(
                &mut selected,
                &command_service(&["install-write", "-S", &size, "61", name, "-"]),
            );
            read_exact_file(&mut selected, bytes);
            selected.write_all(b"Success\n").unwrap();
            selected.shutdown(std::net::Shutdown::Write).unwrap();
        }
        let mut selected = select_same_id(&listener);
        command_reply(&mut selected, &command_service(&["install-commit", "61"]), b"Success\n");
    });
    let result = run_cli(
        port, SERIAL,
        &["install-multiple", "--no-incremental", base.to_str().unwrap(), split.to_str().unwrap()],
    );
    assert!(result.status.success(), "{}", text(&result));
    peer.join().unwrap();
    assert!(String::from_utf8_lossy(&result.stdout).contains("Install-multiple succeeded"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn multi_package_reselects_the_same_target_for_every_service() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let mut selected = select_bound(&listener);
        for (expected, output) in [
            (
                command_service(&["install-create", "--multi-package"]),
                b"Success: created parent session [41]\n".as_slice(),
            ),
            (
                command_service(&["install-create"]),
                b"Success: created child session [42]\n".as_slice(),
            ),
        ] {
            command_reply(&mut selected, &expected, output);
            let (mut next, _) = listener.accept().unwrap();
            next.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            assert_eq!(
                request(&mut next).unwrap(),
                format!("host:transport-id:{TRANSPORT_ID}")
            );
            next.write_all(b"OKAY").unwrap();
            next.flush().unwrap();
            selected = next;
        }
        let (apk, bytes) = fixture("multi-server");
        let size = bytes.len().to_string();
        let split_name = "1_base.apk".to_owned();
        read_service(
            &mut selected,
            &command_service(&["install-write", "-S", &size, "42", &split_name, "-"]),
        );
        read_exact_file(&mut selected, &bytes);
        selected.write_all(b"Success\n").unwrap();
        selected.shutdown(std::net::Shutdown::Write).unwrap();
        for (expected, output) in [
            (
                command_service(&["install-add-session", "41", "42"]),
                b"Success\n".as_slice(),
            ),
            (
                command_service(&["install-commit", "41"]),
                b"Success\n".as_slice(),
            ),
        ] {
            let (mut next, _) = listener.accept().unwrap();
            next.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            assert_eq!(
                request(&mut next).unwrap(),
                format!("host:transport-id:{TRANSPORT_ID}")
            );
            next.write_all(b"OKAY").unwrap();
            next.flush().unwrap();
            command_reply(&mut next, &expected, output);
        }
        drop(apk);
    });
    let (apk, _) = fixture("multi-cli");
    let output = run_cli(
        port,
        SERIAL,
        &["install-multi-package", apk.to_str().unwrap()],
    );
    assert!(
        output.status.success(),
        "CLI before fixture join: {}",
        text(&output)
    );
    server.join().unwrap();
    assert!(output.status.success(), "{}", text(&output));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Atomic multi-package install succeeded"),
        "{}",
        text(&output)
    );
    let _ = fs::remove_dir_all(apk.parent().unwrap());
}

#[test]
fn uninstall_uses_the_selected_server_and_package_service() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let mut selected = select_bound(&listener);
        command_reply(
            &mut selected,
            &command_service(&["uninstall", "example.package"]),
            b"Success\n",
        );
    });
    let output = run_cli(port, SERIAL, &["uninstall", "example.package"]);
    server.join().unwrap();
    assert!(output.status.success(), "{}", text(&output));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Uninstalled example.package"),
        "{}",
        text(&output)
    );
}

fn select_same_id(listener: &TcpListener) -> TcpStream {
    let (mut selected, _) = listener.accept().unwrap();
    selected
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(
        request(&mut selected).unwrap(),
        format!("host:transport-id:{TRANSPORT_ID}")
    );
    selected.write_all(b"OKAY").unwrap();
    selected.flush().unwrap();
    selected
}

fn sync_record(selected: &mut TcpStream) -> ([u8; 4], Vec<u8>) {
    let mut header = [0u8; 8];
    selected.read_exact(&mut header).unwrap();
    let id: [u8; 4] = header[..4].try_into().unwrap();
    // DONE carries mtime in the second word, not a payload length.
    let length = if &id == b"DONE" {
        0
    } else {
        u32::from_le_bytes(header[4..].try_into().unwrap()) as usize
    };
    assert!(length <= 1024 * 1024, "record {id:?}, length {length}");
    let mut payload = vec![0u8; length];
    selected.read_exact(&mut payload).unwrap();
    (id, payload)
}

#[test]
fn server_push_install_uses_sync_pm_and_cleanup_on_bound_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let mut sync = select_bound_with_features(&listener, "shell_v2");
        read_service(&mut sync, "sync:");
        let (id, path) = sync_record(&mut sync);
        assert_eq!(&id, b"STAT");
        assert_eq!(path, b"/data/local/tmp/base.apk");
        // Missing destination: all three STAT fields are zero.
        sync.write_all(b"STAT").unwrap();
        sync.write_all(&[0u8; 12]).unwrap();
        sync.flush().unwrap();

        let (id, path) = sync_record(&mut sync);
        assert_eq!(&id, b"SEND");
        assert!(path.starts_with(b"/data/local/tmp/base.apk,"), "{path:?}");
        let mut received = Vec::new();
        loop {
            let (id, payload) = sync_record(&mut sync);
            match &id {
                b"DATA" => received.extend_from_slice(&payload),
                b"DONE" => break,
                other => panic!("unexpected sync record {other:?}"),
            }
        }
        assert_eq!(
            received,
            b"private loopback APK fixture, not an Android package"
        );
        sync.write_all(b"OKAY\0\0\0\0").unwrap();
        sync.flush().unwrap();
        assert_eq!(sync_record(&mut sync), (*b"QUIT", vec![]));
        sync.shutdown(std::net::Shutdown::Write).unwrap();

        let mut install = select_same_id(&listener);
        command_reply(
            &mut install,
            "exec:pm install -r '/data/local/tmp/base.apk'",
            b"Success\n",
        );
        let mut cleanup = select_same_id(&listener);
        command_reply(
            &mut cleanup,
            "exec:rm '/data/local/tmp/base.apk' </dev/null",
            b"",
        );
    });
    let (apk, _) = fixture("push-cli");
    let output = run_cli(
        port,
        SERIAL,
        &[
            "install",
            "--no-streaming",
            "--no-incremental",
            apk.to_str().unwrap(),
        ],
    );
    server.join().unwrap();
    assert!(output.status.success(), "{}", text(&output));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Push install succeeded"),
        "{}",
        text(&output)
    );
    let _ = fs::remove_dir_all(apk.parent().unwrap());
}

/// A stale transport ID is terminal: no serial/default/direct retry and no
/// service request are allowed after the selected feature query fails.
#[test]
fn failed_bound_feature_query_does_not_open_an_install_service() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut selected, _) = listener.accept().unwrap();
        assert_eq!(
            request(&mut selected).unwrap(),
            format!("host:tport:serial:{SERIAL}")
        );
        selected.write_all(b"OKAY").unwrap();
        selected.write_all(&TRANSPORT_ID.to_ne_bytes()).unwrap();
        selected.flush().unwrap();
        let (mut query, _) = listener.accept().unwrap();
        assert_eq!(
            request(&mut query).unwrap(),
            format!("host-transport-id:{TRANSPORT_ID}:features")
        );
        query.write_all(b"FAIL0008stale id").unwrap();
        // A client retry on the selected socket must not send an install.
        selected
            .set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        let mut extra = [0u8; 1];
        let read = selected.read(&mut extra);
        assert!(
            read.is_err() || read.unwrap() == 0,
            "unexpected service bytes after failed query"
        );
    });
    let (apk, _) = fixture("stale");
    let output = run_cli(
        port,
        SERIAL,
        &["install", "--no-incremental", apk.to_str().unwrap()],
    );
    server.join().unwrap();
    assert!(!output.status.success(), "{}", text(&output));
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("Performing Streamed Install"),
        "{}",
        text(&output)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("stale id"),
        "{}",
        text(&output)
    );
    let _ = fs::remove_dir_all(apk.parent().unwrap());
}

fn assert_no_service(selected: &mut TcpStream) {
    selected
        .set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    let mut extra = [0u8; 1];
    match selected.read(&mut extra) {
        Ok(0) => {}
        Ok(count) => panic!("unexpected {count} service bytes"),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        Err(error) => panic!("selected socket read: {error}"),
    }
}

#[test]
fn short_transport_id_fails_before_feature_query_or_service() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut selected, _) = listener.accept().unwrap();
        assert_eq!(
            request(&mut selected).unwrap(),
            format!("host:tport:serial:{SERIAL}")
        );
        selected.write_all(b"OKAY").unwrap();
        selected
            .write_all(&TRANSPORT_ID.to_ne_bytes()[..4])
            .unwrap();
        selected.shutdown(std::net::Shutdown::Write).unwrap();
        assert_no_service(&mut selected);
    });
    let (apk, _) = fixture("short-id");
    let output = run_cli(
        port,
        SERIAL,
        &["install", "--no-incremental", apk.to_str().unwrap()],
    );
    server.join().unwrap();
    assert!(!output.status.success(), "{}", text(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("selected ADB transport id"),
        "{}",
        text(&output)
    );
    let _ = fs::remove_dir_all(apk.parent().unwrap());
}

#[test]
fn embedded_nul_in_features_fails_before_install_service() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut selected, _) = listener.accept().unwrap();
        assert_eq!(
            request(&mut selected).unwrap(),
            format!("host:tport:serial:{SERIAL}")
        );
        selected.write_all(b"OKAY").unwrap();
        selected.write_all(&TRANSPORT_ID.to_ne_bytes()).unwrap();
        selected.flush().unwrap();
        let (mut query, _) = listener.accept().unwrap();
        assert_eq!(
            request(&mut query).unwrap(),
            format!("host-transport-id:{TRANSPORT_ID}:features")
        );
        response(&mut query, b"cmd,abb_exec\0,cmd");
        assert_no_service(&mut selected);
    });
    let (apk, _) = fixture("embedded-nul");
    let output = run_cli(
        port,
        SERIAL,
        &["install", "--no-incremental", apk.to_str().unwrap()],
    );
    server.join().unwrap();
    assert!(!output.status.success(), "{}", text(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("NUL inside"),
        "{}",
        text(&output)
    );
    let _ = fs::remove_dir_all(apk.parent().unwrap());
}

#[test]
fn explicit_selection_failure_is_terminal() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut selected, _) = listener.accept().unwrap();
        assert_eq!(
            request(&mut selected).unwrap(),
            format!("host:tport:serial:{SERIAL}")
        );
        selected.write_all(b"FAIL000eno such device").unwrap();
        assert_no_service(&mut selected);
    });
    let (apk, _) = fixture("selection-fail");
    let output = run_cli(
        port,
        SERIAL,
        &["install", "--no-incremental", apk.to_str().unwrap()],
    );
    server.join().unwrap();
    assert!(!output.status.success(), "{}", text(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no such device"),
        "{}",
        text(&output)
    );
    let _ = fs::remove_dir_all(apk.parent().unwrap());
}
