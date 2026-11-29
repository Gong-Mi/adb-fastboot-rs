//! End-to-end CLI checks against one private smart-socket peer. The peer
//! verifies the tport selector, a separate ID-scoped feature query, and the
//! device service on the original socket. No physical device is accessed.
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

const ID: u64 = 91;
const FEATURES: &str = "cmd,abb_exec,shell_v2";

struct Scratch(PathBuf);
impl Scratch {
    fn new(case: &str) -> Self {
        let path = std::env::temp_dir().join(format!("adb-routed-{case}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(port: u16, global: &[&str], command: &[&str], home: &Scratch) -> Output {
    Command::new(env!("CARGO_BIN_EXE_adb-rs"))
        .arg("-P")
        .arg(port.to_string())
        .args(global)
        .args(command)
        .env("HOME", &home.0)
        .env("TERM", "xterm")
        .env("ANDROID_LOG_TAGS", "FixtureTag:I *:S")
        .env_remove("ADB_VENDOR_KEYS")
        .env_remove("ADB_SERVER_SOCKET")
        .env_remove("ANDROID_ADB_SERVER_PORT")
        .output()
        .unwrap()
}

fn request(socket: &mut TcpStream) -> String {
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix).unwrap();
    let length = usize::from_str_radix(std::str::from_utf8(&prefix).unwrap(), 16).unwrap();
    let mut body = vec![0; length];
    socket.read_exact(&mut body).unwrap();
    String::from_utf8(body).unwrap()
}

fn accept(listener: &TcpListener, stage: &str) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                return socket;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("no connection for {stage}: {error}"),
        }
    }
}

fn server(
    selector: impl Into<String>,
    service: &'static str,
    act: impl FnOnce(&mut TcpStream) + Send + 'static,
) -> (u16, thread::JoinHandle<()>) {
    let selector = selector.into();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let mut selected = accept(&listener, &selector);
        assert_eq!(request(&mut selected), selector);
        selected.write_all(b"OKAY").unwrap();
        selected.write_all(&ID.to_ne_bytes()).unwrap();
        let mut query = accept(&listener, "ID-scoped features request");
        assert_eq!(request(&mut query), format!("host-transport-id:{ID}:features"));
        write!(query, "OKAY{:04x}{FEATURES}", FEATURES.len()).unwrap();
        drop(query);
        assert_eq!(request(&mut selected), service);
        selected.write_all(b"OKAY").unwrap();
        act(&mut selected);
    });
    (port, handle)
}

fn status(output: &Output, code: i32) {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
}

const UNINSTALL: &str = "abb_exec:package\0uninstall\0org.example.fixture";
const UNINSTALL_ARGS: &[&str] = &["uninstall", "org.example.fixture"];

#[test]
fn explicit_serial_wins_over_usb_class() {
    let home = Scratch::new("serial-wins");
    let (port, peer) = server("host:tport:serial:selected", UNINSTALL, |s| {
        s.write_all(b"Success\n").unwrap();
    });
    let result = run(port, &["-d", "-s", "selected"], UNINSTALL_ARGS, &home);
    peer.join().unwrap();
    status(&result, 0);
}

#[test]
fn explicit_server_is_used_even_for_tcp_serial() {
    let home = Scratch::new("tcp-serial");
    let direct_trap = TcpListener::bind("127.0.0.1:0").unwrap();
    direct_trap.set_nonblocking(true).unwrap();
    let serial = direct_trap.local_addr().unwrap().to_string();
    let (stop, cancelled) = std::sync::mpsc::channel::<()>();
    let trap = thread::spawn(move || loop {
        match direct_trap.accept() {
            Ok((socket, _)) => {
                // Do not leave a wrong direct client blocked waiting for CNXN.
                drop(socket);
                return true;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if !matches!(cancelled.recv_timeout(Duration::from_millis(10)),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout))
                {
                    return false;
                }
            }
            Err(error) => panic!("direct endpoint fixture: {error}"),
        }
    });
    let (port, peer) = server(format!("host:tport:serial:{serial}"), UNINSTALL, |s| {
        s.write_all(b"Success\n").unwrap();
    });
    let result = run(port, &["-s", &serial], UNINSTALL_ARGS, &home);
    let _ = stop.send(());
    assert!(!trap.join().unwrap(), "CLI bypassed the explicit server and dialed the direct endpoint");
    peer.join().unwrap();
    status(&result, 0);
}

#[test]
fn uninstall_without_package_manager_success_fails() {
    let home = Scratch::new("uninstall-failure");
    for body in [b"Failure [not installed]\n".as_slice(), b"".as_slice()] {
        let (port, peer) = server("host:tport:usb", UNINSTALL, move |s| {
            s.write_all(body).unwrap();
        });
        let result = run(port, &["-d"], UNINSTALL_ARGS, &home);
        peer.join().unwrap();
        status(&result, 1);
        assert!(!String::from_utf8_lossy(&result.stdout).contains("Uninstalled"));
    }
}

#[test]
fn logcat_uses_usb_selection_and_forwards_dump_flag() {
    let home = Scratch::new("logcat");
    let (port, peer) = server(
        "host:tport:usb",
        "shell,v2,TERM=xterm,raw:export ANDROID_LOG_TAGS='FixtureTag:I *:S'; exec logcat '-d' 'FixtureTag:I'",
        |s| {
            s.write_all(b"\x01\x04\x00\x00\x00log\n").unwrap();
            s.write_all(b"\x03\x01\x00\x00\x00\x00").unwrap();
        },
    );
    let result = run(port, &["-d"], &["logcat", "-d", "FixtureTag:I"], &home);
    peer.join().unwrap();
    status(&result, 0);
    assert_eq!(result.stdout, b"log\n");
}

#[test]
fn bugreport_on_server_is_published_only_after_exit_success() {
    let home = Scratch::new("bugreport");
    for (success, name) in [(true, "complete.zip"), (false, "partial.zip")] {
        let report = home.0.join(name);
        let (port, peer) = server("host:tport:serial:selected", "shell,v2,TERM=xterm,raw:bugreport", move |s| {
            s.write_all(b"\x01\x03\x00\x00\x00abc").unwrap();
            if success {
                s.write_all(b"\x03\x01\x00\x00\x00\x00").unwrap();
            }
        });
        let result = run(port, &["-s", "selected"], &["bugreport", report.to_str().unwrap()], &home);
        peer.join().unwrap();
        if success {
            status(&result, 0);
            assert_eq!(fs::read(report).unwrap(), b"abc");
        } else {
            status(&result, 1);
            assert!(!report.exists());
            assert!(String::from_utf8_lossy(&result.stderr).contains("before receiving an exit status"));
        }
    }
}

fn sync_record(socket: &mut TcpStream) -> ([u8; 4], Vec<u8>) {
    let mut header = [0; 8];
    socket.read_exact(&mut header).unwrap();
    let id: [u8; 4] = header[..4].try_into().unwrap();
    let word = u32::from_le_bytes(header[4..].try_into().unwrap()) as usize;
    let len = if &id == b"DONE" { 0 } else { word };
    assert!(len <= 64 * 1024);
    let mut bytes = vec![0; len];
    socket.read_exact(&mut bytes).unwrap();
    (id, bytes)
}

#[test]
fn sync_transfers_nested_files_and_stops_on_first_rejected_file() {
    let home = Scratch::new("sync");
    let source = home.0.join("fixture");
    fs::create_dir_all(source.join("sub")).unwrap();
    fs::write(source.join(".dot"), b"dots").unwrap();
    fs::write(source.join("sub/file"), b"nested").unwrap();
    for failure in [false, true] {
        let (port, peer) = server("host:tport:usb", "sync:", move |socket| {
            let mut expected = BTreeMap::from([
                ("/test/.dot", b"dots".as_slice()),
                ("/test/sub/file", b"nested".as_slice()),
            ]);
            while !expected.is_empty() {
                let (id, send) = sync_record(socket);
                assert_eq!(&id, b"SEND");
                let send = std::str::from_utf8(&send).unwrap();
                let (path, mode) = send.rsplit_once(',').unwrap();
                assert!(mode.parse::<u32>().is_ok(), "{send}");
                let wanted = expected.remove(path).expect("unexpected SEND destination");
                let mut actual = Vec::new();
                loop {
                    let (id, bytes) = sync_record(socket);
                    if &id == b"DONE" {
                        break;
                    }
                    assert_eq!(&id, b"DATA");
                    actual.extend(bytes);
                }
                assert_eq!(actual, wanted);
                if failure {
                    socket.write_all(b"FAIL\x06\x00\x00\x00denied").unwrap();
                    socket.shutdown(Shutdown::Write).unwrap();
                    let mut byte = [0; 1];
                    assert_eq!(socket.read(&mut byte).unwrap(), 0, "second SEND after FAIL");
                    return;
                }
                socket.write_all(b"OKAY\x00\x00\x00\x00").unwrap();
            }
            let (id, bytes) = sync_record(socket);
            assert_eq!(&id, b"QUIT");
            assert!(bytes.is_empty());
        });
        let result = run(port, &["-d"], &["sync", source.to_str().unwrap(), "/test"], &home);
        peer.join().unwrap();
        status(&result, if failure { 1 } else { 0 });
        if failure {
            assert!(String::from_utf8_lossy(&result.stderr).contains("denied"));
            assert!(!String::from_utf8_lossy(&result.stdout).contains("Sync complete"));
        }
    }
}
