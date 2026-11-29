//! Exercises real adb-rs against a fake AOSP smart-socket server; no adbd or USB.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const ID: u64 = 0x0000_0001_0203_0405;
const REMOTE: &[u8] = b"/fake/file";
const V2: &[u8] = b"sendrecv_v2";
const ZSTD: &[u8] = b"cmd,sendrecv_v2,sendrecv_v2_zstd";

struct Home(PathBuf);
impl Home {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "adb-server-sync-v2-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn accept(listener: &TcpListener) -> TcpStream {
    let until = Instant::now() + Duration::from_secs(5);
    let stream = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("expected another smart socket: {error}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

fn request(socket: &mut TcpStream) -> String {
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix).unwrap();
    let count = usize::from_str_radix(std::str::from_utf8(&prefix).unwrap(), 16).unwrap();
    let mut body = vec![0; count];
    socket.read_exact(&mut body).unwrap();
    String::from_utf8(body).unwrap()
}

fn no_more(socket: &mut TcpStream) {
    let mut byte = [0];
    assert_eq!(
        socket.read(&mut byte).unwrap(),
        0,
        "unexpected additional request: {byte:?}"
    );
}

fn select_device(listener: &TcpListener, transport: &str) -> TcpStream {
    let mut selected = accept(listener);
    assert_eq!(request(&mut selected), transport);
    selected
        .write_all(&[b"OKAY".as_slice(), &ID.to_le_bytes()].concat())
        .unwrap();
    selected
}

fn feature_query(listener: &TcpListener) -> TcpStream {
    let mut query = accept(listener);
    assert_eq!(
        request(&mut query),
        format!("host-transport-id:{ID}:features")
    );
    query
}

fn selection(listener: &TcpListener, transport: &str, features: &[u8]) -> TcpStream {
    let selected = select_device(listener, transport);
    let mut query = feature_query(listener);
    query
        .write_all(format!("OKAY{:04x}", features.len()).as_bytes())
        .unwrap();
    query.write_all(features).unwrap();
    drop(query);
    // The actual transfer must stay on the socket that selected ID. Neither
    // guessing a new device nor querying a serial that has been reused is safe.
    selected
}

fn select(listener: &TcpListener, features: &[u8]) -> TcpStream {
    selection(listener, "host:tport:serial:fixture-serial", features)
}

fn header(socket: &mut TcpStream) -> ([u8; 4], u32) {
    let mut bytes = [0; 8];
    socket.read_exact(&mut bytes).unwrap();
    (
        bytes[..4].try_into().unwrap(),
        u32::from_le_bytes(bytes[4..].try_into().unwrap()),
    )
}

fn body(socket: &mut TcpStream, length: u32) -> Vec<u8> {
    assert!(length <= 65536);
    let mut bytes = vec![0; length as usize];
    socket.read_exact(&mut bytes).unwrap();
    bytes
}

fn data(socket: &mut TcpStream, bytes: &[u8]) {
    socket.write_all(b"DATA").unwrap();
    socket
        .write_all(&(bytes.len() as u32).to_le_bytes())
        .unwrap();
    socket.write_all(bytes).unwrap();
}

fn run<F>(command: &str, algorithm: &str, payload: Option<&[u8]>, peer: F) -> (Output, Vec<u8>)
where
    F: FnOnce(TcpListener) + Send + 'static,
{
    run_selected(command, algorithm, payload, &["-s", "fixture-serial"], peer)
}

fn run_selected<F>(
    command: &str,
    algorithm: &str,
    payload: Option<&[u8]>,
    selector: &[&str],
    peer: F,
) -> (Output, Vec<u8>)
where
    F: FnOnce(TcpListener) + Send + 'static,
{
    let home = Home::new();
    let path = home.0.join("file");
    // Failed pulls must not publish a replacement or leave a partial file.
    fs::write(&path, payload.unwrap_or(b"old local bytes")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let server = thread::spawn(move || peer(listener));
    let mut cli = Command::new(env!("CARGO_BIN_EXE_adb-rs"));
    cli.args(["-P", &port])
        .args(selector)
        .args([command, "-z", algorithm]);
    if command == "push" {
        cli.arg(&path).arg("/fake/file");
    } else {
        cli.arg("/fake/file").arg(&path);
    }
    let out = cli
        .env("HOME", &home.0)
        .env("ANDROID_ADB_SERVER_PORT", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        server.join().is_ok(),
        "cli status={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let names: Vec<_> = fs::read_dir(&home.0)
        .unwrap()
        .map(|item| item.unwrap().file_name())
        .collect();
    assert_eq!(
        names,
        [std::ffi::OsString::from("file")],
        "no staging files or direct device state"
    );
    (out, fs::read(&path).unwrap())
}

fn read_v2_setup(socket: &mut TcpStream, id: &[u8; 4], flags: u32, push: bool) {
    let (tag, length) = header(socket);
    assert_eq!(&tag, id);
    assert_eq!(body(socket, length), REMOTE);
    let mut repeat = [0; 4];
    socket.read_exact(&mut repeat).unwrap();
    assert_eq!(&repeat, id);
    if push {
        let mut mode = [0; 4];
        socket.read_exact(&mut mode).unwrap();
        assert_eq!(u32::from_le_bytes(mode) & 0o170000, 0o100000);
    }
    let mut bits = [0; 4];
    socket.read_exact(&mut bits).unwrap();
    assert_eq!(u32::from_le_bytes(bits), flags);
}

#[test]
fn compressed_push_uses_the_bound_server_transport_and_one_zstd_stream() {
    let contents = b"via selected server\n".repeat(10000);
    let expected = contents.clone();
    let (out, _) = run("push", "zstd", Some(&contents), move |listener| {
        // C adb 35.0.2 forwards a trailing NUL from a CNXN banner verbatim.
        let mut peer = select(&listener, b"cmd,sendrecv_v2,sendrecv_v2_zstd\0");
        assert_eq!(request(&mut peer), "sync:");
        peer.write_all(b"OKAY").unwrap();
        let (tag, length) = header(&mut peer);
        assert_eq!(&tag, b"STAT");
        assert_eq!(body(&mut peer, length), REMOTE);
        peer.write_all(b"STAT\0\0\0\0\0\0\0\0\0\0\0\0").unwrap();
        read_v2_setup(&mut peer, b"SND2", 4, true);
        let mut compressed = Vec::new();
        loop {
            let (tag, length) = header(&mut peer);
            if &tag == b"DONE" {
                break;
            }
            assert_eq!(&tag, b"DATA");
            compressed.extend(body(&mut peer, length));
        }
        assert_eq!(
            zstd::zstd_safe::find_frame_compressed_size(&compressed).unwrap(),
            compressed.len()
        );
        assert_eq!(zstd::stream::decode_all(&compressed[..]).unwrap(), expected);
        peer.write_all(b"OKAY\0\0\0\0").unwrap();
        no_more(&mut peer);
    });
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn compressed_pull_reassembles_chunks_before_publish_on_the_bound_socket() {
    let contents = b"from selected server\n".repeat(10000);
    let frame = zstd::stream::encode_all(&contents[..], 1).unwrap();
    let (out, file) = run("pull", "zstd", None, move |listener| {
        let mut peer = select(&listener, ZSTD);
        assert_eq!(request(&mut peer), "sync:");
        peer.write_all(b"OKAY").unwrap();
        read_v2_setup(&mut peer, b"RCV2", 4, false);
        for bytes in frame.chunks(5) {
            data(&mut peer, bytes);
        }
        peer.write_all(b"DONE\0\0\0\0").unwrap();
        no_more(&mut peer);
    });
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(file, contents);
}

#[test]
fn named_zstd_missing_codec_does_not_open_sync_on_any_device() {
    let (out, file) = run("pull", "zstd", None, |listener| {
        let mut peer = select(&listener, V2);
        no_more(&mut peer);
    });
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("sendrecv_v2_zstd"));
    assert_eq!(file, b"old local bytes");
}

#[test]
fn any_can_use_plain_v2_on_the_same_device_when_zstd_is_missing() {
    let (out, file) = run("pull", "any", None, |listener| {
        let mut peer = select(&listener, V2);
        assert_eq!(request(&mut peer), "sync:");
        peer.write_all(b"OKAY").unwrap();
        read_v2_setup(&mut peer, b"RCV2", 0, false);
        data(&mut peer, b"plain response");
        peer.write_all(b"DONE\0\0\0\0").unwrap();
        no_more(&mut peer);
    });
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(file, b"plain response");
}

#[test]
fn usb_selector_negotiates_without_opening_a_direct_usb_device() {
    let (out, file) = run_selected("pull", "any", None, &["-d"], |listener| {
        let mut peer = selection(&listener, "host:tport:usb", V2);
        assert_eq!(request(&mut peer), "sync:");
        peer.write_all(b"OKAY").unwrap();
        read_v2_setup(&mut peer, b"RCV2", 0, false);
        data(&mut peer, b"usb-selected data");
        peer.write_all(b"DONE\0\0\0\0").unwrap();
        no_more(&mut peer);
    });
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(file, b"usb-selected data");
}

#[test]
fn any_retains_v1_on_the_bound_transport_without_v2() {
    let (out, file) = run_selected("pull", "any", None, &[], |listener| {
        let mut peer = selection(&listener, "host:tport:any", b"cmd");
        assert_eq!(request(&mut peer), "sync:");
        peer.write_all(b"OKAY").unwrap();
        let (tag, length) = header(&mut peer);
        assert_eq!(&tag, b"RECV");
        assert_eq!(body(&mut peer, length), REMOTE);
        data(&mut peer, b"v1 response");
        peer.write_all(b"DONE\0\0\0\0").unwrap();
        no_more(&mut peer);
    });
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(file, b"v1 response");
}

#[test]
fn nul_inside_feature_payload_is_not_a_valid_feature_separator() {
    let (out, file) = run("pull", "zstd", None, |listener| {
        let mut peer = select(&listener, b"cmd\0junk,sendrecv_v2,sendrecv_v2_zstd");
        no_more(&mut peer);
    });
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("NUL inside"));
    assert_eq!(file, b"old local bytes");
}

#[test]
fn stale_id_failure_cannot_fall_back_to_another_transport() {
    let (out, file) = run("pull", "any", None, |listener| {
        let mut peer = select_device(&listener, "host:tport:serial:fixture-serial");
        let mut query = feature_query(&listener);
        let message = b"transport disappeared";
        query
            .write_all(format!("FAIL{:04x}", message.len()).as_bytes())
            .unwrap();
        query.write_all(message).unwrap();
        drop(query);
        no_more(&mut peer);
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    });
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("transport disappeared"));
    assert_eq!(file, b"old local bytes");
}

#[test]
fn truncated_transport_id_cannot_authorize_an_unbound_feature_lookup() {
    let (out, file) = run("pull", "zstd", None, |listener| {
        let mut peer = accept(&listener);
        assert_eq!(request(&mut peer), "host:tport:serial:fixture-serial");
        peer.write_all(b"OKAY\x05\x04\x03").unwrap();
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        no_more(&mut peer);
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    });
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("transport id"));
    assert_eq!(file, b"old local bytes");
}

#[test]
fn directory_push_uses_bound_server_transport_and_sync_v2_zstd_for_nested_files() {
    use adb_protocol::{SYNC_DATA, SYNC_DONE, SYNC_FLAG_ZSTD, SYNC_OKAY, SYNC_SEND_V2};

    let dir = Home::new();
    let src_dir = dir.0.join("tree");
    let sub_dir = src_dir.join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    let payload_a = b"alpha directory sync v2 zstd payload ".repeat(16);
    let payload_b = b"beta nested directory sync v2 zstd payload ".repeat(12);
    fs::write(src_dir.join("a.bin"), &payload_a).unwrap();
    fs::write(sub_dir.join("b.bin"), &payload_b).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let exp_a = payload_a.clone();
    let exp_b = payload_b.clone();

    let read_rec = |s: &mut TcpStream| -> (u32, Vec<u8>) {
        let mut hdr = [0u8; 8];
        s.read_exact(&mut hdr).unwrap();
        let id = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
        let mut buf = vec![0u8; len];
        if id != SYNC_DONE && len > 0 {
            s.read_exact(&mut buf).unwrap();
        }
        (id, buf)
    };

    let server = thread::spawn(move || {
        let mut peer = select(&listener, ZSTD);
        assert_eq!(request(&mut peer), "sync:");
        peer.write_all(b"OKAY").unwrap();

        let mut received = std::collections::BTreeMap::new();
        for _ in 0..2 {
            let (id, payload) = read_rec(&mut peer);
            assert_eq!(id, SYNC_SEND_V2);
            let path = String::from_utf8(payload).unwrap();
            let mut setup = [0u8; 12];
            peer.read_exact(&mut setup).unwrap();
            let flag = u32::from_le_bytes(setup[8..12].try_into().unwrap());
            assert_eq!(flag, SYNC_FLAG_ZSTD);
            let mut compressed = Vec::new();
            loop {
                let (id, data) = read_rec(&mut peer);
                match id {
                    SYNC_DATA => compressed.extend_from_slice(&data),
                    SYNC_DONE => break,
                    other => panic!("unexpected sync record {other:#x}"),
                }
            }
            let raw = zstd::stream::decode_all(&compressed[..]).unwrap();
            received.insert(path, raw);
            let mut ok = [0u8; 8];
            ok[0..4].copy_from_slice(&SYNC_OKAY.to_le_bytes());
            peer.write_all(&ok).unwrap();
        }
        assert_eq!(received.get("/remote/tree/a.bin"), Some(&exp_a));
        assert_eq!(received.get("/remote/tree/sub/b.bin"), Some(&exp_b));
        no_more(&mut peer);
    });

    let out = Command::new(env!("CARGO_BIN_EXE_adb-rs"))
        .args(["-P", &port.to_string(), "-s", "fixture-serial", "push", "-z", "zstd"])
        .arg(&src_dir)
        .arg("/remote/tree")
        .env("HOME", &dir.0)
        .env("ANDROID_ADB_SERVER_PORT", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
}
