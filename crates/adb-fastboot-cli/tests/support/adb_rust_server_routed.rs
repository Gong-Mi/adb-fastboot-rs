//! Real CLI -> real Rust server -> fake adbd. Shares the parent test's
//! independent wire codec, private server process, and loopback-only setup.
use super::*;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::process::Output;

const BANNER: &[u8] = b"device::features=cmd,abb_exec,shell_v2\0";
const DEVICE_ID: u32 = 73;

fn run(server: &Server, addr: SocketAddr, args: &[&str]) -> Output {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_adb-rs"))
        .args(["-P", &server.port.to_string(), "-s", &addr.to_string()])
        .args(args)
        .env("HOME", &server.home)
        .env("TERM", "xterm")
        .env("ANDROID_LOG_TAGS", "FixtureTag:I *:S")
        .env("ADB_INSTALL_DEFAULT_INCREMENTAL", "0")
        .env_remove("ADB_VENDOR_KEYS")
        .env_remove("ADB_SERVER_SOCKET")
        .env_remove("ANDROID_ADB_SERVER_PORT")
        .env_remove("ANDROID_SERIAL")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + TIMEOUT;
    loop {
        if cli.try_wait().unwrap().is_some() {
            return cli.wait_with_output().unwrap();
        }
        if Instant::now() >= until {
            let _ = cli.kill();
            let out = cli.wait_with_output().unwrap();
            panic!("routed CLI timed out: {args:?}; output={out:?}");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn assert_exit(out: &Output, code: i32) {
    assert_eq!(out.status.code(), Some(code), "{out:?}");
}

fn with_device(f: impl FnOnce(&TcpListener) + Send + 'static) -> (Server, SocketAddr, thread::JoinHandle<()>) {
    let listener = listener();
    let addr = listener.local_addr().unwrap();
    let device = thread::spawn(move || {
        // A separate socket holds registration alive while the server dials
        // a fresh transport for each service. No direct CLI fallback is used.
        let mut monitor = accept(&listener);
        handshake_with(&mut monitor, BANNER);
        f(&listener);
        drop(monitor);
    });
    let server = Server::start();
    server.register(addr);
    (server, addr, device)
}

struct Service {
    socket: TcpStream,
    host_id: u32,
    pending: VecDeque<u8>,
}

impl Service {
    fn open(listener: &TcpListener, name: &str) -> Self {
        let mut socket = accept(listener);
        handshake_with(&mut socket, BANNER);
        let (tag, host_id, zero, request) = recv(&mut socket).unwrap();
        assert_eq!((tag, zero), (OPEN, 0));
        assert_ne!(host_id, 0);
        assert_eq!(request, [name.as_bytes(), b"\0"].concat(), "wrong device service");
        send(&mut socket, OKAY, DEVICE_ID, host_id, &[]);
        Self { socket, host_id, pending: VecDeque::new() }
    }

    fn accept_input(&mut self, frame: Frame) {
        let (tag, source, dest, data) = frame;
        assert_eq!((tag, source, dest), (WRTE, self.host_id, DEVICE_ID));
        assert!(!data.is_empty());
        self.pending.extend(data);
        send(&mut self.socket, OKAY, DEVICE_ID, self.host_id, &[]);
    }

    fn output(&mut self, data: &[u8]) {
        send(&mut self.socket, WRTE, DEVICE_ID, self.host_id, data);
        loop {
            let frame = recv(&mut self.socket).unwrap();
            if frame == (OKAY, self.host_id, DEVICE_ID, vec![]) {
                return;
            }
            // After consuming the reply, the live CLI may enqueue its next
            // request while the server still owes the device an output ACK.
            self.accept_input(frame);
        }
    }

    fn device_close(mut self) {
        assert!(self.pending.is_empty(), "unconsumed host input");
        send(&mut self.socket, CLSE, DEVICE_ID, self.host_id, &[]);
        assert_eq!(recv(&mut self.socket).unwrap(), (CLSE, self.host_id, DEVICE_ID, vec![]));
    }

    fn client_close(mut self) {
        assert!(self.pending.is_empty(), "unexpected input before client CLSE");
        assert_eq!(recv(&mut self.socket).unwrap(), (CLSE, self.host_id, DEVICE_ID, vec![]));
    }
}

impl Read for Service {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() { return Ok(0); }
        if self.pending.is_empty() {
            let frame = recv(&mut self.socket)?;
            self.accept_input(frame);
        }
        let n = out.len().min(self.pending.len());
        for (dst, src) in out[..n].iter_mut().zip(self.pending.drain(..n)) {
            *dst = src;
        }
        Ok(n)
    }
}

fn bytes(input: &mut impl Read, len: usize) -> Vec<u8> {
    let mut result = vec![0; len];
    input.read_exact(&mut result).unwrap();
    result
}

fn package(listener: &TcpListener, args: &[&str], input: &[u8], reply: &[u8]) {
    let name = format!("abb_exec:package\0{}", args.join("\0"));
    let mut service = Service::open(listener, &name);
    assert_eq!(bytes(&mut service, input.len()), input);
    service.output(reply);
    service.device_close();
}

#[test]
fn rust_cli_stream_install_and_uninstall() {
    let apk = b"synthetic APK body for loopback\n".repeat(500);
    let fixture = apk.clone();
    let (server, addr, peer) = with_device(move |listener| {
        package(listener, &["install", "-r", "-S", &fixture.len().to_string()], &fixture, b"Success\n");
        package(listener, &["uninstall", "org.example.fixture"], b"", b"Success\n");
    });
    let path = server.home.join("base.apk");
    fs::write(&path, apk).unwrap();
    let out = run(&server, addr, &["install", "--no-incremental", path.to_str().unwrap()]);
    assert_exit(&out, 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("Streamed install succeeded"));
    let out = run(&server, addr, &["uninstall", "org.example.fixture"]);
    assert_exit(&out, 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("Uninstalled org.example.fixture"));
    peer.join().unwrap();
}

#[test]
fn rust_cli_install_sessions_keep_split_and_package_transactions() {
    const BASE: &[u8] = b"first private fixture";
    const SPLIT: &[u8] = b"second private fixture with different data";
    let (server, addr, peer) = with_device(|listener| {
        let total = (BASE.len() + SPLIT.len()).to_string();
        package(listener, &["install-create", "-S", &total, "-r"], b"", b"Success: created session [61]\n");
        for (name, data) in [("base.apk", BASE), ("split.apk", SPLIT)] {
            package(listener, &["install-write", "-S", &data.len().to_string(), "61", name, "-"], data, b"Success\n");
        }
        package(listener, &["install-commit", "61"], b"", b"Success\n");
        package(listener, &["install-create", "--multi-package"], b"", b"Success: created parent [62]\n");
        package(listener, &["install-create"], b"", b"Success: created child [63]\n");
        package(listener, &["install-write", "-S", &BASE.len().to_string(), "63", "1_base.apk", "-"], BASE, b"Success\n");
        package(listener, &["install-add-session", "62", "63"], b"", b"Success\n");
        package(listener, &["install-commit", "62"], b"", b"Success\n");
    });
    let base = server.home.join("base.apk");
    let split = server.home.join("split.apk");
    fs::write(&base, BASE).unwrap();
    fs::write(&split, SPLIT).unwrap();
    let base = base.to_str().unwrap();
    let out = run(&server, addr, &["install-multiple", "--no-incremental", base, split.to_str().unwrap()]);
    assert_exit(&out, 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("Install-multiple succeeded"));
    let out = run(&server, addr, &["install-multi-package", base]);
    assert_exit(&out, 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("Atomic multi-package install succeeded"));
    peer.join().unwrap();
}

fn shell_frame(tag: u8, body: &[u8]) -> Vec<u8> {
    [&[tag][..], &(body.len() as u32).to_le_bytes(), body].concat()
}

#[test]
fn rust_cli_logcat_and_bugreport_keep_stream_and_exit_semantics() {
    let (server, addr, peer) = with_device(|listener| {
        let mut logcat = Service::open(listener,
            "shell,v2,TERM=xterm,raw:export ANDROID_LOG_TAGS='FixtureTag:I *:S'; exec logcat '-d' 'FixtureTag:I'");
        let log = shell_frame(1, b"log line\n");
        // A single shell record is split over two legitimate ADB writes.
        logcat.output(&log[..3]);
        logcat.output(&log[3..]);
        logcat.output(&shell_frame(2, b"diagnostic\n"));
        logcat.output(&shell_frame(3, &[0]));
        logcat.device_close();
        let mut report = Service::open(listener, "shell,v2,TERM=xterm,raw:bugreport");
        report.output(&shell_frame(1, b"complete report"));
        report.output(&shell_frame(3, &[0]));
        report.device_close();
        let mut interrupted = Service::open(listener, "shell,v2,TERM=xterm,raw:bugreport");
        interrupted.output(&shell_frame(1, b"partial report"));
        // This device disconnects without supplying a ShellV2 exit packet.
        drop(interrupted);
    });
    let out = run(&server, addr, &["logcat", "-d", "FixtureTag:I"]);
    assert_exit(&out, 0);
    assert_eq!(out.stdout, b"log line\n");
    assert_eq!(out.stderr, b"diagnostic\n");
    let report = server.home.join("report");
    let report_path = report.to_str().unwrap();
    assert_exit(&run(&server, addr, &["bugreport", report_path]), 0);
    assert_eq!(fs::read(&report).unwrap(), b"complete report");
    let out = run(&server, addr, &["bugreport", report_path]);
    assert_exit(&out, 1);
    assert!(String::from_utf8_lossy(&out.stderr).contains("before receiving an exit status"));
    assert_eq!(fs::read(&report).unwrap(), b"complete report");
    peer.join().unwrap();
}

fn sync_record(service: &mut Service) -> ([u8; 4], Vec<u8>) {
    let header = bytes(service, 8);
    let tag: [u8; 4] = header[..4].try_into().unwrap();
    let word = u32::from_le_bytes(header[4..].try_into().unwrap()) as usize;
    let len = if &tag == b"DONE" { 0 } else { word };
    assert!(len <= 64 * 1024, "SYNC frame size {len}");
    (tag, bytes(service, len))
}

fn receive_file(service: &mut Service) -> (String, Vec<u8>) {
    let (tag, destination) = sync_record(service);
    assert_eq!(&tag, b"SEND");
    let destination = String::from_utf8(destination).unwrap();
    let (path, mode) = destination.rsplit_once(',').unwrap();
    assert!(mode.parse::<u32>().is_ok());
    let mut content = Vec::new();
    loop {
        let (tag, chunk) = sync_record(service);
        if &tag == b"DONE" { break; }
        assert_eq!(&tag, b"DATA");
        content.extend_from_slice(&chunk);
    }
    (path.to_string(), content)
}

#[test]
fn rust_cli_push_install_stages_installs_and_cleans_up() {
    const TARGET: &str = "/data/local/tmp/base.apk";
    const BODY: &[u8] = b"private non-package push fixture";
    let (server, addr, peer) = with_device(|listener| {
        let mut sync = Service::open(listener, "sync:");
        assert_eq!(sync_record(&mut sync), (*b"STAT", TARGET.as_bytes().to_vec()));
        sync.output(b"STAT\0\0\0\0\0\0\0\0\0\0\0\0");
        let (path, content) = receive_file(&mut sync);
        assert_eq!(path, TARGET);
        assert_eq!(content, BODY);
        sync.output(b"OKAY\0\0\0\0");
        assert_eq!(sync_record(&mut sync), (*b"QUIT", vec![]));
        sync.device_close();
        let mut install = Service::open(listener, "exec:pm install -r '/data/local/tmp/base.apk'");
        install.output(b"Success\n");
        install.device_close();
        let cleanup = Service::open(listener, "exec:rm '/data/local/tmp/base.apk' </dev/null");
        cleanup.device_close();
    });
    let apk = server.home.join("base.apk");
    fs::write(&apk, BODY).unwrap();
    let out = run(&server, addr, &["install", "--no-streaming", "--no-incremental", apk.to_str().unwrap()]);
    assert_exit(&out, 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("Push install succeeded"));
    peer.join().unwrap();
}

#[test]
fn rust_cli_sync_transfers_nested_files_and_stops_on_device_failure() {
    let (server, addr, peer) = with_device(|listener| {
        let fixture = BTreeMap::from([
            ("/fixture/.dot".to_string(), b"dot file".to_vec()),
            ("/fixture/sub/file".to_string(), b"nested file".repeat(600)),
        ]);
        let mut success = Service::open(listener, "sync:");
        let mut remaining = fixture.clone();
        while !remaining.is_empty() {
            let (path, data) = receive_file(&mut success);
            assert_eq!(remaining.remove(&path).unwrap(), data);
            success.output(b"OKAY\0\0\0\0");
        }
        assert_eq!(sync_record(&mut success), (*b"QUIT", vec![]));
        success.device_close();
        let mut failure = Service::open(listener, "sync:");
        let (path, data) = receive_file(&mut failure);
        assert_eq!(fixture[&path], data);
        failure.output(b"FAIL\x06\0\0\0denied");
        // A second SEND (even if packaged in the same ADB burst) is forbidden.
        failure.client_close();
    });
    let dir = server.home.join("tree");
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join(".dot"), b"dot file").unwrap();
    fs::write(dir.join("sub/file"), b"nested file".repeat(600)).unwrap();
    let args = ["sync", dir.to_str().unwrap(), "/fixture"];
    assert_exit(&run(&server, addr, &args), 0);
    let out = run(&server, addr, &args);
    assert_exit(&out, 1);
    assert!(String::from_utf8_lossy(&out.stderr).contains("denied"));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("Sync complete"));
    peer.join().unwrap();
}
