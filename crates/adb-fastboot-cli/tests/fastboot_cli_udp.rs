//! Executable-CLI regressions for the Fastboot UDP transport (`udp:` serials).
//!
//! The peer below is an independent re-implementation of the AOSP
//! `fastboot/udp.cpp` device side: a 4-byte header `[id, flags, seq_be16]`,
//! a query → initialization handshake, per-packet acknowledgements and
//! continuation prompting. It deliberately does NOT import
//! `fastboot-protocol`, so a codec bug cannot make both sides agree.
//! No USB or device access: everything runs over loopback UDP.
//!
//! AOSP anchors (system/core `fastboot/udp.{h,cpp}` at android-17):
//! `kMaxConnectAttempts = 4`, `kMaxTransmissionAttempts = 120`,
//! `kResponseTimeoutMs = 500`, short packets are
//! "protocol error: incomplete header", exhaustion is
//! "no response from target", device errors are "target reported error: ".
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const ID_ERROR: u8 = 0x00;
const ID_QUERY: u8 = 0x01;
const ID_INIT: u8 = 0x02;
const ID_FASTBOOT: u8 = 0x03;
const FLAG_NONE: u8 = 0x00;
const FLAG_CONTINUATION: u8 = 0x01;

fn packet(id: u8, flags: u8, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id, flags, (seq >> 8) as u8, seq as u8];
    out.extend_from_slice(payload);
    out
}

/// A received datagram. Datagrams below the 4-byte header get sentinel fields.
struct Datagram {
    id: u8,
    flags: u8,
    seq: u16,
    payload: Vec<u8>,
}

fn parse_datagram(raw: &[u8]) -> Datagram {
    if raw.len() < 4 {
        return Datagram { id: 0xff, flags: 0xff, seq: 0xffff, payload: raw.to_vec() };
    }
    Datagram {
        id: raw[0],
        flags: raw[1],
        seq: ((raw[2] as u16) << 8) | raw[3] as u16,
        payload: raw[4..].to_vec(),
    }
}

struct PeerHandle {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<Vec<Datagram>>,
}

/// Spawn a scripted AOSP-style device. `respond` maps each received datagram
/// to the packets to send back, in order; returning several packets injects
/// stale responses. The peer records every datagram it receives.
fn spawn_peer<R>(mut respond: R) -> PeerHandle
where
    R: FnMut(&Datagram) -> Vec<Vec<u8>> + Send + 'static,
{
    let stop = Arc::new(AtomicBool::new(false));
    let stop_peer = stop.clone();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let port = socket.local_addr().unwrap().port();
    let thread = std::thread::spawn(move || {
        let mut received: Vec<Datagram> = Vec::new();
        while !stop_peer.load(Ordering::Relaxed) {
            let mut buf = [0u8; 65536];
            match socket.recv_from(&mut buf) {
                Ok((n, from)) => {
                    let datagram = parse_datagram(&buf[..n]);
                    for reply in respond(&datagram) {
                        socket.send_to(&reply, from).unwrap();
                    }
                    received.push(datagram);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }
        received
    });
    PeerHandle { port, stop, thread }
}

impl PeerHandle {
    fn finish(self) -> Vec<Datagram> {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.join().unwrap()
    }
}

struct CliRun {
    code: Option<i32>,
    timed_out: bool,
    stdout: String,
    stderr: String,
    elapsed: Duration,
}

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fb-udp-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli_udp(args: &[&str], port: u16, limit: Duration, tag: &str) -> CliRun {
    let started = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_fastboot-rs"))
        .args(["-s", &format!("udp:127.0.0.1:{port}")])
        .args(args)
        .env("HOME", temp_home(tag))
        .env_remove("ANDROID_SERIAL")
        .env_remove("ANDROID_PRODUCT_OUT")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = started + limit;
    let mut timed_out = false;
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() > deadline {
            timed_out = true;
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    CliRun {
        code: output.status.code(),
        timed_out,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        elapsed: started.elapsed(),
    }
}

#[test]
fn dead_endpoint_fails_within_the_aosp_query_budget() {
    let peer = spawn_peer(|_| vec![]);
    let run = run_cli_udp(&["getvar", "version"], peer.port, Duration::from_secs(5), "dead");
    let received = peer.finish();
    assert!(
        !run.timed_out,
        "fastboot-rs never exited against a silent endpoint ({} query datagrams seen); \
         AOSP bounds the query phase to 4 x 500ms",
        received.len()
    );
    assert_ne!(run.code, Some(0), "a silent endpoint must not exit successfully");
    assert!(
        run.elapsed < Duration::from_secs(5),
        "elapsed {:?} exceeds the AOSP 4 x 500ms budget by far",
        run.elapsed
    );
    assert!(
        run.stderr.contains("no response from target"),
        "stderr must name the failure: {}",
        run.stderr
    );
    assert_eq!(
        received.len(),
        4,
        "query phase must send exactly 4 attempts (AOSP kMaxConnectAttempts), sent {}",
        received.len()
    );
    for d in &received {
        assert_eq!((d.id, d.seq), (ID_QUERY, 0), "query packets must be id=QUERY seq=0");
    }
}

#[test]
fn short_response_headers_are_protocol_errors() {
    for short_len in 0..4usize {
        let bytes: Vec<u8> = (0..short_len).map(|i| 0xa0 + i as u8).collect();
        // The query answer itself is the short packet; nothing else follows.
        let peer = spawn_peer(move |d| {
            if d.id == ID_QUERY && d.seq == 0 {
                vec![bytes.clone()]
            } else {
                vec![]
            }
        });
        let run = run_cli_udp(
            &["getvar", "version"],
            peer.port,
            Duration::from_secs(8),
            &format!("short{short_len}"),
        );
        let received = peer.finish();
        let datagrams = received.len();
        assert!(
            !run.timed_out,
            "a {short_len}-byte response must fail fast, not retry forever ({datagrams} datagrams)"
        );
        assert_ne!(run.code, Some(0), "short header must fail the command");
        assert!(
            run.stderr.contains("incomplete header"),
            "len {short_len}: stderr must carry the AOSP diagnostic: {}",
            run.stderr
        );
    }
}

#[test]
fn stale_packets_are_ignored_without_resending() {
    let peer = spawn_peer(|d| {
        match (d.id, d.seq) {
            (ID_QUERY, 0) => vec![
                // A stale response first: wrong id and wrong sequence.
                packet(ID_FASTBOOT, FLAG_NONE, 0x0f0f, b"stale"),
                // Then the correct query response: next sequence is 1.
                packet(ID_QUERY, FLAG_NONE, 0, &[0, 1]),
            ],
            (ID_INIT, 1) => vec![packet(ID_INIT, FLAG_NONE, 1, &[0, 1, 0x20, 0x00])],
            // Command packet: ack with an empty response at the same sequence.
            (ID_FASTBOOT, 2) if !d.payload.is_empty() => vec![packet(ID_FASTBOOT, FLAG_NONE, 2, b"")],
            // Read prompt: the actual response.
            (ID_FASTBOOT, 3) => vec![packet(ID_FASTBOOT, FLAG_NONE, 3, b"OKAY0.4")],
            _ => vec![],
        }
    });
    let run = run_cli_udp(&["getvar", "version"], peer.port, Duration::from_secs(8), "stale");
    let received = peer.finish();
    assert!(!run.timed_out, "CLI hung: {}", run.stderr);
    assert_eq!(run.code, Some(0), "stale packets must not break the exchange: {}", run.stderr);
    assert!(run.stderr.contains("version: 0.4"), "stderr: {}", run.stderr);
    // Exactly one datagram per phase: a stale response must not trigger a resend.
    let summary: Vec<(u8, u16)> = received.iter().map(|d| (d.id, d.seq)).collect();
    assert_eq!(
        summary,
        vec![(ID_QUERY, 0), (ID_INIT, 1), (ID_FASTBOOT, 2), (ID_FASTBOOT, 3)],
        "unexpected resend pattern: {summary:?}"
    );
    assert_eq!(received[2].payload, b"getvar:version");
}

#[test]
fn error_packets_surface_the_device_text() {
    let peer = spawn_peer(|d| {
        match (d.id, d.seq) {
            (ID_QUERY, 0) => vec![packet(ID_QUERY, FLAG_NONE, 0, &[0, 1])],
            (ID_INIT, 1) => vec![packet(ID_INIT, FLAG_NONE, 1, &[0, 1, 0x20, 0x00])],
            // Command packet: ack, then the read prompt gets an ERROR packet.
            (ID_FASTBOOT, 2) if !d.payload.is_empty() => vec![packet(ID_FASTBOOT, FLAG_NONE, 2, b"")],
            (ID_FASTBOOT, 3) => vec![packet(ID_ERROR, FLAG_NONE, 3, b"device exploded")],
            _ => vec![],
        }
    });
    let run = run_cli_udp(&["getvar", "version"], peer.port, Duration::from_secs(8), "errpkt");
    assert!(!run.timed_out, "CLI hung: {}", run.stderr);
    assert_ne!(run.code, Some(0), "an error packet must fail the command");
    assert!(
        run.stderr.contains("target reported error: device exploded"),
        "stderr must carry the AOSP error text: {}",
        run.stderr
    );
}

#[test]
fn continued_error_packets_are_concatenated() {
    let peer = spawn_peer(|d| {
        match (d.id, d.seq) {
            (ID_QUERY, 0) => vec![packet(ID_QUERY, FLAG_NONE, 0, &[0, 1])],
            (ID_INIT, 1) => vec![packet(ID_INIT, FLAG_NONE, 1, &[0, 1, 0x20, 0x00])],
            (ID_FASTBOOT, 2) if !d.payload.is_empty() => vec![packet(ID_FASTBOOT, FLAG_NONE, 2, b"")],
            // Read prompt: an ERROR response that continues.
            (ID_FASTBOOT, 3) => vec![packet(ID_ERROR, FLAG_CONTINUATION, 3, b"part-")],
            // The host prompts for the rest with an id=ERROR empty packet.
            (ID_ERROR, 4) => vec![packet(ID_ERROR, FLAG_NONE, 4, b"two")],
            _ => vec![],
        }
    });
    let run = run_cli_udp(&["getvar", "version"], peer.port, Duration::from_secs(8), "errcont");
    assert!(!run.timed_out, "CLI hung: {}", run.stderr);
    assert_ne!(run.code, Some(0));
    assert!(
        run.stderr.contains("target reported error: part-two"),
        "continued error payloads must be joined: {}",
        run.stderr
    );
}

#[test]
fn invalid_initialization_responses_are_rejected() {
    for (response, expected, tag) in [
        ([0u8, 0, 0x02, 0x00], "target reported invalid protocol version 0", "badver"),
        ([0u8, 1, 0x01, 0x00], "target reported invalid packet size 256", "badsize"),
    ] {
        let peer = spawn_peer(move |d| {
            match (d.id, d.seq) {
                (ID_QUERY, 0) => vec![packet(ID_QUERY, FLAG_NONE, 0, &[0, 1])],
                (ID_INIT, 1) => vec![packet(ID_INIT, FLAG_NONE, 1, &response)],
                _ => vec![],
            }
        });
        let run = run_cli_udp(&["getvar", "version"], peer.port, Duration::from_secs(8), tag);
        assert!(!run.timed_out, "CLI hung: {}", run.stderr);
        assert_ne!(run.code, Some(0));
        assert!(
            run.stderr.contains(expected),
            "stderr: {}",
            run.stderr
        );
    }
}

#[test]
fn sequence_numbers_wrap_after_the_query_handshake() {
    let peer = spawn_peer(|d| {
        match (d.id, d.seq) {
            // Next sequence is 0xffff: init wraps back to 0 for commands.
            (ID_QUERY, 0) => vec![packet(ID_QUERY, FLAG_NONE, 0, &[0xff, 0xff])],
            (ID_INIT, 0xffff) => vec![packet(ID_INIT, FLAG_NONE, 0xffff, &[0, 1, 0x20, 0x00])],
            (ID_FASTBOOT, 0) if !d.payload.is_empty() => vec![packet(ID_FASTBOOT, FLAG_NONE, 0, b"")],
            (ID_FASTBOOT, 1) => vec![packet(ID_FASTBOOT, FLAG_NONE, 1, b"OKAY0.4")],
            _ => vec![],
        }
    });
    let run = run_cli_udp(&["getvar", "version"], peer.port, Duration::from_secs(8), "wrap");
    assert!(!run.timed_out, "CLI hung: {}", run.stderr);
    assert_eq!(run.code, Some(0), "sequence wrap must not break the exchange: {}", run.stderr);
    assert!(run.stderr.contains("version: 0.4"));
}

#[test]
fn oversized_logical_responses_fail_instead_of_truncating() {
    // 5000 logical bytes over 508-byte packets: the read buffer is smaller.
    let big: Vec<u8> = (0..5000u32).map(|i| (i % 253) as u8).collect();
    let mut chunk_index = 0usize;
    let peer = spawn_peer(move |d| {
        match (d.id, d.seq) {
            (ID_QUERY, 0) => vec![packet(ID_QUERY, FLAG_NONE, 0, &[0, 1])],
            (ID_INIT, 1) => vec![packet(ID_INIT, FLAG_NONE, 1, &[0, 1, 0x02, 0x00])],
            (ID_FASTBOOT, 2) if !d.payload.is_empty() => vec![packet(ID_FASTBOOT, FLAG_NONE, 2, b"")],
            (ID_FASTBOOT, _) if d.payload.is_empty() => {
                chunk_index += 1;
                if chunk_index < 10 {
                    let start = (chunk_index - 1) * 508;
                    vec![packet(ID_FASTBOOT, FLAG_CONTINUATION, d.seq, &big[start..start + 508])]
                } else {
                    vec![packet(ID_FASTBOOT, FLAG_NONE, d.seq, &big[9 * 508..])]
                }
            }
            _ => vec![],
        }
    });
    let run = run_cli_udp(&["getvar", "version"], peer.port, Duration::from_secs(8), "overflow");
    assert!(!run.timed_out, "CLI hung: {}", run.stderr);
    assert_ne!(run.code, Some(0), "an oversized response must fail, not truncate");
    assert!(
        run.stderr.contains("more fastboot data than requested buffer"),
        "stderr: {}",
        run.stderr
    );
}

#[test]
fn multi_packet_download_is_chunked_and_acked() {
    // Device max packet 512 → 508-byte data payload chunks: 508 + 508 + 8.
    let image: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
    let image_len = image.len();
    // Separate directory: run_cli_udp wipes its own HOME per invocation.
    let image_path = temp_home("chunk-img").join("udpboot.img");
    std::fs::write(&image_path, &image).unwrap();
    let vars: Vec<(&str, &str)> = vec![
        ("version", "0.4"),
        ("has-slot:udpboot", "yes"),
        ("current-slot", "a"),
        ("is-logical:udpboot", "no"),
        ("is-logical:udpboot_a", "no"),
        ("partition-size:udpboot", "0x1000"),
        ("partition-size:udpboot_a", "0x1000"),
        ("max-download-size", "0x10000000"),
    ];
    let mut pending: Vec<u8> = Vec::new();
    let mut downloaded: Vec<u8> = Vec::new();
    let mut downloading = false;
    let peer = spawn_peer(move |d| {
        if d.id == ID_QUERY {
            return vec![packet(ID_QUERY, FLAG_NONE, d.seq, &[0, 1])];
        }
        if d.id == ID_INIT {
            return vec![packet(ID_INIT, FLAG_NONE, d.seq, &[0, 1, 0x02, 0x00])];
        }
        if d.id != ID_FASTBOOT {
            return vec![];
        }
        let ack = packet(ID_FASTBOOT, FLAG_NONE, d.seq, b"");
        if d.payload.is_empty() {
            // Read prompt: serve the response stashed by the last command.
            return vec![packet(ID_FASTBOOT, FLAG_NONE, d.seq, &pending)];
        }
        let command = String::from_utf8_lossy(&d.payload).into_owned();
        if let Some(name) = command.strip_prefix("getvar:") {
            let value = vars
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
                .unwrap_or_default();
            pending = format!("OKAY{value}").into_bytes();
            return vec![ack];
        }
        if let Some(size) = command.strip_prefix("download:") {
            assert_eq!(size, "00000400", "unexpected download size {size}");
            downloading = true;
            pending = b"DATA00000400".to_vec();
            return vec![ack];
        }
        if downloading {
            // Data chunk: accumulate; the final chunk ends the transfer.
            downloaded.extend_from_slice(&d.payload);
            if downloaded.len() == image_len {
                downloading = false;
                pending = b"OKAY".to_vec();
            }
            return vec![ack];
        }
        if command.starts_with("flash:") {
            pending = b"OKAY".to_vec();
            return vec![ack];
        }
        vec![]
    });
    let run = run_cli_udp(
        &["flash", "udpboot", image_path.to_str().unwrap()],
        peer.port,
        Duration::from_secs(15),
        "chunk",
    );
    let received = peer.finish();
    assert!(!run.timed_out, "CLI hung: {}", run.stderr);
    assert_eq!(run.code, Some(0), "multi-packet flash must succeed: {}", run.stderr);
    assert!(run.stdout.contains("Connected to fastboot target"), "stdout: {}", run.stdout);
    // Data chunks: three packets of 508, 508, 8 with continuation flags.
    let chunks: Vec<&Datagram> = received
        .iter()
        .filter(|d| d.id == ID_FASTBOOT && !d.payload.is_empty() && is_data_chunk(&d.payload))
        .collect();
    assert_eq!(
        chunks.iter().map(|d| d.payload.len()).collect::<Vec<_>>(),
        vec![508usize, 508, 8],
        "image must be chunked to the negotiated 512-byte packet size"
    );
    assert_eq!(
        chunks.iter().map(|d| d.flags).collect::<Vec<_>>(),
        vec![FLAG_CONTINUATION, FLAG_CONTINUATION, FLAG_NONE],
        "non-final data packets must carry the continuation flag"
    );
    let reassembled: Vec<u8> =
        chunks.iter().flat_map(|d| d.payload.iter().copied()).collect();
    assert_eq!(reassembled, image, "the device must receive the exact image bytes");
}

/// Data chunks are the non-command FASTBOOT payloads (raw image bytes).
fn is_data_chunk(payload: &[u8]) -> bool {
    !(payload.starts_with(b"getvar:")
        || payload.starts_with(b"download:")
        || payload.starts_with(b"flash:"))
}
