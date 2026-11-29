//! ADB shell client: ShellV2 streaming, raw shell execution, and direct adbd shell.
//!
//! Maps to AOSP `vendor/adb/client/` shell command handling.
//! These functions operate over a raw `Transport` (direct USB/TCP to adbd)
//! or through the ADB server forwarding mode.

use std::io::{Read, Write};
use std::time::Duration;

use adb_protocol::{
    AdbMessageHeader, ShellV2Error, ShellV2Packet, Transport, TransportError,
    A_CLSE, A_OKAY, A_WRTE,
};

use super::protocol::open_service;
use super::auth::default_auth;
#[allow(unused_imports)]
use super::transport::connect_and_handshake_with_tls_upgrade;

/// Reassemble a ShellV2 byte stream and demultiplex it into stdout/stderr,
/// recording the remote exit code.
///
/// The buffer is deliberately *accumulated* across ADB WRTE frames: a single
/// ShellV2 packet can span several frames, so parsing each frame in isolation
/// would split a real packet and (previously) leak its header bytes to stdout.
/// AOSP `shell_service_protocol.cpp` frames as 1-byte id + little-endian u32
/// length, and `read_and_dump_protocol` only ever acts on stdout/stderr/exit.
///
/// Incomplete trailing bytes are left in `remainder` for the caller to extend
/// with the next frame. An unrecognized-but-complete id is consumed and
/// ignored (never surfaced as raw output).
fn drain_shell_v2_stream(
    remainder: &mut Vec<u8>,
    captured: &mut Option<Vec<u8>>,
    exit_code: &mut Option<u8>,
) -> Result<(), Box<dyn std::error::Error>> {
    loop {
        match ShellV2Packet::parse(remainder) {
            Ok((pkt, consumed)) => {
                match pkt {
                    ShellV2Packet::Stdout(data) => {
                        if let Some(buf) = captured.as_mut() {
                            buf.extend_from_slice(data);
                        }
                        std::io::stdout().write_all(data)?;
                        std::io::stdout().flush()?;
                    }
                    ShellV2Packet::Stderr(data) => {
                        if let Some(buf) = captured.as_mut() {
                            buf.extend_from_slice(data);
                        }
                        std::io::stderr().write_all(data)?;
                        std::io::stderr().flush()?;
                    }
                    ShellV2Packet::ExitCode(code) => {
                        *exit_code = Some(code);
                    }
                    _ => {}
                }
                remainder.drain(..consumed);
            }
            // Incomplete packet: wait for the remainder of the frame(s).
            Err(ShellV2Error::HeaderTooShort) | Err(ShellV2Error::PayloadTooShort { .. }) => {
                break;
            }
            // Complete packet with an unknown id: skip it (AOSP ignores it)
            // rather than dumping it to stdout as raw bytes.
            Err(ShellV2Error::UnknownStreamId(_)) => {
                let len = u32::from_le_bytes([
                    remainder[1],
                    remainder[2],
                    remainder[3],
                    remainder[4],
                ]) as usize;
                remainder.drain(..5 + len);
            }
        }
    }
    Ok(())
}

/// Stream shell output (Shell v2 packets) to stdout/stderr until exit or CLSE,
/// returning the captured bytes plus the remote exit code.
///
/// `exit_code` is `None` when the stream ended without an ExitCode packet
/// (matching AOSP, which reserves 255 for unexpected disconnection). This is
/// the entry point for callers that must relay the remote code as their own
/// process status; use [`stream_shell_v2`] for the legacy error-on-nonzero
/// contract.
pub fn stream_shell_v2_exit(
    transport: &mut dyn Transport,
    local_id: u32,
    mut _remote_id: u32,
    capture: bool,
) -> Result<(Option<Vec<u8>>, Option<u8>), Box<dyn std::error::Error>> {
    let mut captured = if capture { Some(Vec::new()) } else { None };
    let mut exit_code = None;
    let mut remainder: Vec<u8> = Vec::new();
    loop {
        let (hdr, payload) = match transport.recv_message() {
            Ok(msg) => msg,
            Err(TransportError::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                break
            }
            Err(e) => {
                return Err(format!("Stream error: {e}").into());
            }
        };

        match hdr.command {
            A_OKAY => {
                _remote_id = hdr.arg0;
            }
            A_WRTE => {
                let ack = AdbMessageHeader::new(A_OKAY, local_id, hdr.arg0, &[]);
                let _ = transport.send_message(&ack, &[]);

                // Accumulate this frame's payload with any bytes left over from
                // a previous frame so cross-frame packets are reassembled.
                remainder.extend_from_slice(&payload);
                drain_shell_v2_stream(&mut remainder, &mut captured, &mut exit_code)?;
            }
            A_CLSE => {
                let ack = AdbMessageHeader::new(A_CLSE, local_id, hdr.arg0, &[]);
                let _ = transport.send_message(&ack, &[]);
                break;
            }
            _ => {}
        }
    }
    Ok((captured, exit_code))
}

/// Stream shell output (Shell v2 packets) to stdout/stderr until exit or CLSE.
///
/// Return normally only after the peer sends a successful ShellV2 exit status.
/// Callers relaying the process code directly use [`stream_shell_v2_exit`].
pub fn stream_shell_v2(
    transport: &mut dyn Transport,
    local_id: u32,
    remote_id: u32,
    capture: bool,
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    require_shell_success(stream_shell_v2_exit(transport, local_id, remote_id, capture)?)
}

fn require_shell_success(
    (captured, status): (Option<Vec<u8>>, Option<u8>),
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    match status {
        Some(0) => Ok(captured),
        Some(code) => Err(format!("remote shell exited with code {code}").into()),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "remote shell disconnected before receiving an exit status",
        )
        .into()),
    }
}

/// Stream shell output via ADB server forwarding mode.
///
/// After `send_host_request("shell,v2,raw:...")` + `read_status()` OKAY,
/// the server returns the shell output as a raw byte stream (no ADB
/// WRTE framing), followed by a CLSE or connection close.
///
/// The stream is still ShellV2-framed, so it is reassembled across reads and
/// demultiplexed into stdout/stderr; the remote exit code is returned so the
/// caller can relay it.
pub fn stream_shell_v2_server(
    transport: &mut dyn Transport,
    capture: bool,
) -> Result<(Option<Vec<u8>>, Option<u8>), Box<dyn std::error::Error>> {

    let mut captured = if capture { Some(Vec::new()) } else { None };
    let mut exit_code = None;
    let mut buf = [0u8; 8192];
    let mut remainder = Vec::new();

    loop {
        let n = match transport.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::UnexpectedEof
                    || e.kind() == std::io::ErrorKind::ConnectionReset
                {
                    break;
                }
                return Err(e.into());
            }
        };

        remainder.extend_from_slice(&buf[..n]);
        drain_shell_v2_stream(&mut remainder, &mut captured, &mut exit_code)?;
    }

    Ok((captured, exit_code))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StdinEscape {
    StartOfLine,
    MidFlow,
    InEscape,
}

fn stdin_state_after(ch: u8) -> StdinEscape {
    if ch == b'\n' || ch == b'\r' {
        StdinEscape::StartOfLine
    } else {
        StdinEscape::MidFlow
    }
}

/// AOSP `stdin_read_thread_loop` escape handling (commandline.cpp:545-585).
/// Returns the next state, the bytes to forward, and whether `~.` was seen.
fn escape_stdin_byte(state: StdinEscape, ch: u8) -> (StdinEscape, Vec<u8>, bool) {
    match (state, ch) {
        (StdinEscape::InEscape, b'.') => (StdinEscape::StartOfLine, Vec::new(), true),
        (StdinEscape::InEscape, b'~') => (StdinEscape::MidFlow, vec![b'~'], false),
        (StdinEscape::InEscape, _) => {
            // Swallowed escape char was not part of a valid sequence: emit both.
            (stdin_state_after(ch), vec![b'~', ch], false)
        }
        (StdinEscape::StartOfLine, b'~') => (StdinEscape::InEscape, Vec::new(), false),
        (_, b'~') => (StdinEscape::MidFlow, vec![b'~'], false),
        _ => (stdin_state_after(ch), vec![ch], false),
    }
}

/// Stream ShellV2 output through ADB server forwarding mode while forwarding
/// local stdin as ShellV2 `Stdin` packets.
///
/// Only safe in server forwarding mode: there the connection is a raw byte
/// stream (no ADB WRTE/A_OKAY on this socket), so a dup'd write side cannot
/// steal the single reader's frames. Direct USB/TCP keeps the output-only path.
pub fn stream_shell_v2_server_with_stdin(
    transport: &mut dyn Transport,
    capture: bool,
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    if let Some(mut writer) = transport.try_clone_box() {
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            let mut stdin = stdin.lock();
            let mut state = StdinEscape::StartOfLine;
            let mut byte = [0u8; 1];
            loop {
                match stdin.read(&mut byte) {
                    Ok(0) => {
                        let mut packet = Vec::new();
                        ShellV2Packet::CloseStdin.encode(&mut packet);
                        let _ = writer.write_all(&packet);
                        let _ = writer.flush();
                        break;
                    }
                    Ok(_) => {
                        let (next, out, disconnect) = escape_stdin_byte(state, byte[0]);
                        state = next;
                        if disconnect {
                            eprintln!("\r\n[ disconnected ]\r\n");
                            std::process::exit(0);
                        }
                        if out.is_empty() {
                            continue;
                        }
                        let mut packet = Vec::new();
                        ShellV2Packet::Stdin(&out).encode(&mut packet);
                        if writer.write_all(&packet).is_err() || writer.flush().is_err() {
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
    }
    // ABB's existing caller consumes captured output but does not relay the
    // exit code. Preserve its API while shell uses the new status-aware path.
    stream_shell_v2_server(transport, capture).map(|(captured, _exit_code)| captured)
}

/// Build the shell service string `shell[,v2][,TERM=<t>][,<mode>]:<command>`.
///
/// AOSP `ShellServiceString()` (packages/modules/adb/client/commandline.cpp):
/// whenever the shell protocol is in use, a set local `TERM` is appended right
/// after `v2` and *before* the terminal-mode argument (`raw`/`pty`). The
/// command is appended verbatim — the caller's argument list is never re-split
/// or re-quoted here.
///
/// Callers that format their own service string must route through this helper
/// to get the `TERM` argument; `main_adb.rs`'s `shell` arm still does not.
pub(crate) fn shell_service_string(term: Option<&str>, mode: &str, cmd: &str) -> String {
    match term {
        Some(term) => format!("shell,v2,TERM={term},{mode}:{cmd}"),
        None => format!("shell,v2,{mode}:{cmd}"),
    }
}

/// Local `TERM`, mirroring AOSP's `getenv("TERM") != nullptr` gate.
///
/// Service strings are UTF-8 in this client, so a non-UTF-8 `TERM` is dropped
/// rather than lossily rewritten into a different terminal name.
pub(crate) fn local_term() -> Option<String> {
    std::env::var_os("TERM").and_then(|value| value.into_string().ok())
}

/// AOSP logcat() quotes the host tag filter and each remote argument separately.
pub(crate) fn logcat_command(args: &[String]) -> String {
    let tags = std::env::var("ANDROID_LOG_TAGS").unwrap_or_default();
    let mut command = format!(
        "export ANDROID_LOG_TAGS={}; exec logcat",
        adb_protocol::escape_arg(&tags),
    );
    for arg in args {
        command.push(' ');
        command.push_str(&adb_protocol::escape_arg(arg));
    }
    command
}

/// Open shell connection and stream output to stdout.
pub fn run_shell(
    transport: &mut dyn Transport,
    cmd: &str,
    capture: bool,
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    run_shell_with_term(transport, local_term().as_deref(), cmd, capture)
}

/// [`run_shell`] with the terminal type injected, so the service string can be
/// exercised deterministically without touching the process environment.
fn run_shell_with_term(
    transport: &mut dyn Transport,
    term: Option<&str>,
    cmd: &str,
    capture: bool,
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    let dest = shell_service_string(term, "raw", cmd);
    if transport.is_server_forwarding() {
        super::protocol::open_server_service(transport, &dest)?;
        return require_shell_success(stream_shell_v2_server(transport, capture)?);
    }
    let (local_id, remote_id) = open_service(transport, &dest, 1)?;
    stream_shell_v2(transport, local_id, remote_id, capture)
}

/// Connect to adbd, handshake, run shell, return captured output.
#[allow(dead_code)]
pub fn shell_over_adbd(cmd: &str, addr: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use adb_protocol::TcpTransport;

    let transport = TcpTransport::connect_timeout(addr, Duration::from_secs(3))
        .map_err(|e| format!("Cannot connect to adbd at {addr}: {e}"))?;
    let (_info, mut transport) =
        connect_and_handshake_with_tls_upgrade(transport, b"host::features=shell_v2,cmd", default_auth())?;
    let captured = run_shell(&mut transport, cmd, true)?;
    Ok(captured.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use adb_protocol::A_OPEN;

    fn run(bytes: &[u8]) -> (Vec<u8>, bool) {
        let mut state = StdinEscape::StartOfLine;
        let mut out = Vec::new();
        let mut disconnected = false;
        for &byte in bytes {
            let (next, emitted, disc) = escape_stdin_byte(state, byte);
            state = next;
            disconnected |= disc;
            out.extend_from_slice(&emitted);
        }
        (out, disconnected)
    }

    #[test]
    fn plain_stdin_is_forwarded_byte_for_byte() {
        let (out, disconnected) = run(b"hello\nworld");
        assert_eq!(out, b"hello\nworld");
        assert!(!disconnected);
    }

    #[test]
    fn tilde_dot_disconnects_without_forwarding() {
        let (out, disconnected) = run(b"~.");
        assert!(disconnected);
        assert!(out.is_empty());
    }

    #[test]
    fn doubled_tilde_emits_one_literal_tilde() {
        let (out, disconnected) = run(b"~~");
        assert_eq!(out, b"~");
        assert!(!disconnected);
    }

    #[test]
    fn invalid_escape_emits_tilde_and_the_byte() {
        let (out, disconnected) = run(b"~x");
        assert_eq!(out, b"~x");
        assert!(!disconnected);
    }

    #[test]
    fn escape_only_applies_at_start_of_line() {
        // A tilde mid-line is a normal character; only the leading one is eaten.
        let (out, _) = run(b"a~.");
        assert_eq!(out, b"a~.");
    }

    // --- service string (AOSP `ShellServiceString`) ---

    #[test]
    fn service_string_puts_term_between_v2_and_raw() {
        assert_eq!(
            shell_service_string(Some("xterm-256color"), "raw", "echo hi"),
            "shell,v2,TERM=xterm-256color,raw:echo hi"
        );
    }

    #[test]
    fn service_string_without_term_is_unchanged() {
        assert_eq!(
            shell_service_string(None, "raw", "echo hi"),
            "shell,v2,raw:echo hi"
        );
    }

    #[test]
    fn service_string_term_precedes_pty_mode() {
        assert_eq!(
            shell_service_string(Some("screen-256color"), "pty", "sh -l"),
            "shell,v2,TERM=screen-256color,pty:sh -l"
        );
    }

    #[test]
    fn service_string_keeps_remote_command_verbatim() {
        let cmd = "sh -c 'a b' --flag=\"x y\"";
        assert_eq!(
            shell_service_string(Some("xterm"), "raw", cmd),
            format!("shell,v2,TERM=xterm,raw:{cmd}")
        );
    }

    #[test]
    fn empty_but_set_term_is_forwarded_like_aosp() {
        // AOSP gates on `getenv("TERM") != nullptr`, so TERM= is sent as-is.
        assert_eq!(
            shell_service_string(Some(""), "raw", "echo hi"),
            "shell,v2,TERM=,raw:echo hi"
        );
    }

    /// Minimal transport that records A_OPEN destinations and replays frames.
    struct RecordingTransport {
        opened: Vec<String>,
        frames: std::collections::VecDeque<(AdbMessageHeader, Vec<u8>)>,
    }

    impl RecordingTransport {
        fn completed_shell() -> Self {
            let exit_zero = [3, 1, 0, 0, 0, 0];
            Self {
                opened: Vec::new(),
                frames: [
                    (AdbMessageHeader::new(A_OKAY, 2, 1, &[]), Vec::new()),
                    (
                        AdbMessageHeader::new(A_WRTE, 2, 1, &exit_zero),
                        exit_zero.to_vec(),
                    ),
                    (AdbMessageHeader::new(A_CLSE, 2, 1, &[]), Vec::new()),
                ]
                .into(),
            }
        }
    }

    impl std::io::Read for RecordingTransport {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }

    impl std::io::Write for RecordingTransport {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Transport for RecordingTransport {
        fn send_message(
            &mut self,
            header: &AdbMessageHeader,
            payload: &[u8],
        ) -> Result<(), TransportError> {
            if header.command == A_OPEN {
                self.opened.push(String::from_utf8_lossy(payload).into_owned());
            }
            Ok(())
        }

        fn recv_message(&mut self) -> Result<(AdbMessageHeader, Vec<u8>), TransportError> {
            self.frames.pop_front().ok_or_else(|| {
                TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "no more frames",
                ))
            })
        }
    }

    #[test]
    fn run_shell_opens_the_service_with_the_local_term() {
        let mut transport = RecordingTransport::completed_shell();
        run_shell_with_term(&mut transport, Some("xterm-256color"), "echo hi", true).unwrap();
        assert_eq!(
            transport.opened,
            vec!["shell,v2,TERM=xterm-256color,raw:echo hi".to_string()]
        );
    }

    #[test]
    fn run_shell_without_term_opens_the_legacy_service() {
        let mut transport = RecordingTransport::completed_shell();
        run_shell_with_term(&mut transport, None, "echo hi", true).unwrap();
        assert_eq!(
            transport.opened,
            vec!["shell,v2,raw:echo hi".to_string()]
        );
    }
}
