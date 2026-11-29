//! ASocket abstraction — the core socket state machine for ADB host server.
//!
//! Mirrors AOSP `vendor/adb/sockets.cpp`:
//!
//! - **LocalSocket** — wraps a local TcpStream fd; writes data to the client.
//! - **RemoteSocket** — talks to a device service over a `Transport` using ADB
//!   protocol frames (A_WRTE / A_OKAY / A_CLSE).
//! - **SmartSocket** — parses hex-length-prefixed commands from a client stream,
//!   routes `host:*` services via `dispatch_host_service`, and bridges device
//!   services to a `RemoteSocket`.
//!
//! The AOSP `asocket` is a C struct with mutable function-pointer vtables that
//! get rewired at runtime (`local_socket_ready_notify`, etc.).  Here we use an
//! enum + explicit functions instead, keeping the runtime semantics while
//! maintaining Rust's type safety.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use adb_protocol::{AdbMessageHeader, Transport, A_CLSE, A_OKAY, A_WRTE};
use super::binding::{self, Binding};
use crate::server::models::{DeviceOrigin, TransportRegistry};
use crate::server::services::device_service_to_socket;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum hex-length-prefixed command size (AOSP `MAX_PAYLOAD` — 4 KiB).
const MAX_CMD_LEN: usize = 4096;

/// Buffer size for data relay between smart socket and remote socket.
const RELAY_BUF_SIZE: usize = 65536;

// ---------------------------------------------------------------------------
// ASocket enum
// ---------------------------------------------------------------------------

/// ADB socket types, mirroring AOSP `asocket` struct variants.
///
/// Unlike AOSP's struct-with-function-pointers design, Rust's enum allows
/// compile-time dispatch.  The AOSP pattern of rewiring a socket's callbacks
/// at runtime (e.g. `local_socket_ready_notify`) is expressed here as
/// transitions between enum variants.
#[allow(dead_code)]
pub(crate) enum ASocket {
    /// Local socket bound to a TCP client stream.
    Local(LocalSocket),
    /// Remote socket connected to a device service via a `Transport`.
    Remote(RemoteSocket),
    /// Smart socket: parses hex-length-prefixed commands, routes to host
    /// services or bridges to device services.
    Smart(SmartSocket),
}

// ---------------------------------------------------------------------------
// LocalSocket
// ---------------------------------------------------------------------------

/// A local TCP socket — wraps the client's `TcpStream`.
///
/// Mirrors AOSP's `local_socket_enqueue` / `local_socket_ready` / `local_socket_close`.
/// In AOSP the local socket writes to its fd when data arrives from the peer;
/// here we just hold the stream because the bridge threads own the I/O.
#[derive(Debug)]
pub(crate) struct LocalSocket {
    /// Local socket ID (allocated monotonically, like AOSP `local_socket_next_id`).
    pub id: u32,
    /// The client TCP stream.
    pub stream: TcpStream,
}

// ---------------------------------------------------------------------------
// RemoteSocket
// ---------------------------------------------------------------------------

/// Remote socket — sends/receives ADB protocol frames to/from a device service.
///
/// Mirrors AOSP's `remote_socket_enqueue` / `remote_socket_ready` / `remote_socket_shutdown` / `remote_socket_close`.
/// Created via [`connect_to_remote`] which sends A_OPEN and waits for A_OKAY.
pub(crate) struct RemoteSocket {
    /// Our local ID for this stream (arg1 in A_WRTE, or arg0 in A_OKAY from peer).
    pub local_id: u32,
    /// The peer's (remote) ID for this stream (arg0 in A_WRTE from peer, or arg1 in A_OKAY).
    pub remote_id: u32,
    /// The authenticated transport to the device.
    pub transport: Box<dyn Transport>,
}

impl RemoteSocket {
    /// Send a WRITE frame to the device and wait for OKAY.
    pub(crate) fn send_data(&mut self, data: &[u8]) -> Result<(), String> {
        let wrte_hdr = AdbMessageHeader::new(A_WRTE, self.local_id, self.remote_id, data);
        self.transport
            .send_message(&wrte_hdr, data)
            .map_err(|e| format!("RemoteSocket WRITE failed: {e}"))?;
        let (ack_hdr, _) = self
            .transport
            .recv_message()
            .map_err(|e| format!("RemoteSocket ACK recv failed: {e}"))?;
        if ack_hdr.command != A_OKAY {
            return Err(format!(
                "RemoteSocket expected A_OKAY after WRITE, got cmd={:#010x}",
                ack_hdr.command
            ));
        }
        Ok(())
    }

    /// Send a CLOSE frame to the device.
    pub(crate) fn send_close(&mut self) -> Result<(), String> {
        let clse_hdr = AdbMessageHeader::new(A_CLSE, self.local_id, self.remote_id, &[]);
        self.transport
            .send_message(&clse_hdr, &[])
            .map_err(|e| format!("RemoteSocket CLOSE failed: {e}"))?;
        // A_CLSE might not get a reply, so don't wait for one.
        Ok(())
    }

    /// Receive the next frame from the device.
    /// Returns `(command, arg0, arg1, payload)` or `None` on disconnect.
    pub(crate) fn recv_frame(&mut self) -> Option<(u32, u32, u32, Vec<u8>)> {
        let (hdr, payload) = self.transport.recv_message().ok()?;
        Some((hdr.command, hdr.arg0, hdr.arg1, payload))
    }

    /// Send an OKAY acknowledgement back to the device.
    pub(crate) fn send_okay(&mut self, their_local_id: u32, their_remote_id: u32) {
        let ack = AdbMessageHeader::new(A_OKAY, their_local_id, their_remote_id, &[]);
        let _ = self.transport.send_message(&ack, &[]);
    }
}

// ---------------------------------------------------------------------------
// SmartSocket
// ---------------------------------------------------------------------------

/// A smart socket — parses hex-length-prefixed commands from a client stream.
///
/// Mirrors AOSP's `smart_socket_enqueue` / `smart_socket_ready` / `smart_socket_close`.
/// The smart socket sits between a local TCP client and either a host service
/// handler or a remote device service.
///
/// The protocol is:
///   1. Client sends 4 hex chars (ASCII) representing the command length.
///   2. Client sends that many bytes of command text.
///   3. Commands starting with `host:` are host services (devices, connect,
///      forward, etc.) handled by `dispatch_host_service`.
///   4. Commands starting with `host:transport:*`, `host:tport:*`, etc.
///      select a device transport.  Subsequent commands (without `host:`)
///      are device services (shell, exec, etc.) sent via A_OPEN to adbd.
///   5. Non-`host:` commands are device services — the smart socket sends
///      A_OPEN to the device and bridges data bidirectionally.
pub(crate) struct SmartSocket {
    /// The client TCP stream.
    pub stream: TcpStream,
    /// Pending data buffer (used for partial reads, matching AOSP's
    /// `smart_socket_data`).
    pub buffer: Vec<u8>,
}

impl SmartSocket {
    /// Create a new `SmartSocket` wrapping a client TcpStream.
    pub(crate) fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    /// Read one hex-length-prefixed command from the client.
    ///
    /// Returns `Ok(Some(cmd))` on success, `Ok(None)` when the client
    /// disconnects (EOF), or `Err(...)` on protocol error.
    pub(crate) fn read_command(&mut self) -> Result<Option<String>, String> {
        let mut len_buf = [0u8; 4];
        if self.stream.read_exact(&mut len_buf).is_err() {
            return Ok(None);
        }
        let len_str = std::str::from_utf8(&len_buf)
            .map_err(|_| "Invalid UTF-8 in length prefix".to_string())?;
        let cmd_len = usize::from_str_radix(len_str, 16)
            .map_err(|_| format!("Invalid hex length: {len_str}"))?;

        if cmd_len == 0 || cmd_len > MAX_CMD_LEN {
            return Err(format!("Invalid command length: {cmd_len}"));
        }

        let mut cmd_buf = vec![0u8; cmd_len];
        self.stream
            .read_exact(&mut cmd_buf)
            .map_err(|e| format!("Failed to read command: {e}"))?;
        let cmd = String::from_utf8(cmd_buf)
            .map_err(|_| "Command is not valid UTF-8".to_string())?;

        Ok(Some(cmd))
    }

    /// Write OKAY to the client (simple 4-byte acknowledgement).
    pub(crate) fn send_okay(&mut self) -> Result<(), String> {
        self.stream
            .write_all(b"OKAY")
            .and_then(|_| self.stream.flush())
            .map_err(|e| format!("write OKAY failed: {e}"))
    }

    /// Write OKAY + hex-length-prefixed data to the client.
    pub(crate) fn send_okay_with_data(&mut self, data: &[u8]) -> Result<(), String> {
        let len_hdr = format!("{:04x}", data.len());
        self.stream
            .write_all(b"OKAY")
            .and_then(|_| self.stream.write_all(len_hdr.as_bytes()))
            .and_then(|_| self.stream.write_all(data))
            .and_then(|_| self.stream.flush())
            .map_err(|e| format!("write failed: {e}"))
    }

    /// Write FAIL + hex-length-prefixed error message to the client.
    pub(crate) fn send_fail(&mut self, msg: &str) -> Result<(), String> {
        let err_bytes = msg.as_bytes();
        let len_hdr = format!("{:04x}", err_bytes.len());
        self.stream
            .write_all(b"FAIL")
            .and_then(|_| self.stream.write_all(len_hdr.as_bytes()))
            .and_then(|_| self.stream.write_all(err_bytes))
            .and_then(|_| self.stream.flush())
            .map_err(|e| format!("write failed: {e}"))
    }
}

// ---------------------------------------------------------------------------
// connect_to_remote — open a device service via A_OPEN
// ---------------------------------------------------------------------------

/// Connect to a remote device service by sending A_OPEN over the transport.
///
/// Mirrors AOSP `connect_to_remote()` in `sockets.cpp` — sends A_OPEN with
/// the service string as payload, then waits for A_OKAY from adbd.
///
/// Returns a `RemoteSocket` on success containing the local/remote IDs and
/// a *cloned* transport handle (the original `transport` is unchanged).
/// This lets the caller keep using the original transport for further
/// A_OPEN calls while the `RemoteSocket` drives its own clone.
///
/// # Errors
///
/// Returns an error string if:
/// - The transport fails to send A_OPEN or receive the response.
/// - The device responds with anything other than A_OKAY (e.g. A_CLSE).
/// - The transport does not support cloning.
pub(crate) fn connect_to_remote(
    transport: &mut Box<dyn Transport>,
    service: &str,
) -> Result<RemoteSocket, String> {
    let (local_id, remote_id) = device_service_to_socket(service, transport)?;

    // Clone the transport so RemoteSocket owns its own handle.  The original
    // transport stays with the caller for reuse.
    let cloned = transport
        .try_clone_box()
        .ok_or_else(|| format!("Transport for '{}' cannot be cloned", service))?;

    Ok(RemoteSocket {
        local_id,
        remote_id,
        transport: cloned,
    })
}

// ---------------------------------------------------------------------------
// bridge_smart_remote — bidirectional relay
// ---------------------------------------------------------------------------

/// Bridge data between a smart socket (client TcpStream) and a remote socket
/// (device transport stream).
///
/// Mirrors AOSP's smart socket + remote socket pairing after
/// `connect_to_remote` succeeds.  Spawns two threads:
///
/// - **Device → Client**: reads ADB frames (A_WRTE / A_CLSE) from the device
///   transport, sends OKAY back to the device, and writes payload to the
///   client stream.
/// - **Client → Device**: reads raw data from the client stream, sends A_WRTE
///   to the device, waits for A_OKAY, and repeats until EOF or error.
///
/// The function blocks until both threads finish.
///
/// # Arguments
///
/// * `client` — the client's `TcpStream` (cloned for the reader thread).
/// * `remote` — the `RemoteSocket` to bridge with.
///
/// # Returns
///
/// `Ok(())` on clean disconnect, `Err(...)` on protocol failure.
pub(crate) fn bridge_smart_remote(
    mut client: TcpStream,
    mut remote: RemoteSocket,
) -> Result<(), String> {
    let client_clone = client
        .try_clone()
        .map_err(|e| format!("client clone: {e}"))?;

    // --- Thread 1: Device → Client ---
    let mut dev_transport = remote.transport.try_clone_box()
        .ok_or_else(|| "transport cannot be cloned for device→client relay".to_string())?;
    let mut client_writer = client_clone;
    let dev_to_client = std::thread::Builder::new()
        .name("dev-to-client".to_string())
        .spawn(move || -> Result<(), String> {
            loop {
                let (hdr, payload) = dev_transport
                    .recv_message()
                    .map_err(|_| "device→client: device disconnected".to_string())?;
                match hdr.command {
                    A_WRTE => {
                        // Acknowledge the WRITE
                        let ack = AdbMessageHeader::new(A_OKAY, hdr.arg1, hdr.arg0, &[]);
                        let _ = dev_transport.send_message(&ack, &[]);
                        // Forward payload to client
                        client_writer
                            .write_all(&payload)
                            .map_err(|_| "device→client: client write failed".to_string())?;
                    }
                    A_CLSE => {
                        // Acknowledge the CLOSE
                        let ack = AdbMessageHeader::new(A_CLSE, hdr.arg1, hdr.arg0, &[]);
                        let _ = dev_transport.send_message(&ack, &[]);
                        break;
                    }
                    _ => {
                        // Ignore unexpected frames (OKAY, etc.)
                    }
                }
            }
            Ok(())
        })
        .map_err(|e| format!("spawn dev→client thread: {e}"))?;

    // --- Thread 2: Client → Device ---
    let mut buf = [0u8; RELAY_BUF_SIZE];
    loop {
        let n = client
            .read(&mut buf)
            .map_err(|_| "client→device: client read failed".to_string())?;
        if n == 0 {
            // Client closed — send CLOSE to device
            let _ = remote.send_close();
            break;
        }
        remote.send_data(&buf[..n])?;
    }

    // Wait for device→client thread to finish
    let _ = dev_to_client.join();

    Ok(())
}

// ---------------------------------------------------------------------------
// Smart socket run loop — top-level entry point
// ---------------------------------------------------------------------------

/// The result of processing a single command in the smart socket loop.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CommandResult {
    /// Command was handled (host service) — continue reading.
    Continue,
    /// A transport was selected — caller should enter bridge mode with this serial.
    TransportSelected(String),
    /// The connection should be closed.
    Close,
}

/// Run the smart socket command loop: read hex-length-prefixed commands from
/// the client, dispatch host services, and bridge device services.
///
/// Mirrors AOSP's `smart_socket_enqueue()` + `handle_client()` combined flow.
///
/// # Arguments
///
/// * `client` — the client TCP stream.
/// * `registry` — the transport registry.
/// * `running` — the server shutdown signal.
///
/// # Returns
///
/// `Ok(())` on clean disconnect, `Err(...)` on fatal protocol error.
pub(crate) fn run_smart_socket_loop(
    client: TcpStream,
    registry: &Arc<Mutex<TransportRegistry>>,
    running: &Arc<AtomicBool>,
) -> Result<(), String> {
    let mut smart = SmartSocket::new(client);
    while let Some(cmd) = smart.read_command()? {
        if let Some(selected) = binding::select(&cmd, registry) {
            binding::response(&mut smart.stream, &selected)?;
            // A protocol FAIL must never lead to a second lookup / A_OPEN.
            return match selected {
                Ok(binding) => serve_selected(smart, binding, registry, running),
                Err(_) => Ok(()),
            };
        }
        if cmd.starts_with("host:") || cmd.starts_with("host-") {
            crate::server::handler::dispatch_host_service(
                &mut smart.stream, &cmd, registry, running,
            )?;
            // AOSP one-shot host queries expect an orderly EOF after a reply.
            let keep_open = cmd.starts_with("host:track-devices") || cmd.contains("wait-for-");
            if !keep_open {
                let _ = smart.stream.shutdown(std::net::Shutdown::Write);
                return Ok(());
            }
        } else {
            return smart.send_fail(&format!("device service requires transport selection first: {cmd}"));
        }
    }
    Ok(())
}

fn validate_binding(
    binding: &Binding,
    registry: &Arc<Mutex<TransportRegistry>>,
) -> Result<(), String> {
    let registry = registry.lock().map_err(|error| format!("lock: {error}"))?;
    binding.validate(&registry)
}

fn serve_selected(
    mut smart: SmartSocket,
    binding: Binding,
    registry: &Arc<Mutex<TransportRegistry>>,
    running: &AtomicBool,
) -> Result<(), String> {
    let device = &binding.device;
    while let Some(cmd) = smart.read_command()? {
        if let Err(error) = validate_binding(&binding, registry) {
            return smart.send_fail(&error);
        }
        if cmd == "host:get-serialno" {
            smart.send_okay_with_data(device.serial.as_bytes())?;
            continue;
        }
        if cmd == "host:features" {
            return smart.send_okay_with_data(binding::device_features(device).join(",").as_bytes());
        }
        if cmd.starts_with("host:") || cmd.starts_with("host-") {
            smart.send_fail(&format!("unknown host service: {cmd}"))?;
            continue;
        }
        // Read the device command before dialing. A selector or feature query
        // alone must never establish a second TCP/USB service connection.
        return match device.origin {
            DeviceOrigin::Tcp { .. } => {
                let opened = super::transport::open_transport_by_origin(&device.origin, &device.serial)
                    .and_then(|transport| super::bridge::authenticated_tcp(transport, device.tcp_requires_tls))
                    .and_then(|(info, transport)| {
                        validate_binding(&binding, registry)?;
                        if !binding::features_match(device, &info.banner) {
                            return Err(format!("transport id {} features changed on service connection", device.transport_id));
                        }
                        super::duplex::RemoteSocket::open(transport, &cmd)
                    });
                let remote = match opened {
                    Ok(remote) => remote,
                    Err(error) => return smart.send_fail(&error),
                };
                if let Err(error) = validate_binding(&binding, registry) {
                    return smart.send_fail(&error);
                }
                smart.send_okay()?;
                remote.bridge(smart.stream, running)
            }
            DeviceOrigin::Usb => bridge_usb(smart, &binding, registry, &cmd, running),
        };
    }
    Ok(())
}

fn bridge_usb(
    mut smart: SmartSocket,
    _binding: &Binding,
    _registry: &Arc<Mutex<TransportRegistry>>,
    _service: &str,
    _running: &AtomicBool,
) -> Result<(), String> {
    #[cfg(feature = "usb")]
    {
        let (lease, transport) = match super::usb_relay::checkout(_binding, _registry) {
            Ok(owner) => owner,
            Err(error) => return smart.send_fail(&error),
        };
        let remote = match super::duplex::RemoteSocket::open(transport, _service) {
            Ok(remote) => remote,
            Err(error) => {
                drop(lease);
                return smart.send_fail(&error);
            }
        };
        if let Err(error) = validate_binding(_binding, _registry) {
            drop(remote);
            drop(lease);
            return smart.send_fail(&error);
        }
        smart.send_okay()?;
        remote.bridge_with_cleanup(smart.stream, _running, || drop(lease))
    }
    #[cfg(not(feature = "usb"))]
    smart.send_fail("USB transport not supported (compile with --features usb)")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::thread;

    use crate::server::models::{DeviceEntry, DeviceOrigin, DeviceState, TransportRegistry};

    use super::*;

    #[test]
    fn test_smart_socket_read_command() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut smart = SmartSocket::new(stream);
            let cmd = smart.read_command().unwrap().unwrap();
            assert_eq!(cmd, "host:version");
        });

        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client.write_all(b"000chost:version").unwrap();
        client.flush().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn test_smart_socket_okay_fail_roundtrip() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut smart = SmartSocket::new(stream.try_clone().unwrap());
            smart.send_okay().unwrap();
            smart.send_fail("test error").unwrap();
        });

        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"OKAY");

        let mut fail = [0u8; 4];
        client.read_exact(&mut fail).unwrap();
        assert_eq!(&fail, b"FAIL");

        let mut len = [0u8; 4];
        client.read_exact(&mut len).unwrap();
        let msg_len = usize::from_str_radix(std::str::from_utf8(&len).unwrap(), 16).unwrap();
        let mut msg = vec![0u8; msg_len];
        client.read_exact(&mut msg).unwrap();
        assert_eq!(std::str::from_utf8(&msg).unwrap(), "test error");

        server.join().unwrap();
    }

    #[test]
    fn test_select_transport_binds_id_and_serial_together() {
        let registry = Arc::new(Mutex::new(TransportRegistry::new()));
        {
            let mut reg = registry.lock().unwrap();
            reg.devices.push(DeviceEntry {
                serial: "test-device".to_string(),
                transport_id: 42,
                state: DeviceState::Device,
                origin: DeviceOrigin::Tcp {
                    addr: "127.0.0.1:5555".parse().unwrap(),
                },
                product: None,
                model: None,
                device_name: None,
                transport_features: None,
                tcp_requires_tls: false,
            });
        }

        for selector in ["host:transport:test-device", "host:transport-id:42", "host:tport:serial:test-device", "host:tport:"] {
            let binding = binding::select(selector, &registry).unwrap().unwrap();
            assert_eq!(binding.device.serial, "test-device");
            assert_eq!(binding.device.transport_id, 42);
        }
        for selector in ["host:tport:usb", "host:transport-id:0", "host:tport:unknown"] {
            assert!(binding::select(selector, &registry).unwrap().is_err());
        }
    }
}
