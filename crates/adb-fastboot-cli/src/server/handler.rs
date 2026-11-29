//! ADB Client handler — host service dispatch loop.
//!
//! Mirrors AOSP `sockets.cpp` → handle_client, smart_socket.
//!
//! The main entry point [`handle_client`] delegates to [`run_smart_socket_loop`]
//! which implements the full asocket state machine (hex-length prefix parsing,
//! host service dispatch, transport selection, and device service bridging).
//! [`dispatch_host_service`] remains here for reuse by the smart socket module.

use std::io::Write;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use super::binding;
use crate::server::forward::{handle_forward, handle_reverse};
use crate::server::models::{
    is_usable_state, DeviceOrigin, TransportRegistry, SERVER_VERSION,
};
use crate::server::smart_socket;

// ---------------------------------------------------------------------------
// Client handler
// ---------------------------------------------------------------------------

pub(crate) fn handle_client(
    client: TcpStream,
    registry: &Arc<Mutex<TransportRegistry>>,
    running: &Arc<AtomicBool>,
) -> Result<(), String> {
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = client.set_nodelay(true);

    // Delegate to the smart socket state machine.
    smart_socket::run_smart_socket_loop(client, registry, running)
}

// ---------------------------------------------------------------------------
// Host Service Dispatch
// ---------------------------------------------------------------------------

/// Parse the ADB host-service `connect` address.
///
/// AOSP's ParseNetAddress accepts the usual `host:port` spelling and requires
/// brackets around IPv6 literals when a port is present. Keep the host
/// unbracketed for DNS resolution, while preserving the socket's canonical
/// bracketed spelling for the registry serial below.
pub(crate) fn parse_adb_host_port(target: &str) -> Result<(String, u16), String> {
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .ok_or_else(|| "invalid IPv6 address: missing closing ']'".to_string())?;
        let port = rest
            .strip_prefix(':')
            .ok_or_else(|| "invalid address: IPv6 host must be followed by ':port'".to_string())?;
        (host, port)
    } else {
        if target.matches(':').count() != 1 {
            return Err("invalid address: IPv6 literals must be enclosed in '[' and ']'".to_string());
        }
        target
            .split_once(':')
            .ok_or_else(|| "invalid connect format: use host:port".to_string())?
    };

    if host.is_empty() {
        return Err("invalid address: host is empty".to_string());
    }
    let port: u16 = port.parse().map_err(|_| format!("invalid port: {port}"))?;
    if port == 0 {
        return Err("invalid port: 0".to_string());
    }
    Ok((host.to_string(), port))
}


/// Parse a `wait-for-<transport>-<state>` service, returning the explicit
/// serial / transport id (when the request carries one) and the spec.
fn wait_for_request(cmd: &str) -> Option<(Option<String>, Option<u64>, String)> {
    let (serial, transport_id, rest) = if let Some(rest) = cmd.strip_prefix("host-serial:") {
        let (serial, rest) = rest.split_once(':')?;
        (Some(serial.to_string()), None, rest)
    } else if let Some(rest) = cmd.strip_prefix("host-transport-id:") {
        let (id, rest) = rest.split_once(':')?;
        (None, Some(id.parse::<u64>().ok()?), rest)
    } else if let Some(rest) = cmd.strip_prefix("host-usb:") {
        (None, None, rest)
    } else if let Some(rest) = cmd.strip_prefix("host-local:") {
        (None, None, rest)
    } else if let Some(rest) = cmd.strip_prefix("host:") {
        (None, None, rest)
    } else {
        return None;
    };
    let spec = rest.strip_prefix("wait-for-")?;
    Some((serial, transport_id, spec.to_string()))
}

pub(crate) fn dispatch_host_service(
    client: &mut TcpStream,
    cmd: &str,
    registry: &Arc<Mutex<TransportRegistry>>,
    running: &Arc<AtomicBool>,
) -> Result<(), String> {
    if let Some(selection) = binding::select(cmd, registry) {
        return binding::response(client, &selection);
    }

    // ----- Helper closures -----

    eprintln!("[adb-debug] dispatch_host_service: cmd={:?}", cmd);
    let ok = |sock: &mut TcpStream, data: &[u8]| -> Result<(), String> {
        let len_hdr = format!("{:04x}", data.len());
        sock.write_all(b"OKAY")
            .and_then(|_| sock.write_all(len_hdr.as_bytes()))
            .and_then(|_| sock.write_all(data))
            .and_then(|_| sock.flush())
            .map_err(|e| format!("write failed: {e}"))
    };

    let ok_empty = |sock: &mut TcpStream| -> Result<(), String> {
        sock.write_all(b"OKAY")
            .and_then(|_| sock.flush())
            .map_err(|e| format!("write failed: {e}"))
    };

    let ok_str = |sock: &mut TcpStream, s: &str| -> Result<(), String> {
        ok(sock, s.as_bytes())
    };

    let fail = |sock: &mut TcpStream, msg: &str| -> Result<(), String> {
        let err_bytes = msg.as_bytes();
        let len_hdr = format!("{:04x}", err_bytes.len());
        sock.write_all(b"FAIL")
            .and_then(|_| sock.write_all(len_hdr.as_bytes()))
            .and_then(|_| sock.write_all(err_bytes))
            .and_then(|_| sock.flush())
            .map_err(|e| format!("write failed: {e}"))
    };

    if let Some(selector) = binding::feature_query(cmd) {
        let features = selector.and_then(|selector| {
            let registry = registry.lock().map_err(|error| format!("lock: {error}"))?;
            binding::lookup(&registry, selector).map(binding::device_features)
        });
        return match features {
            Ok(features) => ok_str(client, &features.join(",")),
            Err(error) => fail(client, &error),
        };
    }

    // ----- Dispatch -----

    match cmd {
        // -- host:version ---------------------------------------------------
        "host:version" => {
            let ver_str = format!("{:04x}", SERVER_VERSION);
            ok_str(client, &ver_str)
        }

        // -- host:kill ------------------------------------------------------
        "host:kill" => {
            ok_empty(client)?;
            eprintln!("[adb-server] Received host:kill — shutting down.");
            running.store(false, Ordering::Relaxed);
            Ok(())
        }

        // -- host:start-server ------------------------------------------------
        // AOSP adb_client.cpp sends this after connecting to the server to
        // confirm the daemon is running. Always succeed — if we're here,
        // the server is alive and responding.
        "host:start-server" => ok_empty(client),

        // -- host:devices / host:devices-l ----------------------------------
        "host:devices" | "host:devices-l" => {
            let verbose = cmd.ends_with("-l");
            let list = {
                let reg = registry.lock().map_err(|e| format!("lock: {e}"))?;
                reg.list_devices(verbose)
            };
            ok_str(client, &list)
        }

        // -- host:track-devices ----------------------------------------------
        // Keep this connection open and publish a new length-prefixed device
        // list whenever the registry changes. This is the service used by IDEs
        // and scrcpy to receive hotplug updates.
        "host:track-devices" => {
            let mut last: Option<String> = None;
            ok_empty(client)?;
            while running.load(Ordering::Relaxed) {
                let current = {
                    let reg = registry.lock().map_err(|e| format!("lock: {e}"))?;
                    reg.list_devices(false)
                };
                if last.as_deref() != Some(current.as_str()) {
                    let len_hdr = format!("{:04x}", current.len());
                    client
                        .write_all(len_hdr.as_bytes())
                        .and_then(|_| client.write_all(current.as_bytes()))
                        .and_then(|_| client.flush())
                        .map_err(|e| format!("track-devices write failed: {e}"))?;
                    last = Some(current);
                }
                thread::sleep(Duration::from_millis(250));
            }
            Ok(())
        }

        // -- wait-for-<transport>-<state> --------------------------------------
        // AOSP implements these as socket services (services.cpp:159-258): the
        // smart socket sends the connect OKAY, the service thread blocks until
        // the requested transport state is reached and sends a second OKAY.
        // The transport may be implied by the request prefix:
        //   host:wait-for-any-device
        //   host-serial:<serial>:wait-for-any-device
        //   host-usb:wait-for-usb-device
        //   host-transport-id:<id>:wait-for-any-disconnect
        c if wait_for_request(c).is_some() => {
            let (serial, transport_id, spec) = wait_for_request(c).expect("checked above");
            let want_disconnect = spec.ends_with("disconnect");
            let want_state = if want_disconnect { None } else { Some(spec.rsplit('-').next().unwrap_or("device").to_string()) };
            while running.load(Ordering::Relaxed) {
                let (present, state, registry_empty) = {
                    let reg = registry.lock().map_err(|e| format!("lock: {e}"))?;
                    let dev = match (&serial, transport_id) {
                        (Some(serial), _) => reg.find_by_serial(serial),
                        (None, Some(id)) => reg.find_by_transport_id(id),
                        _ => reg.find_any_device(),
                    };
                    (dev.is_some(), dev.map(|d| d.state), reg.list_devices(false).is_empty())
                };
                let done = if want_disconnect {
                    // Without a serial/id, "disconnect" means the registry is empty.
                    if serial.is_none() && transport_id.is_none() {
                        registry_empty
                    } else {
                        !present
                    }
                } else {
                    match want_state.as_deref() {
                        Some("device") | Some("any") | None => {
                            present && state.map(crate::server::models::is_usable_state).unwrap_or(false)
                        }
                        Some(wanted) => present && state.map(|s| s.as_str() == wanted).unwrap_or(false),
                    }
                };
                if done {
                    // connect OKAY + service OKAY, then the socket is torn down.
                    return client
                        .write_all(b"OKAYOKAY")
                        .and_then(|_| client.flush())
                        .map_err(|e| format!("write failed: {e}"));
                }
                thread::sleep(Duration::from_millis(250));
            }
            fail(client, "server is shutting down")
        }

        // -- host:get-state / host:get-serialno / host:get-devpath ----------
        c if c == "host:get-state" || c == "host:get-serialno" || c == "host:get-devpath" => {
            let reg = registry.lock().map_err(|e| format!("lock: {e}"))?;
            let device = reg.find_any_device();
            match (c, device) {
                ("host:get-state", Some(dev)) => ok_str(client, dev.state.as_str()),
                ("host:get-serialno", Some(dev)) => ok_str(client, &dev.serial),
                ("host:get-devpath", Some(dev)) => {
                    let path = match dev.origin {
                        DeviceOrigin::Usb => "usb".to_string(),
                        DeviceOrigin::Tcp { addr } => format!("{}:{}", addr.ip(), addr.port()),
                    };
                    ok_str(client, &path)
                }
                _ => fail(client, "device not found"),
            }
        }

        // -- host-serial:<serial>:get-state / get-serialno / get-devpath -----
        c if c.starts_with("host-serial:")
            && (c.ends_with(":get-state") || c.ends_with(":get-serialno") || c.ends_with(":get-devpath")) =>
        {
            let rest = &c["host-serial:".len()..];
            if let Some((serial, cmd)) = rest.split_once(':') {
                let reg = registry.lock().map_err(|e| format!("lock: {e}"))?;
                if let Some(dev) = reg.find_by_serial(serial) {
                    match cmd {
                        "get-state" => ok_str(client, dev.state.as_str()),
                        "get-serialno" => ok_str(client, &dev.serial),
                        "get-devpath" => {
                            let path = match dev.origin {
                                DeviceOrigin::Usb => "usb".to_string(),
                                DeviceOrigin::Tcp { addr } => format!("{}:{}", addr.ip(), addr.port()),
                            };
                            ok_str(client, &path)
                        }
                        _ => fail(client, &format!("unsupported host-serial service: {cmd}")),
                    }
                } else {
                    fail(client, &format!("device '{serial}' not found"))
                }
            } else {
                fail(client, "invalid host-serial format")
            }
        }

        // -- host:connect <host>:<port> -------------------------------------
        c if c.starts_with("host:connect:") => {
            let target = &c["host:connect:".len()..];
            let (parsed_host, port) = parse_adb_host_port(target)?;
            let host = &parsed_host;

            let sock_addrs: Vec<SocketAddr> = if host == "localhost" || host.is_empty() {
                vec![
                    SocketAddr::from(([127, 0, 0, 1], port)),
                    SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)),
                ]
            } else {
                let addr_str = if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                };
                addr_str
                    .to_socket_addrs()
                    .map_err(|e| format!("resolve failed: {e}"))?
                    .collect()
            };
            let serial = target.to_string(); // keep original hostname for matching

            // Check if already connected (using original hostname serial)
            {
                let reg = registry.lock().map_err(|e| format!("lock: {e}"))?;
                eprintln!("[adb-debug] checking already: serial={:?}, devices={:?}", 
                    &serial,
                    reg.devices.iter().map(|d| &d.serial).collect::<Vec<_>>());
                if reg.find_by_serial(&serial).is_some_and(|device| is_usable_state(device.state)) {
                    eprintln!("[adb-debug] already connected: {}", &serial);
                    return ok_str(client, &format!("already connected to {serial}"));
                }
            }

            let mut last_err = None;
            for addr in sock_addrs {
                match crate::server::transport::connect_to_remote(addr, &serial, registry) {
                    Ok((id, transport)) => {
                        let registry = Arc::clone(registry);
                        let running = Arc::clone(running);
                        std::thread::spawn(move || {
                            crate::server::transport::watch_tcp_registration(id, transport, registry, running);
                        });
                        return ok_str(client, &format!("connected to {serial}"));
                    }
                    Err(error) => last_err = Some(error),
                }
            }
            let error = last_err.unwrap_or_else(|| "cannot connect".to_string());
            fail(client, &format!("cannot connect to {serial}: {error}"))
        }

        // -- host:emulator:<port> -------------------------------------------
        c if c.starts_with("host:emulator:") => {
            let port_str = &c["host:emulator:".len()..];
            if let Ok(port) = port_str.parse::<u16>() {
                let registry = Arc::clone(registry);
                let running = Arc::clone(running);
                std::thread::spawn(move || {
                    let addr = SocketAddr::from(([127, 0, 0, 1], port));
                    let serial = format!("emulator-{}", port.saturating_sub(1));
                    if let Ok((id, transport)) = crate::server::transport::connect_to_remote(addr, &serial, &registry) {
                        crate::server::transport::watch_tcp_registration(id, transport, registry, running);
                    }
                });
                ok_str(client, &format!("emulator port {port} registered"))
            } else {
                fail(client, "invalid emulator port")
            }
        }

        // -- host:disconnect / host:disconnect:<serial> --------------------
        c if c == "host:disconnect" || c.starts_with("host:disconnect:") => {
            if c == "host:disconnect" {
                let mut reg = registry.lock().map_err(|e| format!("lock: {e}"))?;
                let count =
                    reg.devices.iter().filter(|d| matches!(d.origin, DeviceOrigin::Tcp { .. })).count();
                reg.remove_all_tcp_devices();
                ok_str(client, &format!("disconnected {count} devices"))
            } else {
                let serial = &c["host:disconnect:".len()..];
                let mut reg = registry.lock().map_err(|e| format!("lock: {e}"))?;
                if reg.remove_device(serial) {
                    ok_str(client, &format!("disconnected {serial}"))
                } else {
                    fail(client, &format!("device '{serial}' not found"))
                }
            }
        }

        // -- host:forward:* --------------------------------------------------
        c if c.starts_with("host:forward:") => {
            let sub = &c["host:forward:".len()..];
            handle_forward(client, sub, registry)
        }

        // -- host:reverse:* --------------------------------------------------
        c if c.starts_with("host:reverse:") => {
            let sub = &c["host:reverse:".len()..];
            handle_reverse(client, sub, registry)
        }
        c if c.starts_with("reverse:") => {
            let sub = &c["reverse:".len()..];
            handle_reverse(client, sub, registry)
        }

        // -- host:host-features ---------------------------------------------
        "host:host-features" => {
            // AOSP (adb.cpp:1443-1452) reports supported_features(); report
            // exactly the features this binary implements (features.rs) so
            // clients gate shell-v2/sync-v2 on what we actually speak.
            let features = adb_protocol::features::features_to_string(
                adb_protocol::features::host_supported_features(),
            );
            ok_str(client, &features)
        }

        // -- host:mdns:check / host:mdns:services ----------------------------
        // AOSP adb.cpp:1259-1281 handle_mdns_request: report the discovery
        // backend version, or the discovered-services table
        // ("instance\t service\t ip:port" lines).
        c if c.starts_with("host:mdns:") => {
            let sub = &c["host:mdns:".len()..];
            match sub {
                "check" => {
                    if std::env::var("ADB_MDNS").is_ok_and(|v| v == "0") {
                        ok_str(client, "ERROR: mdns discovery disabled")
                    } else {
                        ok_str(client, "mdns daemon version [adb discovery 0.0.0]")
                    }
                }
                "services" => {
                    let reg = registry.lock().map_err(|e| format!("lock: {e}"))?;
                    let mut rows = Vec::new();
                    for service in reg.mdns_services.values() {
                        let Some(address) = service.addresses.first() else {
                            continue;
                        };
                        rows.push(format!(
                            "{}\t{}.\t{}:{}\n",
                            service.instance_name,
                            service.service_type.service_name(),
                            address,
                            service.port
                        ));
                    }
                    rows.sort();
                    ok_str(client, &rows.concat())
                }
                _ => fail(client, &format!("unsupported mdns service: {sub}")),
            }
        }

        // -- host:jdwp -------------------------------------------------------
        "host:jdwp" => {
            ok_str(client, "")
        }

        // -- Unknown ---------------------------------------------------------
        other => fail(client, &format!("unknown host service: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use adb_protocol::{AdbMessageHeader, ADB_VERSION, A_CNXN, MAX_PAYLOAD_V2};

    use super::*;
    use crate::server::models::*;

    #[test]
    fn test_parse_adb_host_port_supports_ipv4_hostname_and_bracketed_ipv6() {
        assert_eq!(parse_adb_host_port("127.0.0.1:5555").unwrap(), ("127.0.0.1".to_string(), 5555));
        assert_eq!(parse_adb_host_port("device.local:5555").unwrap(), ("device.local".to_string(), 5555));
        assert_eq!(parse_adb_host_port("[::1]:5555").unwrap(), ("::1".to_string(), 5555));
        assert_eq!(parse_adb_host_port("[fe80::1%wlan0]:5555").unwrap(), ("fe80::1%wlan0".to_string(), 5555));
    }

    #[test]
    fn test_parse_adb_host_port_rejects_ambiguous_or_invalid_addresses() {
        assert!(parse_adb_host_port("::1:5555").is_err());
        assert!(parse_adb_host_port("[::1]").is_err());
        assert!(parse_adb_host_port("host:not-a-port").is_err());
        assert!(parse_adb_host_port("host:0").is_err());
        assert!(parse_adb_host_port(":5555").is_err());
    }

    #[test]
    fn test_host_connect_ipv6_wire_and_canonical_serial() {
        let device_listener = TcpListener::bind("[::1]:0").unwrap();
        let device_addr = device_listener.local_addr().unwrap();
        let device = thread::spawn(move || {
            let (mut stream, _) = device_listener.accept().unwrap();
            let mut request_header = [0u8; 24];
            stream.read_exact(&mut request_header).unwrap();
            let request = AdbMessageHeader::decode(&request_header).unwrap();
            let mut request_payload = vec![0u8; request.data_length as usize];
            stream.read_exact(&mut request_payload).unwrap();

            let response_payload = b"device::features=shell_v2;";
            let response = AdbMessageHeader::new(
                A_CNXN,
                ADB_VERSION,
                MAX_PAYLOAD_V2,
                response_payload,
            );
            let mut response_header = [0u8; 24];
            response.encode(&mut response_header);
            stream.write_all(&response_header).unwrap();
            stream.write_all(response_payload).unwrap();
        });

        let server_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server_listener.local_addr().unwrap();
        let registry = Arc::new(Mutex::new(TransportRegistry::new()));
        let running = Arc::new(AtomicBool::new(true));
        let server_registry = Arc::clone(&registry);
        let server_running = Arc::clone(&running);
        let command = format!("host:connect:[::1]:{}", device_addr.port());
        let server = thread::spawn(move || {
            let (mut stream, _) = server_listener.accept().unwrap();
            dispatch_host_service(&mut stream, &command, &server_registry, &server_running).unwrap();
        });

        let mut client = TcpStream::connect(server_addr).unwrap();
        let mut status = [0u8; 4];
        client.read_exact(&mut status).unwrap();
        assert_eq!(&status, b"OKAY");
        let mut length = [0u8; 4];
        client.read_exact(&mut length).unwrap();
        let length = usize::from_str_radix(std::str::from_utf8(&length).unwrap(), 16).unwrap();
        let mut payload = vec![0u8; length];
        client.read_exact(&mut payload).unwrap();
        assert_eq!(std::str::from_utf8(&payload).unwrap(), format!("connected to [::1]:{}", device_addr.port()));

        server.join().unwrap();
        device.join().unwrap();
        let reg = registry.lock().unwrap();
        assert!(reg.find_by_serial(&format!("[::1]:{}", device_addr.port())).is_some());
    }

    #[test]
    fn test_connect_consumes_response_cnxn_banner_length() {
        use std::net::TcpListener;
        use std::thread;

        let device_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let device_addr = device_listener.local_addr().unwrap();
        let banner = b"device::features=shell_v2;".to_vec();
        let device = thread::spawn(move || {
            let (mut stream, _) = device_listener.accept().unwrap();
            let mut header = [0u8; 24];
            stream.read_exact(&mut header).unwrap();
            let request = AdbMessageHeader::decode(&header).unwrap();
            let mut request_payload = vec![0u8; request.data_length as usize];
            stream.read_exact(&mut request_payload).unwrap();

            let response = AdbMessageHeader::new(A_CNXN, ADB_VERSION, MAX_PAYLOAD_V2, &banner);
            response.encode(&mut header);
            stream.write_all(&header).unwrap();
            stream.write_all(&banner).unwrap();
        });

        let server_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server_listener.local_addr().unwrap();
        let registry = Arc::new(Mutex::new(TransportRegistry::new()));
        let running = Arc::new(AtomicBool::new(true));
        let server_registry = Arc::clone(&registry);
        let server_running = Arc::clone(&running);
        let server = thread::spawn(move || {
            let (mut stream, _) = server_listener.accept().unwrap();
            let command = format!("host:connect:{device_addr}");
            dispatch_host_service(&mut stream, &command, &server_registry, &server_running).unwrap();
        });

        let _client = TcpStream::connect(server_addr).unwrap();
        server.join().unwrap();
        device.join().unwrap();

        let serial = device_addr.to_string();
        let reg = registry.lock().unwrap();
        assert_eq!(reg.find_by_serial(&serial).unwrap().transport_features.as_deref(),
                   Some("device::features=shell_v2;"));
    }

    #[test]
    fn test_track_devices_emits_initial_snapshot() {
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let registry = Arc::new(Mutex::new(TransportRegistry::new()));
        let running = Arc::new(AtomicBool::new(true));
        let server_registry = Arc::clone(&registry);
        let server_running = Arc::clone(&running);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            dispatch_host_service(
                &mut stream,
                "host:track-devices",
                &server_registry,
                &server_running,
            )
            .unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let mut okay = [0u8; 4];
        client.read_exact(&mut okay).unwrap();
        assert_eq!(&okay, b"OKAY");

        let mut len = [0u8; 4];
        client.read_exact(&mut len).unwrap();
        let snapshot_len = usize::from_str_radix(std::str::from_utf8(&len).unwrap(), 16).unwrap();
        let mut snapshot = vec![0u8; snapshot_len];
        client.read_exact(&mut snapshot).unwrap();
        assert!(std::str::from_utf8(&snapshot).is_ok());

        running.store(false, Ordering::Relaxed);
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn test_wait_for_device_acknowledges_available_transport() {
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let registry = Arc::new(Mutex::new(TransportRegistry::new()));
        registry.lock().unwrap().devices.push(DeviceEntry {
            serial: "test-device".to_string(),
            transport_id: 1,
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
        let running = Arc::new(AtomicBool::new(true));
        let server_registry = Arc::clone(&registry);
        let server_running = Arc::clone(&running);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            dispatch_host_service(
                &mut stream,
                "host:wait-for-device",
                &server_registry,
                &server_running,
            )
            .unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let mut response = [0u8; 4];
        client.read_exact(&mut response).unwrap();
        assert_eq!(&response, b"OKAY");
        running.store(false, Ordering::Relaxed);
        drop(client);
        server.join().unwrap();
    }

    /// Wire helper: run a host service against an in-thread server and
    /// return the raw (status, payload) reply.
    fn run_host_service(
        cmd: &'static str,
        registry: Arc<Mutex<TransportRegistry>>,
    ) -> (String, Vec<u8>) {
        use std::io::Read as _;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let server_registry = Arc::clone(&registry);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            dispatch_host_service(&mut stream, cmd, &server_registry, &running).unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let mut status = [0u8; 4];
        client.read_exact(&mut status).unwrap();
        let status = String::from_utf8_lossy(&status).to_string();

        let mut payload = Vec::new();
        if status == "OKAY" {
            let mut len = [0u8; 4];
            client.read_exact(&mut len).unwrap();
            let n = usize::from_str_radix(std::str::from_utf8(&len).unwrap(), 16).unwrap();
            payload = vec![0u8; n];
            client.read_exact(&mut payload).unwrap();
        } else {
            // FAIL: hex length + message
            let mut len = [0u8; 4];
            client.read_exact(&mut len).unwrap();
            let n = usize::from_str_radix(std::str::from_utf8(&len).unwrap(), 16).unwrap();
            payload = vec![0u8; n];
            client.read_exact(&mut payload).unwrap();
        }

        server.join().unwrap();
        (status, payload)
    }

    #[test]
    fn host_features_wire_omits_unimplemented_sync_and_keeps_supported_install() {
        let registry = Arc::new(Mutex::new(TransportRegistry::new()));
        let (status, payload) = run_host_service("host:host-features", registry);
        assert_eq!(status, "OKAY");
        let payload = std::str::from_utf8(&payload).unwrap();
        let features: Vec<&str> = payload.split(',').collect();
        for supported in ["shell_v2", "cmd", "apex", "abb_exec"] {
            assert!(features.contains(&supported), "missing {supported}: {payload}");
        }
        for unsupported in [
            "stat_v2", "ls_v2", "sendrecv_v2", "sendrecv_v2_brotli",
            "sendrecv_v2_lz4", "sendrecv_v2_zstd", "sendrecv_v2_dry_run_send",
            "fixed_push_symlink_timestamp",
        ] {
            assert!(!features.contains(&unsupported), "unexpected {unsupported}: {payload}");
        }
    }

    fn tcp_device(serial: &str, port: u16) -> DeviceEntry {
        DeviceEntry {
            serial: serial.to_string(),
            transport_id: 1,
            state: DeviceState::Device,
            origin: DeviceOrigin::Tcp {
                addr: format!("127.0.0.1:{port}").parse().unwrap(),
            },
            product: None,
            model: None,
            device_name: None,
            transport_features: None,
            tcp_requires_tls: false,
        }
    }

    #[test]
    fn test_mdns_check_reports_backend_version() {
        let registry = Arc::new(Mutex::new(TransportRegistry::new()));
        let (status, payload) = run_host_service("host:mdns:check", registry);
        assert_eq!(status, "OKAY");
        let text = String::from_utf8(payload).unwrap();
        assert!(
            text.starts_with("mdns daemon version ["),
            "unexpected mdns check payload: {text}"
        );
        assert!(text.ends_with("]"));
    }

    #[test]
    fn test_mdns_services_empty_registry_yields_empty_table() {
        let registry = Arc::new(Mutex::new(TransportRegistry::new()));
        let (status, payload) = run_host_service("host:mdns:services", registry);
        assert_eq!(status, "OKAY");
        assert!(payload.is_empty(), "expected empty table, got {payload:?}");
    }

    #[test]
    fn test_mdns_services_lists_tcp_devices_only() {
        use adb_protocol::mdns::{AdbMdnsService, AdbMdnsServiceType};
        use std::net::{IpAddr, Ipv4Addr};

        let registry = Arc::new(Mutex::new(TransportRegistry::new()));
        {
            let mut reg = registry.lock().unwrap();
            let mut tls = AdbMdnsService::new(
                AdbMdnsServiceType::TlsConnect,
                "adb-emu1-_adb-tls-connect._tcp",
                5555,
            );
            tls.addresses.push(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
            reg.mdns_services.insert("tls".into(), tls);
            let mut classic = AdbMdnsService::new(AdbMdnsServiceType::Classic, "adb-emu2-_adb._tcp", 5556);
            classic.addresses.push(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
            reg.mdns_services.insert("classic".into(), classic);
            // Generic TCP and USB devices are not automatically DNS-SD records.
            reg.devices.push(tcp_device("plain-tcp", 5557));
            // USB devices must NOT appear in the mDNS table.
            reg.devices.push(DeviceEntry {
                serial: "usb-serial-1".to_string(),
                transport_id: 2,
                state: DeviceState::Device,
                origin: DeviceOrigin::Usb,
                product: None,
                model: None,
                device_name: None,
                transport_features: None,
                tcp_requires_tls: false,
            });
        }
        let (status, payload) = run_host_service("host:mdns:services", registry);
        assert_eq!(status, "OKAY");
        let text = String::from_utf8(payload).unwrap();
        assert!(text.contains("adb-emu1-_adb-tls-connect._tcp\t"), "{text}");
        assert!(text.contains("_adb-tls-connect._tcp.\t127.0.0.1:5555"), "{text}");
        assert!(text.contains("adb-emu2-_adb._tcp\t"), "{text}");
        assert!(!text.contains("usb-serial-1"), "USB device leaked into mdns table: {text}");
    }

    #[test]
    fn test_mdns_unknown_subcommand_fails() {
        let registry = Arc::new(Mutex::new(TransportRegistry::new()));
        let (status, payload) = run_host_service("host:mdns:bogus", registry);
        assert_eq!(status, "FAIL");
        let text = String::from_utf8(payload).unwrap();
        assert!(text.contains("unsupported mdns service"), "{text}");
    }

    #[test]
    fn test_mdns_services_reflects_cached_records() {
        use adb_protocol::mdns::{AdbMdnsService, AdbMdnsServiceType};
        use std::net::IpAddr;

        // Create: cache a DNS-SD record → appears in the wire table.
        let registry = Arc::new(Mutex::new(TransportRegistry::new()));
        let mut service = AdbMdnsService::new(AdbMdnsServiceType::Classic, "adb-d1-_adb._tcp", 5555);
        service.addresses.push(IpAddr::V4("192.168.1.9".parse().unwrap()));
        registry.lock().unwrap().mdns_services.insert("classic-d1".into(), service);
        let (status, payload) = run_host_service("host:mdns:services", Arc::clone(&registry));
        assert_eq!(status, "OKAY");
        let text = String::from_utf8(payload).unwrap();
        assert!(text.contains("adb-d1-_adb._tcp\t_adb._tcp.\t192.168.1.9:5555"), "{text}");

        // Update: DNS-SD record metadata/address changes are reflected.
        let mut updated = AdbMdnsService::new(AdbMdnsServiceType::Classic, "adb-d1-_adb._tcp", 6666);
        updated.addresses.push(IpAddr::V4("192.168.1.9".parse().unwrap()));
        registry.lock().unwrap().mdns_services.insert("classic-d1".into(), updated);
        let (status, payload) = run_host_service("host:mdns:services", Arc::clone(&registry));
        assert_eq!(status, "OKAY");
        let text = String::from_utf8(payload).unwrap();
        assert!(text.contains("192.168.1.9:6666"), "{text}");
        assert!(!text.contains("192.168.1.9:5555"), "stale address still listed: {text}");

        // Delete: remove the DNS-SD record → empty table again.
        assert!(registry.lock().unwrap().mdns_services.remove("classic-d1").is_some());
        let (status, payload) = run_host_service("host:mdns:services", registry);
        assert_eq!(status, "OKAY");
        assert!(payload.is_empty());
    }
}
