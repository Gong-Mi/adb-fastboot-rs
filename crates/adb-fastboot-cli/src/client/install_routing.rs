//! Install routing for direct adbd and an ADB server-selected transport.
//!
//! A direct transport speaks ADB frames. A server tport socket uses
//! hex-framed services followed by raw forwarded bytes; it must never be
//! handed to A_OPEN/A_WRTE helpers. The bound ID authorizes the feature query
//! and remains the selected socket's only service destination.
use std::io::{Read, Write};
use std::time::Duration;

use super::adb_install::{self, CommandTransport};
use super::auth::default_auth;
use super::transport::connect_and_handshake_with_tls_upgrade;
use adb_protocol::{AdbServerTransport, TcpTransport, Transport};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Debug)]
enum Endpoint {
    Direct(String),
    Server { addr: String, transport_id: u64 },
}

#[derive(Debug)]
struct ServerForwarding {
    server: AdbServerTransport,
    addr: String,
    transport_id: u64,
    used: bool,
}
impl Read for ServerForwarding {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.server.read(buffer)
    }
}
impl Write for ServerForwarding {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.server.write(buffer)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.server.flush()
    }
}
impl Transport for ServerForwarding {
    fn send_host_request(
        &mut self,
        request: &str,
    ) -> std::result::Result<(), adb_protocol::TransportError> {
        AdbServerTransport::send_host_request(&mut self.server, request)
    }
    fn read_status(&mut self) -> std::result::Result<(), adb_protocol::TransportError> {
        AdbServerTransport::read_status(&mut self.server)
    }
    #[cfg(unix)]
    fn as_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        use std::os::unix::io::AsRawFd;
        Some(self.server.inner_stream().as_raw_fd())
    }
    fn is_server_forwarding(&self) -> bool {
        true
    }
    fn inner_tcp_mut(&mut self) -> Option<&mut std::net::TcpStream> {
        self.server.inner_tcp_mut()
    }
    fn reconnect_for_service(&mut self) -> std::result::Result<(), adb_protocol::TransportError> {
        if self.used {
            let mut server =
                AdbServerTransport::connect_timeout(&self.addr, Duration::from_secs(3))?;
            server.switch_service(&format!("host:transport-id:{}", self.transport_id))?;
            self.server = server;
        }
        self.used = true;
        Ok(())
    }
}

fn selector(serial: Option<&str>, usb: bool) -> String {
    if let Some(serial) = serial {
        format!("host:tport:serial:{serial}")
    } else if usb {
        "host:tport:usb".to_owned()
    } else {
        "host:tport:any".to_owned()
    }
}

fn query_features(server: &mut AdbServerTransport, addr: &str) -> Result<(u64, String)> {
    let mut raw_id = [0u8; 8];
    server
        .read_exact(&mut raw_id)
        .map_err(|error| format!("could not read selected ADB transport id: {error}"))?;
    let id = u64::from_ne_bytes(raw_id);
    if id == 0 {
        return Err("invalid selected ADB transport id 0".into());
    }
    let mut query = AdbServerTransport::connect_timeout(addr, Duration::from_secs(3))?;
    query.switch_service(&format!("host-transport-id:{id}:features"))?;
    let payload = query.read_payload()?;
    let payload = payload.strip_suffix(b"\0").unwrap_or(&payload);
    if payload.contains(&0) {
        return Err("NUL inside ADB transport feature list".into());
    }
    Ok((id, std::str::from_utf8(payload)?.to_owned()))
}

pub(crate) struct RoutedTransport {
    endpoint: Endpoint,
    transport: Box<dyn Transport>,
    features: String,
}

impl RoutedTransport {
    fn direct(serial: Option<&str>, usb: bool, timeout: Duration) -> Result<Self> {
        if usb {
            return Err(
                "direct USB install is unavailable; use the selected ADB server transport".into(),
            );
        }
        let addr = super::transport::resolve_target_addr(serial, super::transport::ADBD_PORT);
        let transport = TcpTransport::connect_timeout(&addr, timeout)
            .map_err(|error| format!("cannot connect to adbd at {addr}: {error}"))?;
        let (info, transport) = connect_and_handshake_with_tls_upgrade(
            transport,
            &adb_protocol::host_cnxn_payload(),
            default_auth(),
        )?;
        Ok(Self {
            endpoint: Endpoint::Direct(addr),
            transport,
            features: info.banner,
        })
    }

    fn bind_server(
        mut server: AdbServerTransport,
        addr: &str,
        serial: Option<&str>,
        usb: bool,
    ) -> Result<Self> {
        server.switch_service(&selector(serial, usb))?;
        let (transport_id, features) = query_features(&mut server, addr)?;
        Ok(Self {
            endpoint: Endpoint::Server {
                addr: addr.to_owned(),
                transport_id,
            },
            transport: Box::new(ServerForwarding {
                server,
                addr: addr.to_owned(),
                transport_id,
                used: false,
            }),
            features,
        })
    }

    pub(crate) fn open(
        server_addr: &str,
        serial: Option<&str>,
        usb: bool,
        require_server: bool,
    ) -> Result<Self> {
        // With no server override, keep the existing direct host:port path.
        // With an override, the serial names a device on that server instead.
        if !require_server && serial.is_some_and(|serial| serial.contains(':')) {
            return Self::direct(serial, false, Duration::from_secs(3));
        }
        let server = match AdbServerTransport::connect_timeout(server_addr, Duration::from_secs(3))
        {
            Ok(server) => server,
            Err(_) if !require_server && !usb && serial.is_none() => {
                return Self::direct(serial, false, Duration::from_secs(3))
            }
            Err(error) => {
                let target = serial
                    .map(|serial| format!(" for device {serial}"))
                    .unwrap_or_default();
                return Err(format!(
                    "cannot connect to ADB server at {server_addr}{target}: {error}"
                )
                .into());
            }
        };
        // Once a server is reachable, its selection/feature result is
        // authoritative. Even an implicit-any failure must not open the local
        // default adbd behind the caller's back.
        Self::bind_server(server, server_addr, serial, usb)
    }

    pub(crate) fn transport(&mut self) -> &mut dyn Transport {
        &mut *self.transport
    }
    pub(crate) fn features(&self) -> &str {
        &self.features
    }
    pub(crate) fn is_server(&self) -> bool {
        matches!(self.endpoint, Endpoint::Server { .. })
    }
    pub(crate) fn banner(&self) -> String {
        if self.is_server() {
            format!("device::features={};", self.features)
        } else {
            self.features.clone()
        }
    }
    pub(crate) fn command_transport(&self) -> CommandTransport {
        CommandTransport::from_banner(&self.banner())
    }

    pub(crate) fn select_mode(
        &mut self,
        mode: Option<adb_install::InstallMode>,
        incremental: adb_install::CmdlineIncremental,
    ) -> Result<(adb_install::InstallMode, Option<adb_install::InstallMode>)> {
        let banner = self.banner();
        let abb_exec = adb_install::abb_exec_supported(&banner);
        let best =
            adb_install::select_install_mode(&banner, adb_install::InstallModeRequest::Auto)?;
        let env = std::env::var("ADB_INSTALL_DEFAULT_INCREMENTAL").ok();
        let server = self.is_server();
        let transport = &mut self.transport;
        adb_install::calculate_install_mode(mode, incremental, abb_exec, env, best, || {
            let result = if server {
                probe_server_default_disabled(&mut **transport)
            } else {
                adb_install::probe_incremental_default_disabled(&mut **transport)
            };
            match result {
                Ok(value) => value,
                Err(message) => {
                    eprintln!(
                        "adb: retrieving the default device installation mode failed: {message}"
                    );
                    None
                }
            }
        })
        .map_err(Into::into)
    }

    pub(crate) fn reconnect(&mut self) -> Result<()> {
        match &self.endpoint {
            Endpoint::Direct(addr) => {
                let transport = TcpTransport::connect_timeout(addr, Duration::from_secs(3))?;
                let (info, transport) = connect_and_handshake_with_tls_upgrade(
                    transport,
                    &adb_protocol::host_cnxn_payload(),
                    default_auth(),
                )?;
                self.features = info.banner;
                self.transport = transport;
            }
            Endpoint::Server {
                addr, transport_id, ..
            } => {
                let mut server = AdbServerTransport::connect_timeout(addr, Duration::from_secs(3))?;
                // A device service consumes its forwarding socket. Reopen a
                // selection for the requested target for the next service;
                // never drop the serial or fall back to a direct endpoint.
                server.switch_service(&format!("host:transport-id:{transport_id}"))?;
                self.transport = Box::new(ServerForwarding {
                    server,
                    addr: addr.clone(),
                    transport_id: *transport_id,
                    used: false,
                });
            }
        }
        Ok(())
    }
}

pub(crate) fn read_raw_server(transport: &mut dyn Transport) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match transport.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => output.extend_from_slice(&buffer[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(output)
}

pub(crate) fn server_service(transport: &mut dyn Transport, service: &str) -> Result<Vec<u8>> {
    super::protocol::open_server_service(transport, service)?;
    read_raw_server(transport)
}

pub(crate) fn server_command(
    transport: &mut dyn Transport,
    cmd_transport: CommandTransport,
    args: &[String],
) -> Result<String> {
    let output = server_service(transport, &cmd_transport.service_string(args))?;
    Ok(String::from_utf8_lossy(&output).into_owned())
}

pub(crate) fn server_stream_install(
    transport: &mut dyn Transport,
    local_apk: &std::path::Path,
    options: &adb_install::InstallOptions,
    cmd_transport: CommandTransport,
    device_banner: &str,
) -> Result<String> {
    let extension = local_apk
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    if !extension.eq_ignore_ascii_case("apk") && !extension.eq_ignore_ascii_case("apex") {
        return Err("filename doesn't end .apk or .apex".into());
    }
    if extension.eq_ignore_ascii_case("apex") && !CommandTransport::apex_supported(device_banner) {
        return Err(".apex is not supported on the target device".into());
    }
    let file_size = std::fs::metadata(local_apk)?.len();
    let mut args = vec!["install".to_owned()];
    args.extend(options.to_pm_flags());
    args.extend(["-S".to_owned(), file_size.to_string()]);
    if extension.eq_ignore_ascii_case("apex") {
        args.push("--apex".to_owned());
    }
    transport.reconnect_for_service()?;
    transport.send_host_request(&cmd_transport.service_string(&args))?;
    transport.read_status()?;
    let mut file = std::fs::File::open(local_apk)?;
    let copied = std::io::copy(&mut file, transport)?;
    if copied != file_size {
        return Err("input file changed during streamed install".into());
    }
    let output = read_raw_server(transport)?;
    let output = String::from_utf8_lossy(&output).into_owned();
    if output.lines().any(|line| line.starts_with("Success")) {
        Ok(output)
    } else {
        Err(format!("Streamed install failed: {}", output.trim()).into())
    }
}

fn probe_server_default_disabled(
    transport: &mut dyn Transport,
) -> std::result::Result<Option<bool>, String> {
    const SERVICE: &str = "abb_exec:settings\0get\0global\0enable_adb_incremental_install_default";
    let output = server_service(transport, SERVICE).map_err(|error| error.to_string())?;
    Ok(adb_install::parse_bool(
        String::from_utf8_lossy(&output)
            .lines()
            .next()
            .unwrap_or("")
            .trim(),
    ))
}
