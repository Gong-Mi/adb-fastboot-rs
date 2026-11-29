//! Negotiate on the selected transport, not on a serial that might be reused.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use adb_protocol::AdbServerTransport;

use super::direct_v2::{Codec, SyncChannel};
use super::{sync_v2_codec, SyncCompression};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy)]
pub(super) enum Target<'a> {
    Device(Option<&'a str>),
    Usb,
}

pub(super) fn open(
    server: AdbServerTransport,
    target: Target<'_>,
    compression: SyncCompression,
) -> Result<(AdbServerTransport, Option<Codec>)> {
    // Keep the legacy wire for default and explicitly uncompressed callers.
    // An opt-in codec request needs an ID from this exact transfer socket.
    let (mut server, codec) = if compression.selects_codec() {
        let stream = server.into_inner();
        let addr = stream.peer_addr()?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        let mut selected = AdbServerTransport::from_stream(stream);
        let selector = match target {
            Target::Device(Some(serial)) => format!("host:tport:serial:{serial}"),
            Target::Device(None) => "host:tport:any".to_string(),
            Target::Usb => "host:tport:usb".to_string(),
        };
        selected.switch_service(&selector)?;
        let mut transport_id = [0; 8];
        selected
            .read_exact(&mut transport_id)
            .map_err(|error| format!("could not read selected ADB transport id: {error}"))?;
        let id = u64::from_le_bytes(transport_id);
        if id == 0 {
            return Err("invalid selected ADB transport id 0".into());
        }

        // A feature lookup is a one-shot host service. It goes on a separate
        // socket to the same server, qualified by the ID selected above.
        let query = TcpStream::connect_timeout(&addr, Duration::from_millis(300))?;
        query.set_read_timeout(Some(Duration::from_secs(5)))?;
        query.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut query = AdbServerTransport::from_stream(query);
        query.switch_service(&format!("host-transport-id:{id}:features"))?;
        let payload = query.read_payload()?;
        // Some servers forward the trailing NUL of an older CNXN banner.
        // Accept one terminator, never feature names after an embedded NUL.
        let payload = payload.strip_suffix(b"\0").unwrap_or(&payload);
        if payload.contains(&0) {
            return Err("NUL inside ADB transport feature list".into());
        }
        let features = std::str::from_utf8(payload)?;
        (selected, sync_v2_codec(compression, features.split(','))?)
    } else {
        let mut server = server;
        match target {
            Target::Device(serial) => server.switch_transport(serial)?,
            Target::Usb => server.switch_service("host:transport-usb")?,
        }
        (server, None)
    };

    server.switch_service("sync:")?;
    Ok((server, codec))
}

pub(super) struct Channel<'a>(pub(super) &'a mut TcpStream);

impl Read for Channel<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl SyncChannel for Channel<'_> {
    fn send_record(&mut self, record: &[u8]) -> io::Result<()> {
        self.0.write_all(record)
    }

    fn has_pending(&mut self) -> io::Result<bool> {
        // No reader or clone shares this client-owned socket. Check for an
        // early SYNC FAIL without waiting for a success that only comes at DONE.
        self.0.set_nonblocking(true)?;
        let result = loop {
            match self.0.peek(&mut [0; 1]) {
                Ok(n) => break Ok(n != 0),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break Ok(false),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => break Err(error),
            }
        };
        self.0.set_nonblocking(false)?;
        result
    }
}
