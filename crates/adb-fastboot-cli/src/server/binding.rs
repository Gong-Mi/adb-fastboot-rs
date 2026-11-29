//! Select once before sending OKAY. Features and service dispatch refer to
//! that registry identity, not to another serial lookup after the reply.

use std::io::Write;
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

use super::models::{is_usable_state, DeviceEntry, DeviceOrigin, TransportRegistry};

#[derive(Clone, Copy)]
pub(super) enum Selector<'a> {
    Any,
    Serial(&'a str),
    Id(u64),
    Usb,
    Local,
}

pub(super) struct Binding {
    pub(super) device: DeviceEntry,
    send_id: bool,
}

pub(super) fn parse_id(text: &str) -> Result<u64, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid transport id".into());
    }
    match text.parse::<u64>() {
        Ok(id) if id != 0 => Ok(id),
        _ => Err("invalid transport id".into()),
    }
}

pub(super) fn select(
    command: &str,
    registry: &Arc<Mutex<TransportRegistry>>,
) -> Option<Result<Binding, String>> {
    let parsed = match command {
        "host:transport-any" => Ok((Selector::Any, false)),
        "host:transport-usb" => Ok((Selector::Usb, false)),
        "host:transport-local" => Ok((Selector::Local, false)),
        "host:tport:" | "host:tport:any" => Ok((Selector::Any, true)),
        "host:tport:usb" => Ok((Selector::Usb, true)),
        "host:tport:local" => Ok((Selector::Local, true)),
        _ => {
            if let Some(s) = command.strip_prefix("host:tport:serial:") {
                Ok((Selector::Serial(s), true))
            } else if let Some(s) = command.strip_prefix("host:transport:") {
                Ok((Selector::Serial(s), false))
            } else if let Some(s) = command.strip_prefix("host:transport-id:") {
                parse_id(s).map(|id| (Selector::Id(id), false))
            } else if command.starts_with("host:tport:") {
                Err("invalid tport selector".into())
            } else {
                return None;
            }
        }
    };
    Some(parsed.and_then(|(selector, send_id)| {
        if matches!(selector, Selector::Serial("")) {
            return Err("empty transport serial".into());
        }
        let registry = registry.lock().map_err(|error| format!("lock: {error}"))?;
        Ok(Binding {
            device: lookup(&registry, selector)?.clone(),
            send_id,
        })
    }))
}

pub(super) fn lookup<'a>(
    registry: &'a TransportRegistry,
    selector: Selector<'_>,
) -> Result<&'a DeviceEntry, String> {
    let by_kind = |usb| {
        let mut usable = registry.devices.iter().filter(|device| {
            is_usable_state(device.state) && (device.origin == DeviceOrigin::Usb) == usb
        });
        let first = usable.next().ok_or(if usb {
            "no USB devices found"
        } else {
            "no local devices found"
        })?;
        if usable.next().is_some() {
            return Err(if usb {
                "more than one USB device"
            } else {
                "more than one local device"
            });
        }
        Ok(first)
    };
    match selector {
        Selector::Any => registry.find_unique_device().map_err(str::to_owned),
        Selector::Usb => by_kind(true).map_err(str::to_owned),
        Selector::Local => by_kind(false).map_err(str::to_owned),
        Selector::Serial(serial) => registry
            .find_by_serial(serial)
            .filter(|device| is_usable_state(device.state))
            .ok_or_else(|| format!("device '{serial}' not found or offline")),
        Selector::Id(id) => registry
            .find_by_transport_id(id)
            .filter(|device| is_usable_state(device.state))
            .ok_or_else(|| format!("transport id {id} not found or offline")),
    }
}

pub(super) fn response(
    socket: &mut TcpStream,
    selection: &Result<Binding, String>,
) -> Result<(), String> {
    let bytes = match selection {
        Ok(binding) if binding.send_id => [
            b"OKAY".as_slice(),
            &binding.device.transport_id.to_le_bytes(),
        ]
        .concat(),
        Ok(_) => b"OKAY".to_vec(),
        Err(reason) => format!("FAIL{:04x}{reason}", reason.len()).into_bytes(),
    };
    socket
        .write_all(&bytes)
        .and_then(|_| socket.flush())
        .map_err(|error| error.to_string())
}

impl Binding {
    pub(super) fn validate(&self, registry: &TransportRegistry) -> Result<(), String> {
        let current = lookup(registry, Selector::Id(self.device.transport_id))?;
        if current.origin != self.device.origin
            || current.serial != self.device.serial
            || current.tcp_requires_tls != self.device.tcp_requires_tls
            || device_features(current) != device_features(&self.device)
        {
            return Err(format!(
                "selected transport id {} changed before service open",
                self.device.transport_id
            ));
        }
        Ok(())
    }
}

pub(super) fn feature_query(command: &str) -> Option<Result<Selector<'_>, String>> {
    match command {
        "host:features" => Some(Ok(Selector::Any)),
        "host-usb:features" => Some(Ok(Selector::Usb)),
        "host-local:features" => Some(Ok(Selector::Local)),
        _ => {
            let target = command.strip_suffix(":features")?;
            if let Some(id) = target.strip_prefix("host-transport-id:") {
                Some(parse_id(id).map(Selector::Id))
            } else {
                target
                    .strip_prefix("host-serial:")
                    .map(|serial| Ok(Selector::Serial(serial)))
            }
        }
    }
}

fn feature_set(banner: &str) -> Vec<String> {
    let mut features = adb_protocol::parse_banner_features(banner);
    features.sort_unstable();
    features.dedup();
    features
}

pub(super) fn device_features(device: &DeviceEntry) -> Vec<String> {
    feature_set(device.transport_features.as_deref().unwrap_or_default())
}

pub(super) fn features_match(device: &DeviceEntry, live_banner: &str) -> bool {
    // Registry entries without an observed CNXN cannot lend codec promises to
    // this TCP service. For observed peers, never route a request negotiated
    // from one feature set to a fresh socket with a different one.
    device.transport_features.is_none() || device_features(device) == feature_set(live_banner)
}
