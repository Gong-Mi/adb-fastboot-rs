//! Device model types — TransportRegistry, DeviceEntry, Forward/Reverse rules.
//!
//! Mirrors AOSP `transport.cpp` (TransportRegistry, atransport) and
//! `adb_listeners.cpp` (ForwardRule / ReverseRule).

use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use adb_protocol::mdns::AdbMdnsService;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub(crate) const ADB_SERVER_PORT: u16 = 5037;
/// AOSP `ADB_SERVER_VERSION` (`packages/modules/adb/include/adb/adb.h`): the
/// version reported by `host:version` is plain `41` (0x29) in the 35.x/26Q2
/// line, **not** the device protocol version (0x01000001, `ADB_VERSION`).
///
/// Announcing 0x01000001 here made the server answer `01000001`, which an AOSP
/// client reads as the 4-digit value 0x0100 and then kills the server.
pub(crate) const SERVER_VERSION: u32 = 41;
pub(crate) const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Device model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum DeviceState {
    Offline,
    Device,
    Recovery,
    Sideload,
    Bootloader,
    Authorizing,
    Connecting,
    NoPerm,
    Unknown,
}

impl DeviceState {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            DeviceState::Offline => "offline",
            DeviceState::Device => "device",
            DeviceState::Recovery => "recovery",
            DeviceState::Sideload => "sideload",
            DeviceState::Bootloader => "bootloader",
            DeviceState::Authorizing => "authorizing",
            DeviceState::Connecting => "connecting",
            DeviceState::NoPerm => "no permissions",
            DeviceState::Unknown => "unknown",
        }
    }
}

/// Matches AOSP's `acquire_one_transport(..., accept_any_state=false)` online
/// states. Connecting, authorizing, unauthorized, and offline transports must
/// not be selected for a device-level host service.
pub(crate) fn is_usable_state(state: DeviceState) -> bool {
    matches!(
        state,
        DeviceState::Device
            | DeviceState::Recovery
            | DeviceState::Sideload
            | DeviceState::Bootloader
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeviceOrigin {
    Usb,
    Tcp { addr: SocketAddr },
}

#[derive(Debug, Clone)]
pub(crate) struct DeviceEntry {
    pub serial: String,
    pub transport_id: u64,
    pub state: DeviceState,
    pub origin: DeviceOrigin,
    pub product: Option<String>,
    pub model: Option<String>,
    pub device_name: Option<String>,
    pub transport_features: Option<String>,
    /// A registered STLS peer must not receive a plaintext service handshake.
    pub tcp_requires_tls: bool,
}

// ---------------------------------------------------------------------------
// Transport Registry
// ---------------------------------------------------------------------------

pub(crate) struct TransportRegistry {
    pub devices: Vec<DeviceEntry>,
    /// Live AOSP mDNS records keyed by instance + service type. Kept
    /// separately from generic TCP transports so `host:mdns:services`
    /// reports actual DNS-SD records instead of inferring them from devices.
    pub mdns_services: std::collections::HashMap<String, AdbMdnsService>,
    pub forwards: Vec<ForwardRule>,
    pub reverses: Vec<ReverseRule>,
    pub next_id: u64,
    /// USB attachment identities and exclusive owners keyed by transport ID.
    #[cfg(feature = "usb")]
    pub(super) usb_slots: std::collections::HashMap<u64, super::usb_relay::UsbSlot>,
}

#[derive(Debug, Clone)]
pub(crate) struct ForwardRule {
    pub serial: String,
    pub local: String,
    pub remote: String,
    pub active_flag: Arc<AtomicBool>,
}

#[derive(Debug, Clone)]
pub(crate) struct ReverseRule {
    pub serial: String,
    pub remote: String,
    pub local: String,
}

impl TransportRegistry {
    pub(crate) fn new() -> Self {
        Self {
            devices: Vec::new(),
            mdns_services: std::collections::HashMap::new(),
            forwards: Vec::new(),
            reverses: Vec::new(),
            next_id: 1,
            #[cfg(feature = "usb")]
            usb_slots: std::collections::HashMap::new(),
        }
    }

    pub(crate) fn list_devices(&self, verbose: bool) -> String {
        if self.devices.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        for dev in &self.devices {
            let state = dev.state.as_str();
            if verbose {
                let product = dev.product.as_deref().unwrap_or("unknown");
                let model = dev.model.as_deref().unwrap_or("unknown");
                let dname = dev.device_name.as_deref().unwrap_or("unknown");
                out.push_str(&format!(
                    "{}\t{} product:{} model:{} device:{}\n",
                    dev.serial, state, product, model, dname,
                ));
            } else {
                out.push_str(&format!("{}\t{}\n", dev.serial, state));
            }
        }
        out
    }

    pub(crate) fn find_by_transport_id(&self, id: u64) -> Option<&DeviceEntry> {
        self.devices.iter().find(|d| d.transport_id == id)
    }

    pub(crate) fn find_by_serial(&self, serial: &str) -> Option<&DeviceEntry> {
        self.devices.iter().find(|d| d.serial == serial)
    }

    pub(crate) fn find_any_device(&self) -> Option<&DeviceEntry> {
        self.devices.iter().find(|d| is_usable_state(d.state))
    }

    /// Select the sole usable transport, matching AOSP's
    /// `acquire_one_transport(kTransportAny)`: implicit selection is invalid
    /// when more than one usable device or emulator is registered.
    pub(crate) fn find_unique_device(&self) -> Result<&DeviceEntry, &'static str> {
        let mut matches = self.devices.iter().filter(|d| is_usable_state(d.state));
        let Some(device) = matches.next() else {
            return Err("no devices/emulators found");
        };
        if matches.next().is_some() {
            return Err("more than one device/emulator");
        }
        Ok(device)
    }

    pub(crate) fn upsert_tcp_device(&mut self, addr: SocketAddr, serial: String) {
        if let Some(existing) = self.devices.iter_mut().find(|d| d.serial == serial) {
            existing.state = DeviceState::Device;
            // Update the origin address: an mDNS device may reconnect on a
            // different port; keeping the stale address would send later
            // connects/forwards to the dead endpoint.
            existing.origin = DeviceOrigin::Tcp { addr };
        } else {
            self.devices.push(DeviceEntry {
                transport_id: {
                    let id = self.next_id;
                    self.next_id += 1;
                    id
                },
                serial,
                state: DeviceState::Device,
                origin: DeviceOrigin::Tcp { addr },
                product: None,
                model: None,
                device_name: None,
                transport_features: None,
                tcp_requires_tls: false,
            });
        }
    }

    pub(crate) fn remove_device(&mut self, serial: &str) -> bool {
        let before = self.devices.len();
        self.devices.retain(|d| d.serial != serial);
        before != self.devices.len()
    }

    pub(crate) fn remove_all_tcp_devices(&mut self) {
        self.devices.retain(|d| matches!(d.origin, DeviceOrigin::Usb));
    }


}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_unique_device_rejects_implicit_ambiguous_selection() {
        let mut registry = TransportRegistry::new();
        registry.devices.clear();
        assert!(matches!(
            registry.find_unique_device(),
            Err("no devices/emulators found")
        ));

        registry.upsert_tcp_device("127.0.0.1:5555".parse().unwrap(), "one".to_string());
        assert_eq!(registry.find_unique_device().unwrap().serial, "one");

        registry.upsert_tcp_device("127.0.0.1:5556".parse().unwrap(), "two".to_string());
        assert!(matches!(
            registry.find_unique_device(),
            Err("more than one device/emulator")
        ));
    }

    #[test]
    fn test_transport_selection_accepts_only_aosp_online_states() {
        assert!(is_usable_state(DeviceState::Device));
        assert!(is_usable_state(DeviceState::Recovery));
        assert!(is_usable_state(DeviceState::Sideload));
        assert!(is_usable_state(DeviceState::Bootloader));
        assert!(!is_usable_state(DeviceState::Offline));
        assert!(!is_usable_state(DeviceState::Authorizing));
        assert!(!is_usable_state(DeviceState::Connecting));
        assert!(!is_usable_state(DeviceState::NoPerm));
    }
}
