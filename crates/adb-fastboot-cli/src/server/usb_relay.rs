//! USB attachment generations and one claimed URB owner per attachment.
//! A service consumes the owner. Only a new handshake can start the next
//! service; the same transport ID survives while the attachment is unchanged.
use super::binding::{self, Binding};
use super::models::{DeviceEntry, DeviceOrigin, DeviceState, TransportRegistry};
use super::transport::connect_usb_device;
use adb_protocol::usb_android::DeviceCandidate;
use adb_protocol::Transport;
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

enum Owner {
    Idle,
    Busy,
    Ready(Box<dyn Transport>),
}

pub(super) struct UsbSlot {
    candidate: DeviceCandidate,
    owner: Owner,
}

#[must_use]
pub(super) struct UsbLease {
    registry: Arc<Mutex<TransportRegistry>>,
    id: u64,
    retry_auth: bool,
    active: bool,
}

impl Drop for UsbLease {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let Ok(mut reg) = self.registry.lock() else {
            return;
        };
        if let Some(device) = reg
            .devices
            .iter_mut()
            .find(|d| d.transport_id == self.id && d.origin == DeviceOrigin::Usb)
        {
            if self.retry_auth {
                device.state = DeviceState::Connecting;
                device.transport_features = None;
            }
            if let Some(slot) = reg.usb_slots.get_mut(&self.id) {
                debug_assert!(matches!(slot.owner, Owner::Busy));
                slot.owner = Owner::Idle;
            }
        } else {
            // An unplugged generation's reservation is kept until the device
            // fd closes. It must never revoke or publish a replacement slot.
            reg.usb_slots.remove(&self.id);
        }
    }
}

fn serial(candidate: &DeviceCandidate) -> String {
    candidate
        .serial
        .clone()
        .unwrap_or_else(|| format!("{:03}{:03}", candidate.bus_number, candidate.address))
}

pub(super) fn update_attachments(
    registry: &Arc<Mutex<TransportRegistry>>,
    candidates: Vec<DeviceCandidate>,
) {
    let mut unique = BTreeMap::<String, Option<DeviceCandidate>>::new();
    for candidate in candidates {
        // A repeated serial is ambiguous, even when the prior device ID was
        // selected before the other attachment appeared.
        unique
            .entry(serial(&candidate))
            .and_modify(|entry| *entry = None)
            .or_insert(Some(candidate));
    }
    let retired = {
        let Ok(mut reg) = registry.lock() else { return };
        let obsolete: HashSet<u64> = reg
            .devices
            .iter()
            .filter_map(|device| {
                if device.origin != DeviceOrigin::Usb
                    || !reg.usb_slots.contains_key(&device.transport_id)
                {
                    return None;
                }
                let slot = &reg.usb_slots[&device.transport_id];
                (unique.get(&device.serial).and_then(Option::as_ref) != Some(&slot.candidate))
                    .then_some(device.transport_id)
            })
            .collect();
        reg.devices.retain(|d| !obsolete.contains(&d.transport_id));
        let retired = obsolete
            .into_iter()
            .filter_map(|id| {
                if matches!(reg.usb_slots[&id].owner, Owner::Busy) {
                    None
                } else {
                    reg.usb_slots.remove(&id)
                }
            })
            .collect::<Vec<_>>();
        for (serial, candidate) in unique {
            let Some(candidate) = candidate else { continue };
            if reg.find_by_serial(&serial).is_some() {
                continue;
            }
            let id = reg.next_id;
            reg.next_id += 1;
            reg.usb_slots.insert(
                id,
                UsbSlot {
                    candidate,
                    owner: Owner::Idle,
                },
            );
            reg.devices.push(DeviceEntry {
                serial,
                transport_id: id,
                state: DeviceState::Connecting,
                origin: DeviceOrigin::Usb,
                product: None,
                model: None,
                device_name: None,
                transport_features: None,
                tcp_requires_tls: false,
            });
        }
        retired
    };
    // Closing an URB fd can wait for kernel teardown. Never hold the registry
    // lock across it or across a new interface claim/authentication.
    drop(retired);
}

fn reserve(
    reg: &mut TransportRegistry,
    id: u64,
) -> Result<(DeviceCandidate, Option<Box<dyn Transport>>), String> {
    let slot = reg
        .usb_slots
        .get(&id)
        .ok_or("selected USB attachment is unavailable")?;
    let candidate = &slot.candidate;
    if matches!(slot.owner, Owner::Busy)
        || reg.usb_slots.iter().any(|(&other_id, other)| {
            other_id != id
                && matches!(other.owner, Owner::Busy)
                && ((other.candidate.bus_number, other.candidate.address)
                    == (candidate.bus_number, candidate.address)
                    || serial(&other.candidate) == serial(candidate))
        })
    {
        return Err("USB transport busy (exclusive service owner)".into());
    }
    let slot = reg.usb_slots.get_mut(&id).unwrap();
    let ready = match std::mem::replace(&mut slot.owner, Owner::Busy) {
        Owner::Idle => None,
        Owner::Ready(t) => Some(t),
        Owner::Busy => unreachable!("busy checked under the registry lock"),
    };
    Ok((slot.candidate.clone(), ready))
}

fn banner_state(banner: &str) -> Result<DeviceState, String> {
    match banner.split(':').next() {
        Some("device") => Ok(DeviceState::Device),
        Some("recovery") => Ok(DeviceState::Recovery),
        Some("sideload") => Ok(DeviceState::Sideload),
        Some("bootloader") => Ok(DeviceState::Bootloader),
        _ => Err("USB peer did not return a usable CNXN banner".into()),
    }
}

pub(super) fn preauthenticate(registry: &Arc<Mutex<TransportRegistry>>) {
    let ids = {
        let Ok(reg) = registry.lock() else { return };
        reg.devices
            .iter()
            .filter(|d| d.origin == DeviceOrigin::Usb && d.state == DeviceState::Connecting)
            .map(|d| d.transport_id)
            .collect::<Vec<_>>()
    };
    for id in ids {
        let candidate = {
            let Ok(mut reg) = registry.lock() else { return };
            if !reg.find_by_transport_id(id).is_some_and(|d| {
                d.state == DeviceState::Connecting && d.origin == DeviceOrigin::Usb
            }) {
                continue;
            }
            if !reg
                .usb_slots
                .get(&id)
                .is_some_and(|slot| matches!(slot.owner, Owner::Idle))
            {
                continue;
            }
            let Ok((candidate, None)) = reserve(&mut reg, id) else {
                continue;
            };
            candidate
        };
        let mut lease = UsbLease {
            registry: Arc::clone(registry),
            id,
            retry_auth: true,
            active: true,
        };
        let (banner, transport) = match connect_usb_device(candidate.clone()) {
            Ok(pair) => pair,
            Err(error) => {
                eprintln!("[adb-server] USB transport {id} authentication: {error}");
                continue;
            }
        };
        let Ok(state) = banner_state(&banner) else {
            continue;
        };
        if candidate.validate_attachment().is_err() {
            continue;
        }
        let Ok(mut reg) = registry.lock() else { return };
        let Some(device) = reg
            .devices
            .iter_mut()
            .find(|d| d.transport_id == id && d.origin == DeviceOrigin::Usb)
        else {
            continue;
        };
        device.state = state;
        for property in banner.trim_end_matches('\0').split(';') {
            if let Some((name, value)) = property.split_once('=') {
                match name.rsplit(':').next().unwrap_or(name) {
                    "ro.product.name" | "product" => device.product = Some(value.into()),
                    "ro.product.model" | "model" => device.model = Some(value.into()),
                    "ro.product.device" | "device" => device.device_name = Some(value.into()),
                    _ => {}
                }
            }
        }
        device.transport_features = Some(banner);
        reg.usb_slots
            .get_mut(&id)
            .expect("live attachment has a reserved slot")
            .owner = Owner::Ready(transport);
        // Transfer the lease's occupancy to the newly authenticated slot.
        lease.active = false;
    }
}

pub(super) fn checkout(
    binding: &Binding,
    registry: &Arc<Mutex<TransportRegistry>>,
) -> Result<(UsbLease, Box<dyn Transport>), String> {
    let id = binding.device.transport_id;
    let (candidate, ready) = {
        let mut reg = registry.lock().map_err(|error| error.to_string())?;
        binding.validate(&reg)?;
        reserve(&mut reg, id)?
    };
    let mut lease = UsbLease {
        registry: Arc::clone(registry),
        id,
        retry_auth: true,
        active: true,
    };
    // Shadow the temporary owner after creating the lease so on every error
    // its fd closes before the reservation is released.
    let ready = ready;
    candidate
        .validate_attachment()
        .map_err(|e| format!("selected USB attachment: {e}"))?;
    let transport = match ready {
        Some(t) => t,
        None => {
            let (banner, t) = connect_usb_device(candidate.clone())?;
            if banner_state(&banner)? != binding.device.state
                || !binding::features_match(&binding.device, &banner)
            {
                return Err(format!(
                    "USB transport id {id} changed state or capabilities on reopen"
                ));
            }
            t
        }
    };
    candidate
        .validate_attachment()
        .map_err(|e| format!("selected USB attachment: {e}"))?;
    {
        let reg = registry.lock().map_err(|error| error.to_string())?;
        binding.validate(&reg)?;
    }
    lease.retry_auth = false;
    Ok((lease, transport))
}
