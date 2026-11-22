//! Pure Rust Android/Linux usbfs backend for Fastboot.
//!
//! No external native dependencies: only `open`, `read`, `ioctl` from the
//! Linux usbfs layer.  This backend does not use `rusb` at all.
//!
//! Device discovery iterates `/dev/bus/usb/<bus>/<addr>`, reads raw USB
//! descriptors via `read(fd, buf, size)`, and parses them with
//! [`parse_fastboot_interface_descriptors`].
//!
//! Serial numbers are read from `/sys/bus/usb/devices/<name>/serial`.
//!
//! Fastboot uses interface class ff/42/03 and does **not** require zero-length
//! packets (ZLP).  Bulk reads/writes follow AOSP's chunking: 16 KiB read cap,
//! 256 KiB write cap.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read as _};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;
use std::time::Duration;

use crate::usb::{
    BulkIo, UsbDescriptor, UsbEndpointDirection, UsbEndpointInfo, UsbTransportError,
};

// ---------------------------------------------------------------------------
// Ioctl helpers — computed from the kernel `_IO`/`_IOR`/`_IOWR` macros.
// Type byte is 'U' (0x55). Size argument is the Rust struct size on
// AArch64 (page 4 / 4 byte scalar → zero padding; 8 byte pointer → 8‑byte
// alignment).
// ---------------------------------------------------------------------------

#[allow(dead_code)]
const IOC_NONE: u32 = 0;
const IOC_READ: u32 = 2;
#[allow(dead_code)]
const IOC_WRITE: u32 = 1;
const IOC_READWRITE: u32 = 3;

#[inline(always)]
const fn ioc(dir: u32, typ: u8, nr: u8, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((typ as u32) << 8) | (nr as u32)
}

#[inline(always)]
const fn _io(typ: u8, nr: u8) -> u32 {
    ioc(IOC_NONE, typ, nr, 0)
}
#[inline(always)]
const fn _ior(typ: u8, nr: u8, size: usize) -> u32 {
    ioc(IOC_READ, typ, nr, size)
}
#[inline(always)]
const fn _iowr(typ: u8, nr: u8, size: usize) -> u32 {
    ioc(IOC_READWRITE, typ, nr, size)
}

const T: u8 = b'U'; // USBDEVFS magic

// ---- struct layouts (AArch64) --------------------------------------------

/// Matches `struct usbdevfs_bulktransfer` in `<linux/usbdevice_fs.h>`.
#[repr(C)]
struct UsbdevfsBulkTransfer {
    ep: u32,
    len: u32,
    timeout: u32,
    _pad: u32,       // padding so that `data` is 8‑byte aligned
    data: *mut u8,
}

const _: () = assert!(std::mem::size_of::<UsbdevfsBulkTransfer>() == 24);

/// Matches `struct usbdevfs_setinterface`.
#[repr(C)]
struct UsbdevfsSetInterface {
    interface: u32,
    altsetting: u32,
}

const _: () = assert!(std::mem::size_of::<UsbdevfsSetInterface>() == 8);

/// Matches `struct usbdevfs_disconnect_claim`.
#[repr(C)]
struct UsbdevfsDisconnectClaim {
    interface: u32,
    flags: u32,
    driver: [u8; 256],
}

// ---- ioctl numbers -------------------------------------------------------

const USBDEVFS_BULK: u32 = _iowr(T, 2, std::mem::size_of::<UsbdevfsBulkTransfer>());
const USBDEVFS_SETINTERFACE: u32 = _ior(T, 4, std::mem::size_of::<UsbdevfsSetInterface>());
const USBDEVFS_DISCONNECT_CLAIM: u32 =
    _ior(T, 27, std::mem::size_of::<UsbdevfsDisconnectClaim>());
const USBDEVFS_CLAIMINTERFACE: u32 = _ior(T, 15, 4);
#[allow(dead_code)]
const USBDEVFS_RELEASEINTERFACE: u32 = _ior(T, 16, 4);
#[allow(dead_code)]
const USBDEVFS_RESET: u32 = _io(T, 20);
#[allow(dead_code)]
const USBDEVFS_CLEAR_HALT: u32 = _ior(T, 21, 4);

// ---- ioctl wrappers ------------------------------------------------------

unsafe fn usbdevfs_ioctl<T>(fd: RawFd, request: u32, arg: *mut T) -> io::Result<i32> {
    #[cfg(target_os = "android")]
    let req: libc::c_int = request as libc::c_int;
    #[cfg(not(target_os = "android"))]
    let req: libc::c_ulong = request as libc::c_ulong;
    let rc = libc::ioctl(fd, req, arg);
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

unsafe fn usbdevfs_ioctl_val(fd: RawFd, request: u32, val: u32) -> io::Result<i32> {
    let v = val as libc::c_int;
    #[cfg(target_os = "android")]
    let req: libc::c_int = request as libc::c_int;
    #[cfg(not(target_os = "android"))]
    let req: libc::c_ulong = request as libc::c_ulong;
    let rc = libc::ioctl(fd, req, &v as *const libc::c_int);
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

// ---------------------------------------------------------------------------
// Raw sysfs device path helpers
// ---------------------------------------------------------------------------

const USBFS_DIR: &str = "/dev/bus/usb";
const USB_SYSFS_DEVICES: &str = "/sys/bus/usb/devices";

#[derive(Clone, Debug, PartialEq, Eq)]
struct NodeIdentity {
    device: u64,
    inode: u64,
    rdev: u64,
}

impl NodeIdentity {
    fn of(file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            rdev: metadata.rdev(),
        })
    }
}

/// Read a sysfs attribute file into a trimmed String.
fn read_sysfs_attr(dir: &Path, attr: &str) -> Option<String> {
    let path = dir.join(attr);
    fs::read_to_string(&path).ok().map(|s| s.trim().to_string())
}

// ---------------------------------------------------------------------------
// Fastboot-specific descriptor parser (ff/42/03)
// ---------------------------------------------------------------------------

const INTERFACE_DESCRIPTOR: u8 = 0x04;
const ENDPOINT_DESCRIPTOR: u8 = 0x05;
const BULK_TRANSFER_TYPE: u8 = 0x02;
const USB_DIRECTION_IN: u8 = 0x80;

/// Parse raw active-configuration USB descriptors and return the first
/// complete Fastboot (ff/42/03) interface with bulk IN and OUT endpoints.
///
/// This follows the same pattern as `parse_adb_interface_descriptors` from
/// `adb-protocol`, but targets protocol=0x03 (Fastboot) instead of 0x01 (ADB).
fn parse_fastboot_interface_descriptors(
    descriptors: &[u8],
) -> Result<UsbDescriptor, UsbTransportError> {
    let mut offset = 0;
    let mut candidate: Option<(
        u8,               // interface_number
        u8,               // alternate_setting
        Option<(u8, u16)>, // bulk_in (address, max_packet_size)
        Option<(u8, u16)>, // bulk_out (address, max_packet_size)
        Option<u16>,       // consistent max_packet_size across endpoints
    )> = None;

    while offset < descriptors.len() {
        if descriptors.len() - offset < 2 {
            return Err(UsbTransportError::InvalidDescriptor {
                reason: "descriptor header is truncated".into(),
            });
        }
        let length = descriptors[offset] as usize;
        if length < 2 || offset + length > descriptors.len() {
            return Err(UsbTransportError::InvalidDescriptor {
                reason: "invalid descriptor length".into(),
            });
        }
        let desc = &descriptors[offset..offset + length];
        match desc[1] {
            INTERFACE_DESCRIPTOR => {
                if length < 9 {
                    return Err(UsbTransportError::InvalidDescriptor {
                        reason: "interface descriptor shorter than 9 bytes".into(),
                    });
                }
                // If we already have a candidate that's complete, emit it.
                if let Some((num, alt, in_ep, out_ep, _ps)) = candidate.take() {
                    if let (Some(in_ep), Some(out_ep)) = (in_ep, out_ep) {
                        return Ok(build_descriptor(num, alt, in_ep, out_ep));
                    }
                    // Incomplete candidate — discard and continue scanning.
                }
                // Check for Fastboot interface (ff/42/03).
                if desc[5] == 0xff && desc[6] == 0x42 && desc[7] == 0x03 {
                    candidate = Some((desc[2], desc[3], None, None, None));
                }
            }
            ENDPOINT_DESCRIPTOR => {
                if length < 7 {
                    return Err(UsbTransportError::InvalidDescriptor {
                        reason: "endpoint descriptor shorter than 7 bytes".into(),
                    });
                }
                if let Some((num, _alt, ref mut in_ep, ref mut out_ep, ref mut ps)) = candidate {
                    let address = desc[2];
                    let attributes = desc[3] & 0x03;
                    if attributes == BULK_TRANSFER_TYPE {
                        let size = u16::from_le_bytes([desc[4], desc[5]]);
                        if size == 0 {
                            return Err(UsbTransportError::InvalidDescriptor {
                                reason: format!(
                                    "interface {} has zero bulk endpoint packet size",
                                    num
                                ),
                            });
                        }
                        if let Some(prev) = *ps {
                            if prev != size {
                                return Err(UsbTransportError::InvalidDescriptor {
                                    reason: format!(
                                        "interface {} has inconsistent bulk endpoint packet sizes",
                                        num
                                    ),
                                });
                            }
                        } else {
                            *ps = Some(size);
                        }
                        if address & USB_DIRECTION_IN != 0 {
                            if in_ep.is_none() {
                                *in_ep = Some((address, size));
                            }
                        } else if out_ep.is_none() {
                            *out_ep = Some((address, size));
                        }
                    }
                }
            }
            _ => {}
        }
        offset += length;
    }

    // Final candidate check after finishing descriptor walking.
    if let Some((num, alt, in_ep, out_ep, _ps)) = candidate {
        if let (Some(in_ep), Some(out_ep)) = (in_ep, out_ep) {
            return Ok(build_descriptor(num, alt, in_ep, out_ep));
        }
    }
    Err(UsbTransportError::NoDevice)
}

fn build_descriptor(
    interface_number: u8,
    alternate_setting: u8,
    in_ep: (u8, u16),
    out_ep: (u8, u16),
) -> UsbDescriptor {
    UsbDescriptor {
        interface_number,
        alternate_setting,
        interface_class: 0xff,
        interface_subclass: 0x42,
        interface_protocol: 0x03,
        bulk_in: Some(UsbEndpointInfo {
            address: in_ep.0,
            direction: UsbEndpointDirection::In,
            max_packet_size: in_ep.1,
        }),
        bulk_out: Some(UsbEndpointInfo {
            address: out_ep.0,
            direction: UsbEndpointDirection::Out,
            max_packet_size: out_ep.1,
        }),
    }
}

// ---------------------------------------------------------------------------
// UsbfsFastbootDevice — pure Rust usbfs Fastboot backend
// ---------------------------------------------------------------------------

/// The kernel associates the interface claim with the open file. Dropping it
/// releases the claim and makes a failed transaction unusable for later I/O.
enum UsbfsSession {
    Open(File),
    Retired(UsbTransportError),
}

impl UsbfsSession {
    fn transfer(&mut self, bulk: &mut UsbdevfsBulkTransfer) -> Result<usize, UsbTransportError> {
        let fd = match self {
            Self::Open(file) => file.as_raw_fd(),
            Self::Retired(error) => return Err(error.clone()),
        };
        let capacity = bulk.len as usize;
        // USBDEVFS_BULK returns the actual count, not an updated bulk.len.
        let result = unsafe { usbdevfs_ioctl(fd, USBDEVFS_BULK, bulk as *mut _) }
            .map_err(map_io_error)
            .and_then(|actual| {
                let received = actual as usize;
                if received > capacity {
                    Err(UsbTransportError::InvalidTransfer { received, capacity })
                } else {
                    Ok(received)
                }
            });

        // A failed completion doesn't tell the host how much the peer saw.
        // Close instead of retrying on this claim, even if the CLI treated an
        // optional query as best-effort. A Fastboot FAIL status, in contrast,
        // is a successfully transferred packet and doesn't retire the fd.
        match &result {
            Err(error) => *self = Self::Retired(error.clone()),
            Ok(0) => {
                *self = Self::Retired(UsbTransportError::Backend {
                    operation: "bulk transfer",
                    message: "session closed after a zero-byte transfer".into(),
                });
            }
            Ok(_) => {}
        }
        result
    }
}

/// A USB Fastboot device opened directly via the Linux usbfs interface.
///
/// No `rusb` or `libusb` is involved — device access goes through `open()` +
/// `ioctl()` against `/dev/bus/usb/...`.
pub struct UsbfsFastbootDevice {
    session: UsbfsSession,
    descriptor: UsbDescriptor,
    serial: Option<String>,
    bus_number: u8,
    address: u8,
    timeout: Duration,
}

impl std::fmt::Debug for UsbfsFastbootDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsbfsFastbootDevice")
            .field("bus_number", &self.bus_number)
            .field("address", &self.address)
            .field("serial", &self.serial)
            .field("descriptor", &self.descriptor)
            .finish()
    }
}

impl UsbfsFastbootDevice {
    /// Try to open the first Fastboot USB device found.
    ///
    /// Prefer [`Self::open_selected`]: this helper ignores `-s` and
    /// ambiguity, so it can silently operate on the wrong physical device.
    pub fn open_first() -> Result<Self, UsbAndroidError> {
        let candidates = Self::enumerate()?;
        match candidates.len() {
            0 => Err(UsbAndroidError::NoDevice),
            _ => candidates.into_iter().next().unwrap().open(),
        }
    }

    /// Open the Fastboot device named by `selector`, or the only device when
    /// no selector is given.
    ///
    /// AOSP `open_device()` passes the `-s` value into `usb_open()` as a
    /// match predicate and accepts the first match. This port is stricter on
    /// purpose: an explicit selector must match exactly one candidate, and a
    /// missing selector requires exactly one device — silently picking a
    /// device could flash the wrong target.
    pub fn open_selected(selector: Option<&str>) -> Result<Self, UsbAndroidError> {
        let candidates = Self::enumerate()?;
        let matches: Vec<FastbootDeviceCandidate> = match selector {
            Some(selector) => candidates
                .into_iter()
                .filter(|candidate| candidate.serial.as_deref() == Some(selector))
                .collect(),
            None => candidates,
        };
        match matches.len() {
            0 => Err(match selector {
                Some(selector) => UsbAndroidError::NoMatchingDevice {
                    selector: selector.to_string(),
                },
                None => UsbAndroidError::NoDevice,
            }),
            1 => matches.into_iter().next().unwrap().open(),
            count => Err(UsbAndroidError::AmbiguousDevice {
                scope: match selector {
                    Some(selector) => format!("matched '{selector}'"),
                    None => "found".to_string(),
                },
                count,
            }),
        }
    }

    /// Open by a specific serial number string.
    ///
    /// Strict: a serial held by more than one device is an error, never a
    /// first-pick.
    pub fn open_by_serial(serial: &str) -> Result<Self, UsbAndroidError> {
        Self::open_selected(Some(serial))
    }

    /// Open by a specific bus:address tuple.
    pub fn open_by_bus_address(
        bus_number: u8,
        address: u8,
    ) -> Result<Self, UsbAndroidError> {
        Self::open_device_node(bus_number, address, None)
    }

    /// Enumerate all Fastboot-capable devices visible on usbfs.
    pub fn enumerate() -> Result<Vec<FastbootDeviceCandidate>, UsbAndroidError> {
        let mut candidates = Vec::new();
        let bus_dir_entries = match fs::read_dir(USBFS_DIR) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                return Err(UsbAndroidError::PermissionDenied);
            }
            Err(_) => return Err(UsbAndroidError::NoDevice),
        };

        for bus_entry in bus_dir_entries.flatten() {
            let bus_path = bus_entry.path();
            if !bus_path.is_dir() {
                continue;
            }
            let bus_name = match bus_path.file_name().and_then(|n| n.to_str()) {
                Some(name) => name,
                None => continue,
            };
            let bus_number: u8 = match bus_name.parse() {
                Ok(n) => n,
                Err(_) => continue,
            };

            let dev_entries = match fs::read_dir(&bus_path) {
                Ok(e) => e,
                Err(_) => continue,
            };

            for dev_entry in dev_entries.flatten() {
                let dev_path = dev_entry.path();
                let addr_name = match dev_path.file_name().and_then(|n| n.to_str()) {
                    Some(name) => name,
                    None => continue,
                };
                let address: u8 = match addr_name.parse() {
                    Ok(n) => n,
                    Err(_) => continue,
                };

                // Descriptor discovery never needs a writable handle.
                let Ok(dev_fd) = File::open(&dev_path) else {
                    continue;
                };
                let Ok(identity) = NodeIdentity::of(&dev_fd) else {
                    continue;
                };

                // Read raw descriptors from the usbfs device node.
                let mut raw_buf = [0u8; 4096];
                let n = match (&dev_fd).read(&mut raw_buf) {
                    Ok(n) if n > 0 => n,
                    _ => continue,
                };

                if let Ok(descriptor) = parse_fastboot_interface_descriptors(&raw_buf[..n]) {
                    let serial = Self::read_serial_from_sysfs(bus_number, address);
                    candidates.push(FastbootDeviceCandidate {
                        bus_number,
                        address,
                        serial,
                        descriptor,
                        identity,
                    });
                }
            }
        }

        // Deterministic order (lowest bus/address first) regardless of
        // read_dir ordering, so selection and `devices` output are stable.
        candidates.sort_by_key(|c| (c.bus_number, c.address));
        Ok(candidates)
    }

    /// Open one node, verify any discovery snapshot, then claim the interface.
    fn open_device_node(
        bus_number: u8,
        address: u8,
        expected: Option<&FastbootDeviceCandidate>,
    ) -> Result<Self, UsbAndroidError> {
        let changed = || UsbAndroidError::CandidateChanged {
            bus_number,
            address,
        };
        let path = format!("{USBFS_DIR}/{bus_number:03}/{address:03}");
        let dev_fd = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|error| {
                let missing = error.kind() == ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ENODEV);
                if expected.is_some() && missing {
                    changed()
                } else {
                    UsbAndroidError::Io(error)
                }
            })?;
        if let Some(candidate) = expected {
            if NodeIdentity::of(&dev_fd)? != candidate.identity {
                return Err(changed());
            }
        }

        // Validate the writable fd before making any interface claim. Bus
        // and address alone are not a stable identity across detach/replug.
        let mut raw_buf = [0u8; 4096];
        let n = (&dev_fd).read(&mut raw_buf)?;
        let descriptor = parse_fastboot_interface_descriptors(&raw_buf[..n])?;
        descriptor.validate()?;
        let serial = Self::read_serial_from_sysfs(bus_number, address);
        if let Some(candidate) = expected {
            if descriptor != candidate.descriptor || serial != candidate.serial {
                return Err(changed());
            }
        }

        let fd = dev_fd.as_raw_fd();
        // Claim interface using disconnect-claim (unbinds kernel drivers first).
        let mut disc = UsbdevfsDisconnectClaim {
            interface: descriptor.interface_number as u32,
            flags: 0,
            driver: [0u8; 256],
        };
        match unsafe { usbdevfs_ioctl(fd, USBDEVFS_DISCONNECT_CLAIM, &mut disc as *mut _) } {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(libc::ENOTTY) => {
                // An unavailable ioctl permits a legacy claim on this same fd.
                // Busy/permission/disconnect failures are not capability probes.
                unsafe {
                    usbdevfs_ioctl_val(
                        fd,
                        USBDEVFS_CLAIMINTERFACE,
                        descriptor.interface_number as u32,
                    )?;
                }
            }
            Err(error) => return Err(error.into()),
        }

        // Set alternate setting if non-zero (Fastboot often uses alternate).
        if descriptor.alternate_setting != 0 {
            let mut si = UsbdevfsSetInterface {
                interface: descriptor.interface_number as u32,
                altsetting: descriptor.alternate_setting as u32,
            };
            unsafe { usbdevfs_ioctl(fd, USBDEVFS_SETINTERFACE, &mut si as *mut _)? };
        }

        Ok(Self {
            session: UsbfsSession::Open(dev_fd),
            descriptor,
            serial,
            bus_number,
            address,
            timeout: Duration::from_secs(10),
        })
    }

    /// Read the serial number from sysfs.
    fn read_serial_from_sysfs(bus: u8, addr: u8) -> Option<String> {
        let dir_entries = fs::read_dir(USB_SYSFS_DEVICES).ok()?;

        for entry in dir_entries.flatten() {
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                continue;
            };
            // Skip interfaces (e.g. "1-1:1.0") and host controllers (e.g. "usb1").
            if file_name.contains(':') || file_name.starts_with("usb") {
                continue;
            }
            let entry_path = entry.path();
            let e_bus = read_sysfs_attr(&entry_path, "busnum").and_then(|s| s.parse().ok());
            let e_dev = read_sysfs_attr(&entry_path, "devnum").and_then(|s| s.parse().ok());
            if (e_bus, e_dev) == (Some(bus), Some(addr)) {
                return read_sysfs_attr(&entry_path, "serial").filter(|s| !s.is_empty());
            }
        }
        None
    }

    /// Set the I/O timeout.
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Bus number.
    pub fn bus_number(&self) -> u8 {
        self.bus_number
    }
    /// Device address on the bus.
    pub fn address(&self) -> u8 {
        self.address
    }
    /// Serial number string, if available.
    pub fn serial(&self) -> Option<&str> {
        self.serial.as_deref()
    }

    /// Construct the existing `Read`/`Write` transport boundary over usbfs
    /// for the device named by `selector` (strict single match; see
    /// [`Self::open_selected`]).
    pub fn open_transport_selected(
        selector: Option<&str>,
    ) -> Result<super::FastbootUsbTransport<Self>, UsbTransportError> {
        let dev = Self::open_selected(selector).map_err(map_open_error)?;
        super::FastbootUsbTransport::new(dev)
    }

    /// Construct the transport for the only Fastboot device present.
    ///
    /// Fails when several devices exist; [`Self::open_first`] remains for
    /// callers that knowingly want the first match.
    pub fn open_transport() -> Result<super::FastbootUsbTransport<Self>, UsbTransportError> {
        Self::open_transport_selected(None)
    }
}

// ---------------------------------------------------------------------------
// BulkIo implementation — no ZLP, short read/write allowed per AOSP
// ---------------------------------------------------------------------------

impl BulkIo for UsbfsFastbootDevice {
    fn descriptor(&self) -> &UsbDescriptor {
        &self.descriptor
    }

    fn bulk_read(
        &mut self,
        endpoint: UsbEndpointInfo,
        buf: &mut [u8],
    ) -> Result<usize, UsbTransportError> {
        if endpoint.direction != UsbEndpointDirection::In {
            return Err(UsbTransportError::InvalidDescriptor {
                reason: "bulk read endpoint is not IN".into(),
            });
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let timeout_ms = self.timeout.as_millis().min(u32::MAX as u128) as u32;
        let len = buf.len().min(16 * 1024); // AOSP read cap: 16 KiB
        let mut bulk = UsbdevfsBulkTransfer {
            ep: endpoint.address as u32,
            len: len as u32,
            timeout: timeout_ms,
            _pad: 0,
            data: buf.as_mut_ptr(),
        };
        self.session.transfer(&mut bulk)
    }

    fn bulk_write(
        &mut self,
        endpoint: UsbEndpointInfo,
        buf: &[u8],
    ) -> Result<usize, UsbTransportError> {
        if endpoint.direction != UsbEndpointDirection::Out {
            return Err(UsbTransportError::InvalidDescriptor {
                reason: "bulk write endpoint is not OUT".into(),
            });
        }
        if buf.is_empty() {
            return Ok(0);
        }
        // USBDEVFS_BULK needs a mutable pointer even for writes.
        let timeout_ms = self.timeout.as_millis().min(u32::MAX as u128) as u32;
        let chunk_len = buf.len().min(256 * 1024); // AOSP write cap: 256 KiB
        let mut buf_copy = buf[..chunk_len].to_vec();
        let mut bulk = UsbdevfsBulkTransfer {
            ep: endpoint.address as u32,
            len: buf_copy.len() as u32,
            timeout: timeout_ms,
            _pad: 0,
            data: buf_copy.as_mut_ptr(),
        };
        self.session.transfer(&mut bulk)
    }
}

// ---------------------------------------------------------------------------
// FastbootDeviceCandidate
// ---------------------------------------------------------------------------

/// A candidate Fastboot device discovered on the usbfs.
#[derive(Clone, Debug)]
pub struct FastbootDeviceCandidate {
    pub bus_number: u8,
    pub address: u8,
    pub serial: Option<String>,
    descriptor: UsbDescriptor,
    identity: NodeIdentity,
}

impl FastbootDeviceCandidate {
    /// Revalidate this discovery snapshot before claiming its interface.
    pub fn open(self) -> Result<UsbfsFastbootDevice, UsbAndroidError> {
        UsbfsFastbootDevice::open_device_node(self.bus_number, self.address, Some(&self))
    }
}

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum UsbAndroidError {
    #[error("USB Fastboot device not found")]
    NoDevice,
    #[error("no Fastboot USB device matched '{selector}'")]
    NoMatchingDevice { selector: String },
    #[error("more than one Fastboot USB device {scope} ({count} candidates); select one with -s")]
    AmbiguousDevice { scope: String, count: usize },
    #[error("Fastboot USB candidate {bus_number:03}/{address:03} disappeared or changed before claim; select again")]
    CandidateChanged { bus_number: u8, address: u8 },
    #[error("USB permission denied")]
    PermissionDenied,
    #[error("USB descriptor parse error: {0}")]
    Descriptor(#[from] UsbTransportError),
    #[error("USB I/O error: {0}")]
    Io(#[from] io::Error),
}

fn map_open_error(error: UsbAndroidError) -> UsbTransportError {
    match error {
        UsbAndroidError::NoMatchingDevice { selector } => {
            UsbTransportError::NoMatchingDevice { selector }
        }
        other => UsbTransportError::Backend {
            operation: "open",
            message: other.to_string(),
        },
    }
}

fn map_io_error(e: io::Error) -> UsbTransportError {
    match e.kind() {
        ErrorKind::PermissionDenied => UsbTransportError::PermissionDenied {
            operation: "bulk transfer",
        },
        ErrorKind::TimedOut | ErrorKind::WouldBlock => UsbTransportError::Timeout {
            operation: "bulk transfer",
        },
        ErrorKind::NotConnected => UsbTransportError::NoDevice,
        ErrorKind::NotFound => UsbTransportError::NoDevice,
        _ => UsbTransportError::Backend {
            operation: "bulk transfer",
            message: e.to_string(),
        },
    }
}

// ---------------------------------------------------------------------------
// Tests (compile-only — requires real hardware for usbfs)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usbdevfs_bulktransfer_layout() {
        assert_eq!(std::mem::size_of::<UsbdevfsBulkTransfer>(), 24);
        assert_eq!(std::mem::align_of::<UsbdevfsBulkTransfer>(), 8);
    }

    #[test]
    fn usbdevfs_setinterface_layout() {
        assert_eq!(std::mem::size_of::<UsbdevfsSetInterface>(), 8);
    }

    #[test]
    fn ioctl_constants_are_well_formed() {
        assert!(USBDEVFS_BULK != 0);
        assert!(USBDEVFS_SETINTERFACE != 0);
        assert!(USBDEVFS_CLAIMINTERFACE != 0);
        assert!(USBDEVFS_RELEASEINTERFACE != 0);
        assert!(USBDEVFS_RESET != 0);
        assert!(USBDEVFS_CLEAR_HALT != 0);
    }

    /// A valid Fastboot (ff/42/03) descriptor blob with bulk IN and OUT.
    fn fastboot_descriptor_bytes() -> Vec<u8> {
        vec![
            9, 0x04, 2, 1, 2, 0xff, 0x42, 0x03, 0, // interface
            7, 0x05, 0x81, 0x02, 0x00, 0x02, 0, // bulk IN  (0x81, 512)
            7, 0x05, 0x02, 0x02, 0x00, 0x02, 0, // bulk OUT (0x02, 512)
        ]
    }

    #[test]
    fn parses_fastboot_descriptor() {
        let desc = parse_fastboot_interface_descriptors(&fastboot_descriptor_bytes()).unwrap();
        assert_eq!(desc.interface_number, 2);
        assert_eq!(desc.alternate_setting, 1);
        assert_eq!(desc.interface_class, 0xff);
        assert_eq!(desc.interface_subclass, 0x42);
        assert_eq!(desc.interface_protocol, 0x03);
        assert_eq!(desc.bulk_in.unwrap().address, 0x81);
        assert_eq!(desc.bulk_out.unwrap().address, 0x02);
        assert!(desc.validate().is_ok());
    }

    #[test]
    fn rejects_non_fastboot_descriptor() {
        // Same class/subclass but wrong protocol (0x01 = ADB, not Fastboot).
        let raw = vec![
            9, 0x04, 0, 0, 2, 0xff, 0x42, 0x01, 0,
            7, 0x05, 0x81, 0x02, 0x40, 0, 0,
            7, 0x05, 0x02, 0x02, 0x40, 0, 0,
        ];
        assert!(parse_fastboot_interface_descriptors(&raw).is_err());
    }

    #[test]
    fn rejects_incomplete_descriptor() {
        // Interface with ff/42/03 but only one bulk endpoint.
        // (missing OUT — our parser will never emit a one-endpoint descriptor)
        let raw = vec![
            9, 0x04, 0, 0, 1, 0xff, 0x42, 0x03, 0,
            7, 0x05, 0x81, 0x02, 0x40, 0, 0,
        ];
        assert!(parse_fastboot_interface_descriptors(&raw).is_err());
    }

    #[test]
    fn validates_complete_candidate_descriptor() {
        let desc = parse_fastboot_interface_descriptors(&fastboot_descriptor_bytes()).unwrap();
        assert!(desc.validate().is_ok());
    }

    #[test]
    fn candidate_selects_correct_descriptor_among_multiple() {
        // Two interfaces: first non-Fastboot, second Fastboot.
        let raw = vec![
            // Non-Fastboot interface (0xff/0x00/0x00)
            9, 0x04, 0, 0, 2, 0xff, 0x00, 0x00, 0,
            7, 0x05, 0x81, 0x02, 0x40, 0, 0,
            7, 0x05, 0x02, 0x02, 0x40, 0, 0,
            // Fastboot interface (0xff/0x42/0x03)
            9, 0x04, 1, 0, 2, 0xff, 0x42, 0x03, 0,
            7, 0x05, 0x83, 0x02, 0x00, 0x02, 0,
            7, 0x05, 0x04, 0x02, 0x00, 0x02, 0,
        ];
        let desc = parse_fastboot_interface_descriptors(&raw).unwrap();
        assert_eq!(desc.interface_number, 1);
        assert_eq!(desc.bulk_in.unwrap().address, 0x83);
        assert_eq!(desc.bulk_out.unwrap().address, 0x04);
    }
}
