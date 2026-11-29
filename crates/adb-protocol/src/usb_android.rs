//! Pure Rust Android/Linux usbfs backend for ADB.
//!
//! No external native dependencies: only `open`, `read`, `write`, `ioctl`,
//! `lseek`, `close`, and `getpagegroups` from the Android / Linux usbfs layer.
//!
//! Device discovery iterates `/dev/bus/usb/<bus>/<addr>`, reads raw USB
//! descriptors via `read(fd, buf, size)`, and parses them with the
//! backend‑neutral [`parse_adb_interface_descriptors`].
//!
//! Serial numbers are read from `/sys/bus/usb/devices/<name>/serial`.

pub mod urb;
pub mod urb_transport;

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::prelude::RawFd;
use std::time::Duration;

use crate::usb::{
    parse_adb_interface_descriptors, UsbEndpointInfo, UsbTransport,
    UsbTransportError,
};
// (transport trait not used here – adapter is in usb.rs)

// ---------------------------------------------------------------------------
// Ioctl helpers — computed from the kernel `_IO`/`_IOR`/`_IOWR` macros.
// Type byte is 'U' (0x55). Size argument is the Rust struct size on
// AArch64 (page 4 / 4 byte scalar → zero padding; 8 byte pointer → 8‑byte
// alignment).
// ---------------------------------------------------------------------------

const IOC_READ: u32 = 2;
const IOC_READWRITE: u32 = 3;

#[inline(always)]
const fn ioc(dir: u32, typ: u8, nr: u8, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((typ as u32) << 8) | (nr as u32)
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



// ---- ioctl numbers -------------------------------------------------------

const USBDEVFS_BULK: u32 = _iowr(T, 2, std::mem::size_of::<UsbdevfsBulkTransfer>());
/// Matches `struct usbdevfs_disconnect_claim`.
#[repr(C)]
struct UsbdevfsDisconnectClaim {
    interface: u32,
    flags: u32,
    driver: [u8; 256],
}

const USBDEVFS_DISCONNECT_CLAIM: u32 = _ior(T, 27, std::mem::size_of::<UsbdevfsDisconnectClaim>());
const USBDEVFS_CLAIMINTERFACE: u32 = _ior(T, 15, 4);

// ---- ioctl numbers -------------------------------------------------------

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
// Raw sysfs device path helpers (following AOSP's pattern)
// ---------------------------------------------------------------------------

/// Read a sysfs attribute file into a trimmed String.
fn read_sysfs_attr(dir: &std::path::Path, attr: &str) -> Option<String> {
    let path = dir.join(attr);
    fs::read_to_string(&path).ok().map(|s| s.trim().to_string())
}

// ---------------------------------------------------------------------------
// UsbfsAdbDevice – pure Rust usbfs ADB backend
// ---------------------------------------------------------------------------

/// A USB ADB device opened directly via the Linux usbfs interface.
///
/// No `rusb` or `libusb` is involved — device access goes through `open()` +
/// `ioctl()` against `/dev/bus/usb/...`.
pub struct UsbfsAdbDevice {
    fd: File,
    endpoints: UsbEndpointInfo,
    serial: Option<String>,
    bus_number: u8,
    address: u8,
    timeout: Duration,
    bounded_io: Option<crate::usb::UsbBoundedIo>,
}

impl std::fmt::Debug for UsbfsAdbDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsbfsAdbDevice")
            .field("bus_number", &self.bus_number)
            .field("address", &self.address)
            .field("serial", &self.serial)
            .field("endpoints", &self.endpoints)
            .finish()
    }
}

impl UsbfsAdbDevice {
    /// Move the already claimed exclusive file description into the async URB
    /// owner. No reopen/clone, and no concurrent synchronous bulk calls remain.
    /// The server dispatcher is not enabled by this conversion alone.
    pub fn into_urb_owner(self) -> urb::UsbfsUrbOwner {
        urb::UsbfsUrbOwner::new(self.fd, self.endpoints)
    }

    /// Try to open the first ADB USB device found.
    pub fn open_first() -> Result<Self, UsbAndroidError> {
        let candidates = Self::enumerate()?;
        match candidates.len() {
            0 => Err(UsbAndroidError::NoDevice),
            1 => candidates.into_iter().next().unwrap().open(),
            _ => {
                // If there's exactly one that was accessible for reading
                // descriptors, try it.
                candidates.into_iter().next().unwrap().open()
            }
        }
    }

    /// Open by a specific serial number string.
    pub fn open_by_serial(serial: &str) -> Result<Self, UsbAndroidError> {
        let candidates = Self::enumerate()?;
        for cand in &candidates {
            if cand.serial.as_deref() == Some(serial) {
                return cand.clone().open();
            }
        }
        Err(UsbAndroidError::NoDevice)
    }

    /// Open by a specific bus:address tuple.
    pub fn open_by_bus_address(bus_number: u8, address: u8) -> Result<Self, UsbAndroidError> {
        let dev_path = format!("/dev/bus/usb/{:03}/{:03}", bus_number, address);
        let mut device = Self::open_device_node(&dev_path, bus_number, address)?;
        device.serial = Self::read_serial_from_sysfs(bus_number, address);
        Ok(device)
    }

    /// Enumerate all ADB-capable devices visible on usbfs.
    pub fn enumerate() -> Result<Vec<DeviceCandidate>, UsbAndroidError> {
        let mut candidates = Vec::new();
        let bus_dir = std::path::Path::new("/dev/bus/usb");
        let bus_dir_entries = match fs::read_dir(bus_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                return Err(UsbAndroidError::PermissionDenied)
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

                let dev_fd = match fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&dev_path)
                {
                    Ok(f) => f,
                    Err(_) => continue,
                };

                // Read raw descriptors from the usbfs device node.
                let mut raw_buf = [0u8; 4096];
                let n = match (&dev_fd).read(&mut raw_buf) {
                    Ok(n) if n > 0 => n,
                    _ => continue,
                };

                // Try to parse an ADB interface from the raw descriptors.
                match parse_adb_interface_descriptors(&raw_buf[..n]) {
                    Ok(endpoints) => {
                        let Ok(metadata) = dev_fd.metadata() else { continue; };
                        let serial = Self::read_serial_from_sysfs(bus_number, address);
                        candidates.push(DeviceCandidate {
                            bus_number,
                            address,
                            serial,
                            node_identity: (metadata.dev(), metadata.ino()),
                            endpoints,
                        });
                    }
                    Err(_) => continue,
                }
            }
        }

        Ok(candidates)
    }

    /// Open a specific device node and claim the ADB interface.
    fn open_device_node(
        path: &str,
        bus_number: u8,
        address: u8,
    ) -> Result<Self, UsbAndroidError> {
        Self::open_checked_device_node(path, bus_number, address, None)
    }

    fn open_checked_device_node(
        path: &str,
        bus_number: u8,
        address: u8,
        expected: Option<&DeviceCandidate>,
    ) -> Result<Self, UsbAndroidError> {
        let dev_fd = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .or_else(|_| {
                // Fall back to read-only if O_RDWR fails (AOSP compatibility).
                fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
            })?;

        let fd = dev_fd.as_raw_fd();

        // Read descriptors again to get endpoint info.
        let mut raw_buf = [0u8; 4096];
        let n = (&dev_fd).read(&mut raw_buf)?;
        let endpoints = parse_adb_interface_descriptors(&raw_buf[..n])
            .map_err(|e| UsbAndroidError::Descriptor(e))?;

        let serial = Self::read_serial_from_sysfs(bus_number, address);
        if let Some(expected) = expected {
            let metadata = dev_fd.metadata()?;
            if (metadata.dev(), metadata.ino()) != expected.node_identity
                || serial != expected.serial || endpoints != expected.endpoints
            {
                return Err(UsbAndroidError::ChangedCandidate);
            }
        }

        // Claim interface. AOSP also does a driver-detach step, but the
        // simple claim ioctl works on most Android/Linux configurations
        // when the device is not bound to a kernel driver already.
        // Use USBDEVFS_DISCONNECT_CLAIM to unbind kernel drivers first.
        let mut disc = UsbdevfsDisconnectClaim {
            interface: endpoints.interface_number as u32,
            flags: 0,
            driver: [0u8; 256],
        };
        let disc_rc = unsafe { usbdevfs_ioctl(fd, USBDEVFS_DISCONNECT_CLAIM, &mut disc as *mut _) };
        if disc_rc.is_err() {
            // Fallback: direct claim
            unsafe { usbdevfs_ioctl_val(fd, USBDEVFS_CLAIMINTERFACE, endpoints.interface_number as u32)?; }
        }

        Ok(Self {
            fd: dev_fd,
            endpoints,
            serial,
            bus_number,
            address,
            timeout: Duration::from_secs(10),
            bounded_io: None,
        })
    }

    /// Read the serial number from sysfs.
    fn read_serial_from_sysfs(bus: u8, addr: u8) -> Option<String> {
        // The sysfs device path pattern for usbfs is not trivial.
        // AOSP scans /sys/bus/usb/devices and matches busnum+devnum.
        // As a simpler first approach, try common patterns.
        let sysfs_dir = std::path::Path::new("/sys/bus/usb/devices");
        let dir_entries = fs::read_dir(sysfs_dir).ok()?;

        for entry in dir_entries.flatten() {
            let entry_path = entry.path();
            let file_name = entry_path.file_name()?.to_str()?;
            // Skip interfaces (e.g. "1-1:1.0") and host controllers (e.g. "usb1").
            if file_name.contains(':') || file_name.starts_with("usb") {
                continue;
            }
            // Check busnum and devnum.
            let (Some(e_bus), Some(e_dev)) = (read_sysfs_attr(&entry_path, "busnum"), read_sysfs_attr(&entry_path, "devnum")) else {
                continue;
            };
            if e_bus == bus.to_string() && e_dev == addr.to_string() {
                return read_sysfs_attr(&entry_path, "serial").filter(|serial| !serial.is_empty());
            }
        }
        None
    }

    /// Set the I/O timeout.
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Bus number.
    pub fn bus_number(&self) -> u8 { self.bus_number }
    /// Device address on the bus.
    pub fn address(&self) -> u8 { self.address }
    /// Serial number string, if available.
    pub fn serial(&self) -> Option<&str> { self.serial.as_deref() }
}

impl UsbTransport for UsbfsAdbDevice {
    fn bounded_io_capability(&self) -> crate::usb::UsbIoCapability {
        crate::usb::UsbIoCapability::SynchronousBulk
    }

    fn configure_bounded_io(&mut self, policy: crate::usb::UsbBoundedIo) -> Result<(), UsbTransportError> {
        if policy.timeout.is_zero() {
            return Err(UsbTransportError::Io("bounded USB timeout must be nonzero".into()));
        }
        self.bounded_io = Some(policy);
        Ok(())
    }

    fn endpoint_info(&self) -> UsbEndpointInfo {
        self.endpoints
    }

    fn bulk_read(&mut self, endpoint: u8, buffer: &mut [u8]) -> Result<usize, UsbTransportError> {
        let timeout_ms = self.timeout.as_millis().min(u32::MAX as u128) as u32;
        let mut bulk = UsbdevfsBulkTransfer {
            ep: endpoint as u32,
            len: buffer.len() as u32,
            timeout: timeout_ms,
            _pad: 0,
            data: buffer.as_mut_ptr(),
        };
        bounded_bulk_transfer_with(&mut bulk, self.bounded_io.as_ref(), |bulk| unsafe {
            usbdevfs_ioctl(self.fd.as_raw_fd(), USBDEVFS_BULK, bulk)
        })
    }

    fn bulk_write(&mut self, endpoint: u8, buffer: &[u8]) -> Result<usize, UsbTransportError> {
        // USBDEVFS_BULK needs a mutable pointer even for writes.
        let timeout_ms = self.timeout.as_millis().min(u32::MAX as u128) as u32;
        let mut buf_copy = buffer.to_vec();
        let mut bulk = UsbdevfsBulkTransfer {
            ep: endpoint as u32,
            len: buf_copy.len() as u32,
            timeout: timeout_ms,
            _pad: 0,
            data: buf_copy.as_mut_ptr(),
        };
        bounded_bulk_transfer_with(&mut bulk, self.bounded_io.as_ref(), |bulk| unsafe {
            usbdevfs_ioctl(self.fd.as_raw_fd(), USBDEVFS_BULK, bulk)
        })
    }
}

// ---------------------------------------------------------------------------
// DeviceCandidate
// ---------------------------------------------------------------------------

/// A candidate ADB device discovered on the usbfs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCandidate {
    pub bus_number: u8,
    pub address: u8,
    pub serial: Option<String>,
    node_identity: (u64, u64),
    endpoints: UsbEndpointInfo,
}

impl DeviceCandidate {
    fn path(&self) -> String {
        format!("/dev/bus/usb/{:03}/{:03}", self.bus_number, self.address)
    }

    /// The cached owner cannot be used after the registered device node changes.
    pub fn validate_attachment(&self) -> Result<(), UsbAndroidError> {
        let m = fs::metadata(self.path())?;
        if (m.dev(), m.ino()) != self.node_identity
            || UsbfsAdbDevice::read_serial_from_sysfs(self.bus_number, self.address) != self.serial
        {
            return Err(UsbAndroidError::ChangedCandidate);
        }
        Ok(())
    }

    /// Revalidate the actual open fd, descriptor and serial before claiming.
    pub fn open(self) -> Result<UsbfsAdbDevice, UsbAndroidError> {
        UsbfsAdbDevice::open_checked_device_node(&self.path(), self.bus_number, self.address, Some(&self))
    }
}

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum UsbAndroidError {
    #[error("USB device not found")]
    NoDevice,
    #[error("USB permission denied")]
    PermissionDenied,
    #[error("USB attachment changed since discovery")]
    ChangedCandidate,
    #[error("USB descriptor parse error: {0}")]
    Descriptor(#[from] UsbTransportError),
    #[error("USB I/O error: {0}")]
    Io(#[from] io::Error),
}

fn timeout_millis(timeout: Duration) -> u32 {
    timeout.as_nanos().div_ceil(1_000_000).min(u32::MAX as u128) as u32
}

// Never retry a synchronous BULK timeout: Linux devio.c discards actual_length
// on error and IN copies to userspace only on success. No safe WouldBlock exists.
fn bounded_bulk_transfer_with(
    bulk: &mut UsbdevfsBulkTransfer,
    policy: Option<&crate::usb::UsbBoundedIo>,
    ioctl: impl FnOnce(&mut UsbdevfsBulkTransfer) -> io::Result<i32>,
) -> Result<usize, UsbTransportError> {
    if let Some(policy) = policy {
        if policy.timeout.is_zero() {
            return Err(UsbTransportError::Io("bounded USB timeout must be nonzero".into()));
        }
        if policy.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return Err(UsbTransportError::Io("USB operation cancelled before submission".into()));
        }
        bulk.timeout = timeout_millis(policy.timeout);
    }
    // Successful bytes win over cancellation racing with completion.
    bulk_transfer_with(bulk, ioctl)
}

// Production and tests share this ioctl-result path; usbfs does not update len.
fn bulk_transfer_with(
    bulk: &mut UsbdevfsBulkTransfer,
    ioctl: impl FnOnce(&mut UsbdevfsBulkTransfer) -> io::Result<i32>,
) -> Result<usize, UsbTransportError> {
    // Linux devio.c proc_bulk returns actual_length, not the requested len.
    let requested = bulk.len as usize;
    let rc = ioctl(bulk).map_err(map_io_error)?;
    if rc < 0 || rc as usize > requested {
        return Err(UsbTransportError::Io("USB bulk ioctl returned an invalid byte count".into()));
    }
    Ok(rc as usize)
}

fn map_io_error(e: io::Error) -> UsbTransportError {
    match e.kind() {
        ErrorKind::PermissionDenied => UsbTransportError::PermissionDenied,
        ErrorKind::TimedOut | ErrorKind::WouldBlock => UsbTransportError::Timeout,
        ErrorKind::NotConnected => UsbTransportError::Disconnected,
        ErrorKind::NotFound => UsbTransportError::NoDevice,
        _ => UsbTransportError::Io(e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Tests (mock / compilation tests only – requires real hardware for usbfs)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_bulk_contract() {
        use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
        for ep in [0x81, 2] {
            let cancelled = Arc::new(AtomicBool::new(false));
            let policy = crate::usb::UsbBoundedIo {
                timeout: Duration::from_micros(1500), cancelled: cancelled.clone(),
            };
            let mut bytes = [0xa5; 8];
            let mut bulk = UsbdevfsBulkTransfer { ep, len: 8, timeout: 10000, _pad: 0, data: bytes.as_mut_ptr() };
            for count in [0, 3, 8] {
                let mut calls = 0;
                let got = bounded_bulk_transfer_with(&mut bulk, Some(&policy), |b| {
                    calls += 1;
                    assert_eq!(b.timeout, 2);
                    if ep == 0x81 { unsafe { std::ptr::write_bytes(b.data, 0x42, count); } }
                    Ok(count as i32)
                }).unwrap();
                assert_eq!((got, calls), (count, 1));
                if ep == 0x81 { assert_eq!(&bytes[..got], &vec![0x42; got]); }
            }
            for errno in [libc::ETIMEDOUT, libc::EIO, libc::ENODEV, libc::EPIPE] {
                let mut calls = 0;
                let error = bounded_bulk_transfer_with(&mut bulk, Some(&policy), |_| {
                    calls += 1;
                    Err(io::Error::from_raw_os_error(errno))
                }).unwrap_err();
                assert_eq!(calls, 1);
                assert_eq!(error, map_io_error(io::Error::from_raw_os_error(errno)));
            }
            // A cancellation racing with success must not erase transferred bytes.
            assert_eq!(bounded_bulk_transfer_with(&mut bulk, Some(&policy), |_| {
                cancelled.store(true, Ordering::Release); Ok(3)
            }).unwrap(), 3);
            assert!(bounded_bulk_transfer_with(&mut bulk, Some(&policy), |_| panic!("cancelled ioctl submitted")).is_err());
            bulk.timeout = 10000;
            assert_eq!(bounded_bulk_transfer_with(&mut bulk, None, |b| {
                assert_eq!(b.timeout, 10000); Ok(0)
            }).unwrap(), 0);
            let zero = crate::usb::UsbBoundedIo { timeout: Duration::ZERO, cancelled };
            assert!(bounded_bulk_transfer_with(&mut bulk, Some(&zero), |_| panic!("infinite timeout submitted")).is_err());
        }
    }

    #[test]
    fn bounded_timeout_never_becomes_infinite() {
        assert_eq!(timeout_millis(Duration::from_nanos(1)), 1);
        assert_eq!(timeout_millis(Duration::from_micros(1500)), 2);
    }

    #[test]
    fn bulk_ioctl_counts_both_directions() {
        for ep in [0x81, 2] {
            for actual in [0, 3, 8] {
                let mut bytes = [0xa5; 8];
                let mut bulk = UsbdevfsBulkTransfer {
                    ep, len: 8, timeout: 2000, _pad: 0, data: bytes.as_mut_ptr(),
                };
                let count = bulk_transfer_with(&mut bulk, |b| {
                    assert_eq!((b.ep, b.len, b.timeout), (ep, 8, 2000));
                    if ep == 0x81 {
                        unsafe { std::ptr::write_bytes(b.data, 0x42, actual as usize); }
                    } else {
                        assert_eq!(unsafe { std::slice::from_raw_parts(b.data, 8) }, &[0xa5; 8]);
                    }
                    Ok(actual)
                }).unwrap();
                assert_eq!(count, actual as usize, "endpoint {ep}");
                if ep == 0x81 {
                    assert_eq!(&bytes[..count], &vec![0x42; count]);
                    assert!(bytes[count..].iter().all(|b| *b == 0xa5));
                }
            }
        }
    }

    #[test]
    fn bulk_ioctl_invalid_counts_and_errno() {
        for ep in [0x81, 2] {
            let mut bytes = [0; 8];
            let mut bulk = UsbdevfsBulkTransfer {
                ep, len: 8, timeout: 0, _pad: 0, data: bytes.as_mut_ptr(),
            };
            assert!(bulk_transfer_with(&mut bulk, |_| Ok(9)).is_err());
            assert!(bulk_transfer_with(&mut bulk, |_| Ok(-1)).is_err());
            for errno in [libc::ETIMEDOUT, libc::EACCES, libc::EIO] {
                let expected = map_io_error(io::Error::from_raw_os_error(errno)).to_string();
                let error = bulk_transfer_with(&mut bulk, |_| Err(io::Error::from_raw_os_error(errno))).unwrap_err();
                assert_eq!(error.to_string(), expected);
            }
        }
    }

    #[test]
    fn bulk_ioctl_negative_syscall_maps_errno() {
        let mut bytes = [0; 8];
        let mut bulk = UsbdevfsBulkTransfer {
            ep: 0x81, len: 8, timeout: 0, _pad: 0, data: bytes.as_mut_ptr(),
        };
        // Invalid fd exercises the real libc -1/errno conversion without USB.
        let raw = unsafe { usbdevfs_ioctl(-1, USBDEVFS_BULK, &mut bulk) }.unwrap_err();
        assert_eq!(raw.raw_os_error(), Some(libc::EBADF));
        let error = bulk_transfer_with(&mut bulk, |b| unsafe {
            usbdevfs_ioctl(-1, USBDEVFS_BULK, b)
        }).unwrap_err();
        assert_eq!(error.to_string(), map_io_error(raw).to_string());
    }

    #[test]
    fn usbdevfs_bulktransfer_layout() {
        assert_eq!(std::mem::size_of::<UsbdevfsBulkTransfer>(), 24);
        assert_eq!(std::mem::align_of::<UsbdevfsBulkTransfer>(), 8);
    }

    #[test]
    fn ioctl_constants_are_well_formed() {
        assert!(USBDEVFS_BULK != 0);
        assert!(USBDEVFS_CLAIMINTERFACE != 0);
        assert!(USBDEVFS_DISCONNECT_CLAIM != 0);
    }
}
