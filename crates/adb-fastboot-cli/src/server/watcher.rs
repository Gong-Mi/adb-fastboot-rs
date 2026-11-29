//! Discover USB attachments and pre-authenticate one claimed URB owner.
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use super::models::TransportRegistry;

#[cfg(feature = "usb")]
pub(crate) fn usb_device_watcher(
    registry: Arc<Mutex<TransportRegistry>>,
    running: Arc<AtomicBool>,
) {
    use super::{models::POLL_INTERVAL, usb_relay};
    use adb_protocol::usb_android::UsbfsAdbDevice;
    use inotify::{Inotify, WatchMask};
    use std::{os::fd::AsRawFd, sync::atomic::Ordering};

    // A parent watch is a wake-up hint, not a complete hotplug monitor: node
    // events in existing bus subdirectories are covered by the bounded scan.
    let mut watch = Inotify::init().ok().and_then(|ino| {
        ino.watches()
            .add(
                "/dev/bus/usb",
                WatchMask::CREATE | WatchMask::DELETE | WatchMask::MOVE,
            )
            .ok()?;
        Some(ino)
    });
    while running.load(Ordering::Acquire) {
        match UsbfsAdbDevice::enumerate() {
            Ok(candidates) => usb_relay::update_attachments(&registry, candidates),
            Err(_) => usb_relay::update_attachments(&registry, Vec::new()),
        }
        usb_relay::preauthenticate(&registry);
        if let Some(ino) = watch.as_mut() {
            let mut pollfd = libc::pollfd {
                fd: ino.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut pollfd, 1, POLL_INTERVAL.as_millis() as i32) };
            if result > 0 && (pollfd.revents & libc::POLLIN) != 0 {
                let mut events = [0u8; 4096];
                let _ = ino.read_events(&mut events);
            } else if result != 0 {
                watch = None;
            }
        } else {
            std::thread::sleep(POLL_INTERVAL);
        }
    }
}

#[cfg(not(feature = "usb"))]
pub(crate) fn usb_device_watcher(
    _registry: Arc<Mutex<TransportRegistry>>,
    _running: Arc<AtomicBool>,
) {
}
