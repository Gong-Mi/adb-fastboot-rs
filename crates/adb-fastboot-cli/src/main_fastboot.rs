use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};

mod fastboot_format;
use fastboot_protocol::{FastbootTcpTransport, FastbootTransport};
#[cfg(feature = "usb")]
use fastboot_protocol::usb_android::UsbfsFastbootDevice;
use zip::ZipArchive;

/// AOSP-mirror global options that affect flash/update orchestration.
///
/// Constructed once in `main()` from the CLI flags and threaded through
/// every command that needs them.  Field names match the AOSP C++ globals
/// (`g_disable_verity`, `fp->skip_reboot`, etc.) for traceability.
#[derive(Debug, Clone, Copy, Default)]
struct GlobalOptions {
    /// `--skip-reboot`: don't reboot after flashing.
    skip_reboot: bool,
    /// `--skip-secondary`: don't flash secondary slots in flashall/update.
    skip_secondary: bool,
    /// `--force`: force a flash operation that may be unsafe.
    force_flash: bool,
    /// `--disable-verity`: set bit 0 in vbmeta flags.
    disable_verity: bool,
    /// `--disable-verification`: set bit 1 in vbmeta flags.
    disable_verification: bool,
    /// `--verbose` / `-v`.
    verbose: bool,
}

impl GlobalOptions {
    /// True when either vbmeta flag needs patching.
    fn needs_vbmeta_patch(&self) -> bool {
        self.disable_verity || self.disable_verification
    }
}

/// AOSP `AVB_MAGIC` = "AVB0" (4 bytes).
const AVB_MAGIC: &[u8; 4] = b"AVB0";
/// AOSP `AVB_FOOTER_MAGIC` = "AVBf" (4 bytes).
const AVB_FOOTER_MAGIC: &[u8; 4] = b"AVBf";
/// Size of the AVB footer struct (AOSP `AVB_FOOTER_SIZE`).
const AVB_FOOTER_SIZE: usize = 64;
/// Offset of the big-endian `flags` field inside the VBMeta header.
/// The flags field is 32-bit BE at byte offset 120; the LSB is at 123.
const VBMETA_FLAGS_LSB_OFFSET: usize = 123;

/// Size of the AVB vbmeta image header (AOSP `AVB_VBMETA_IMAGE_HEADER_SIZE`).
const VBMETA_HEADER_SIZE: usize = 256;

/// Patch vbmeta flags in an image buffer, mirroring AOSP
/// `fastboot.cpp:SetVbmetaFlags()`.
///
/// Returns `Ok(Some(new buffer))` with the flags patched, `Ok(None)` when the
/// image carries no recognizable AVB structure (the caller then flashes the
/// original bytes), or an error when a footer/vbmeta structure is recognized
/// but its extents are truncated or overflowing. A recognized-but-corrupt
/// image must never be silently flashed unmodified.
///
/// Layout anchors: `external/avb` `avb_footer.h` (packed 64-byte footer:
/// major=4, minor=8, original_image_size=12, vbmeta_offset=20, vbmeta_size=28;
/// bytes 8..16 are NOT an offset) and `avb_vbmeta_image.h` (256-byte header:
/// required major=4, required minor=8, auth block=12, aux block=20).
fn patch_vbmeta_flags(data: &[u8], opts: &GlobalOptions) -> Result<Option<Vec<u8>>, String> {
    if !opts.needs_vbmeta_patch() {
        return Ok(None);
    }
    let error = || "invalid AVB/vbmeta structure: truncated or overflowing field/range".to_string();
    let read_u32 = |bytes: &[u8], offset: usize| -> Result<u32, String> {
        let end = offset.checked_add(4).ok_or_else(error)?;
        let field = bytes.get(offset..end).ok_or_else(error)?;
        Ok(u32::from_be_bytes(field.try_into().map_err(|_| error())?))
    };
    let read_u64 = |bytes: &[u8], offset: usize| -> Result<u64, String> {
        let end = offset.checked_add(8).ok_or_else(error)?;
        let field = bytes.get(offset..end).ok_or_else(error)?;
        Ok(u64::from_be_bytes(field.try_into().map_err(|_| error())?))
    };
    let native = |value: u64| usize::try_from(value).map_err(|_| error());
    let footer_start = data.len().checked_sub(AVB_FOOTER_SIZE);
    let footer = footer_start.and_then(|start| data.get(start..));
    let (vbmeta_offset, vbmeta_end) = match footer {
        Some(footer) if footer.starts_with(AVB_FOOTER_MAGIC) => {
            if read_u32(footer, 4)? > 1 {
                return Err("unsupported AVB footer major version".to_string());
            }
            let original_size = native(read_u64(footer, 12)?)?;
            let offset = native(read_u64(footer, 20)?)?;
            let size = native(read_u64(footer, 28)?)?;
            let end = offset.checked_add(size).ok_or_else(error)?;
            let start = footer_start.ok_or_else(error)?;
            if original_size > offset || size < VBMETA_HEADER_SIZE || end > start {
                return Err(error());
            }
            data.get(offset..end).ok_or_else(error)?;
            (offset, end)
        }
        _ if data.starts_with(AVB_MAGIC) => (0, data.len()),
        _ => return Ok(None),
    };
    let header_end = vbmeta_offset
        .checked_add(VBMETA_HEADER_SIZE)
        .ok_or_else(error)?;
    if header_end > vbmeta_end {
        return Err(error());
    }
    let header = data.get(vbmeta_offset..header_end).ok_or_else(error)?;
    if !header.starts_with(AVB_MAGIC) {
        return Err("invalid AVB/vbmeta structure: footer does not point to AVB0".to_string());
    }
    let auth_size = native(read_u64(header, 12)?)?;
    let aux_size = native(read_u64(header, 20)?)?;
    if auth_size % 64 != 0 || aux_size % 64 != 0 {
        return Err("invalid AVB/vbmeta structure: unaligned auth/aux block".to_string());
    }
    let end = header_end
        .checked_add(auth_size)
        .and_then(|end| end.checked_add(aux_size))
        .ok_or_else(error)?;
    if end > vbmeta_end {
        return Err(error());
    }
    data.get(vbmeta_offset..end).ok_or_else(error)?;
    for (offset_field, size_field, block_size) in [
        (32, 40, auth_size), // hash
        (48, 56, auth_size), // signature
        (64, 72, aux_size),  // public key
        (80, 88, aux_size),  // public key metadata
        (96, 104, aux_size), // descriptors
    ] {
        let offset = native(read_u64(header, offset_field)?)?;
        let size = native(read_u64(header, size_field)?)?;
        if offset.checked_add(size).ok_or_else(error)? > block_size {
            return Err(error());
        }
    }
    let flags_byte = vbmeta_offset
        .checked_add(VBMETA_FLAGS_LSB_OFFSET)
        .ok_or_else(error)?;
    let mut patched = data.to_vec();
    let flags = patched.get_mut(flags_byte).ok_or_else(error)?;
    if opts.disable_verity {
        *flags |= 0x01;
    }
    if opts.disable_verification {
        *flags |= 0x02;
    }
    Ok(Some(patched))
}

/// Returns true when `partition` is a vbmeta partition (AOSP
/// `is_vbmeta_partition()`).
fn is_vbmeta_partition(partition: &str) -> bool {
    partition.ends_with("vbmeta")
        || partition.ends_with("vbmeta_a")
        || partition.ends_with("vbmeta_b")
}

/// Verbose log helper — prints only when `--verbose` is active.
macro_rules! vlog {
    ($opts:expr, $($arg:tt)*) => {
        if $opts.verbose { eprintln!($($arg)*); }
    };
}


#[derive(Parser)]
#[command(name = "fastboot-rs", author, version, about = "Rust Fastboot Command-Line Interface")]
struct Cli {
    #[arg(short, long, global = true)]
    serial: Option<String>,

    /// Use the opt-in rusb Fastboot USB backend instead of TCP.
    #[arg(long, global = true)]
    usb: bool,

    /// Use SLOT for slot-suffixed partitions (`all` and `other` require
    /// multi-slot/device discovery and are reserved for orchestration).
    /// The global option needs an ID distinct from the `set_active SLOT`
    /// positional: a shared `slot` ID makes that positional populate the
    /// global option, so `set-active b` would trip the unconsumed-option gate.
    #[arg(id = "global_slot", long = "slot", global = true, value_parser = parse_slot_value)]
    slot: Option<String>,

    /// Set the active slot after the selected command (`--set-active[=SLOT]`).
    #[arg(long, global = true, num_args = 0..=1, default_missing_value = "")]
    set_active: Option<String>,

    /// Don't reboot device after flashing (AOSP --skip-reboot).
    #[arg(long, global = true)]
    skip_reboot: bool,

    /// Don't flash secondary slots in flashall/update (AOSP --skip-secondary).
    #[arg(long, global = true)]
    skip_secondary: bool,

    /// Force a flash operation that may be unsafe (AOSP --force).
    #[arg(long, global = true)]
    force: bool,

    /// Sets disable-verity flag when flashing vbmeta (AOSP --disable-verity).
    #[arg(long, global = true)]
    disable_verity: bool,

    /// Sets disable-verification flag when flashing vbmeta (AOSP --disable-verification).
    #[arg(long, global = true)]
    disable_verification: bool,

    /// Enable casefold, projid or compress on the filesystem created by format.
    #[arg(long, global = true)]
    fs_options: Option<String>,

    /// Verbose output (AOSP --verbose / -v).
    #[arg(short = 'v', long, global = true)]
    verbose: bool,

    /// Replace the DTB when repacking a vendor_boot ramdisk.
    #[arg(long, global = true, value_name = "DTB")]
    dtb: Option<PathBuf>,

    /// Don't buffer stdout/stderr (AOSP --unbuffered).
    #[arg(long, global = true)]
    unbuffered: bool,

    /// Erase userdata (and metadata/cache when present) (AOSP -w).
    #[arg(short = 'w', long = "wipe", global = true)]
    wipe: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

fn parse_slot_value(s: &str) -> Result<String, String> {
    fastboot_protocol::SlotSelection::parse(Some(s))
        .map(|_| s.to_string())
        .map_err(|error| error.to_string())
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if let Some(hex_str) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex_str, 16).map_err(|e| e.to_string())
    } else {
        s.parse::<u64>().map_err(|e| e.to_string())
    }
}

fn parse_max_download_size(val: &str) -> Option<usize> {
    let s = val.trim();
    if s.is_empty() {
        return None;
    }

    let s_lower = s.to_lowercase();
    let (num_str, multiplier): (&str, usize) = if s_lower.ends_with("gb") || s_lower.ends_with("g") {
        let len = if s_lower.ends_with("gb") { 2 } else { 1 };
        (&s[..s.len() - len], 1024 * 1024 * 1024)
    } else if s_lower.ends_with("mb") || s_lower.ends_with("m") {
        let len = if s_lower.ends_with("mb") { 2 } else { 1 };
        (&s[..s.len() - len], 1024 * 1024)
    } else if s_lower.ends_with("kb") || s_lower.ends_with("k") {
        let len = if s_lower.ends_with("kb") { 2 } else { 1 };
        (&s[..s.len() - len], 1024)
    } else if s_lower.ends_with("b") && !s_lower.starts_with("0x") && !s.chars().all(|c| c.is_ascii_hexdigit()) {
        (&s[..s.len() - 1], 1)
    } else {
        (s, 1)
    };

    let num_str = num_str.trim();
    if num_str.is_empty() {
        return None;
    }

    let base_val = if let Some(hex_str) = num_str.strip_prefix("0x").or_else(|| num_str.strip_prefix("0X")) {
        usize::from_str_radix(hex_str, 16).ok()?
    } else if let Ok(n) = num_str.parse::<usize>() {
        n
    } else {
        usize::from_str_radix(num_str, 16).ok()?
    };

    base_val.checked_mul(multiplier)
}

#[derive(Subcommand)]
enum Commands {
    /// List connected fastboot devices
    Devices {
        /// Show long listing with device properties/details
        #[arg(short = 'l', long)]
        long: bool,
    },
    /// Validate and persist a TCP or UDP Fastboot network target.
    Connect {
        /// Network serial in AOSP form: tcp:HOST:PORT or udp:HOST:PORT.
        target: String,
    },
    /// Remove one persisted network target, or all targets when omitted.
    Disconnect {
        /// Optional network serial in AOSP form: tcp:HOST:PORT or udp:HOST:PORT.
        target: Option<String>,
    },
    /// Get variable value from bootloader
    Getvar {
        variable: String,
    },
    /// Set the active A/B slot (AOSP CLI spelling: set_active SLOT; wire: set_active:SLOT)
    #[command(name = "set_active", visible_alias = "set-active")]
    SetActive {
        slot: String,
    },
    /// Flash partition with image. If FILE is not specified, looks up ANDROID_PRODUCT_OUT
    /// environment variable (AOSP-style) to find <ANDROID_PRODUCT_OUT>/<partition>.img
    /// Use vendor_boot:RAMDISK with a replacement fragment file to repack vendor_boot.
    Flash {
        partition: String,
        file: Option<String>,
    },
    /// Wipe super partition using super_empty image (AOSP CLI: wipe-super [SUPER_EMPTY])
    #[command(name = "wipe-super", visible_alias = "wipe_super")]
    WipeSuper {
        /// Optional path to super_empty.img. If omitted, derives <ANDROID_PRODUCT_OUT>/super_empty.img
        image: Option<String>,
    },
    /// Package kernel/ramdisk as boot image and flash to partition (AOSP flash:raw).
    /// Usage: flash:raw <partition> <kernel> [ramdisk [second]]
    #[command(name = "flash:raw")]
    FlashRaw {
        partition: String,
        kernel: String,
        /// Optional ramdisk image file
        ramdisk: Option<String>,
        /// Optional second boot image file
        second: Option<String>,
    },
    /// Erase partition
    Erase {
        partition: String,
    },
    /// Reboot device
    #[command(name = "reboot")]
    Reboot {
        target: Option<String>,
    },
    /// Reboot into the bootloader (AOSP fastboot alias).
    #[command(name = "reboot-bootloader")]
    RebootBootloader,
    /// Reboot into recovery (AOSP fastboot alias).
    #[command(name = "reboot-recovery")]
    RebootRecovery,
    /// Reboot into fastbootd (AOSP fastboot alias).
    #[command(name = "reboot-fastboot")]
    RebootFastboot,
    /// Send OEM command
    Oem {
        #[arg(required = true, num_args = 1..)]
        command: Vec<String>,
    },
    /// Create dynamic logical partition
    CreateLogicalPartition {
        partition: String,
        #[arg(value_parser = parse_u64)]
        size: u64,
    },
    /// Delete dynamic logical partition
    DeleteLogicalPartition {
        partition: String,
    },
    /// Resize dynamic logical partition
    ResizeLogicalPartition {
        partition: String,
        #[arg(value_parser = parse_u64)]
        size: u64,
    },
    /// Download and boot a kernel image with optional ramdisk
    Boot {
        kernel: String,
        ramdisk: Option<String>,
        second: Option<String>,
    },
    /// Fetch a partition image to a local file (AOSP fetch PARTITION OUT_FILE).
    /// With no range, queries partition-size and max-fetch-size and fetches in chunks.
    /// Replaces OUT_FILE only after the complete fetch is acknowledged.
    Fetch {
        partition: String,
        out_file: String,

        /// Starting byte offset (decimal or 0x-prefixed hexadecimal).
        #[arg(long, value_parser = parse_u64)]
        offset: Option<u64>,
        /// Number of bytes to fetch (requires --offset).
        #[arg(long, value_parser = parse_u64)]
        size: Option<u64>,
    },
    /// Tell the bootloader to resume booting.
    Continue,
    /// Install a 256-byte bootloader signature.
    Signature {
        file: String,
    },
    /// Send a snapshot update command (cancel or merge).
    SnapshotUpdate {
        #[arg(value_parser = ["cancel", "merge"])]
        action: Option<String>,
    },
    /// Shut down the device (sends reboot-shutdown)
    Shutdown,
    /// Generate and flash a host ext4/f2fs image (also format[:TYPE[:SIZE]]).
    Format {
        partition: String,
        /// Override the detected filesystem type: ext4 or f2fs.
        #[arg(long)]
        partition_type: Option<String>,
        /// Override the detected size, in hexadecimal bytes (at most the partition size).
        #[arg(long)]
        partition_size: Option<String>,
    },
    /// Send the legacy vendor format wire command, without a host-generated image.
    FormatVendor {
        partition: String,
        #[arg(long)]
        partition_type: Option<String>,
    },
    /// Read staged data from the device into OUT_FILE (sends upload).
    #[command(visible_alias = "get_staged")]
    GetStaged {
        /// Destination for the staged bytes, replaced only on success.
        out_file: String,
    },
    /// Stage data onto the device for a subsequent command (reverse of get_staged).
    /// Reads from FILE and sends download:DATA with streamed chunks.
    Stage {
        /// Path to the file to stage.
        #[arg(required = true)]
        file: Option<String>,
    },
    /// Send the selected flashing action to the bootloader.
    Flashing {
        #[arg(value_parser = ["unlock", "lock", "unlock_critical", "lock_critical", "get_unlock_ability"])]
        action: String,
    },
    /// GSI command; AOSP forwards every positional argument as a colon-separated wire command.
    Gsi {
        #[arg(required = true, num_args = 1..)]
        action: Vec<String>,
    },
    /// Flash all partitions from an update.zip package
    Update {
        /// Path to the update.zip file
        zip_file: String,
    },
    /// Flash all partitions from $ANDROID_PRODUCT_OUT or a given directory
    #[command(name = "flashall")]
    Flashall {
        /// Directory containing android-info.txt and partition images
        dir: Option<PathBuf>,
    },
}

fn resolve_target_addr(serial: Option<&str>, default_port: u16) -> Result<String, Box<dyn std::error::Error>> {
    match serial {
        // AOSP `ParseNetworkSerial` splits `tcp:`/`udp:` off the serial before
        // the address reaches the transport. Passing the raw serial to the
        // resolver turns it into a DNS lookup of "tcp:127.0.0.1".
        Some(serial) if serial.starts_with("tcp:") || serial.starts_with("udp:") => {
            let (protocol, address) = parse_network_target(serial)?;
            Ok(if protocol == "udp" {
                format!("udp:{address}")
            } else {
                address
            })
        }
        Some(serial) if serial.contains(':') => Ok(serial.to_string()),
        Some(serial) => Ok(format!("{}:{}", serial, default_port)),
        None => Ok(format!("127.0.0.1:{}", default_port)),
    }
}

/// Parse the network serial form accepted by AOSP `fastboot connect`.
///
/// AOSP `ParseNetworkSerial` accepts only `tcp:` and `udp:` prefixes, then
/// validates a host and port. This CLI returns the protocol and the transport
/// address without its protocol prefix.
fn parse_network_target(serial: &str) -> Result<(&str, String), String> {
    let (protocol, address) = if let Some(address) = serial.strip_prefix("tcp:") {
        ("tcp", address)
    } else if let Some(address) = serial.strip_prefix("udp:") {
        ("udp", address)
    } else {
        return Err(format!(
            "protocol prefix ('tcp:' or 'udp:') is missing: {serial}"
        ));
    };

    if address.is_empty() {
        return Err(format!("invalid network address '{address}'"));
    }

    let (host, port) = if let Some(bracketed) = address.strip_prefix('[') {
        bracketed
            .split_once("]:")
            .ok_or_else(|| format!("invalid network address '{address}'"))?
    } else {
        address
            .rsplit_once(':')
            .ok_or_else(|| format!("invalid network address '{address}'"))?
    };
    if host.is_empty() || port.parse::<u16>().is_err() {
        return Err(format!("invalid network address '{address}'"));
    }

    Ok((protocol, address.to_string()))
}

/// AOSP ConnectedDevicesStorage uses `$HOME/.fastboot/devices` and stores a
/// sorted set, one serial per line (fastboot.cpp:468-474; storage.cpp:26-52).
fn connected_devices_path() -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(std::path::PathBuf::from(home).join(".fastboot/devices"))
}

fn read_connected_devices(
    path: &std::path::Path,
) -> std::io::Result<std::collections::BTreeSet<String>> {
    match std::fs::read_to_string(path) {
        Ok(contents) => Ok(contents.lines().map(str::to_owned).collect()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
        Err(error) => Err(error),
    }
}

fn write_connected_devices(
    path: &std::path::Path,
    devices: &std::collections::BTreeSet<String>,
) -> std::io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("devices path has no parent"))?;
    std::fs::create_dir_all(parent)?;
    let contents = devices.iter().cloned().collect::<Vec<_>>().join("\n");
    std::fs::write(path, format!("{contents}\n"))
}

fn store_connected_device(path: &std::path::Path, serial: &str) -> std::io::Result<()> {
    let mut devices = read_connected_devices(path)?;
    devices.insert(serial.to_string());
    write_connected_devices(path, &devices)
}

fn remove_connected_device(path: &std::path::Path, serial: Option<&str>) -> std::io::Result<()> {
    if let Some(serial) = serial {
        let mut devices = read_connected_devices(path)?;
        devices.remove(serial);
        if devices.is_empty() {
            match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            }
        } else {
            write_connected_devices(path, &devices)
        }
    } else {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[cfg(feature = "usb")]
type UsbFastbootTransport = fastboot_protocol::FastbootUsbTransport<fastboot_protocol::usb_android::UsbfsFastbootDevice>;

enum FastbootConnection {
    Tcp(FastbootTcpTransport),
    Udp(fastboot_protocol::FastbootUdpTransport),
    #[cfg(feature = "usb")]
    Usb(UsbFastbootTransport),
}

impl std::io::Read for FastbootConnection {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(transport) => transport.read(buf),
            Self::Udp(transport) => transport.read(buf),
            #[cfg(feature = "usb")]
            Self::Usb(transport) => transport.read(buf),
        }
    }
}

impl std::io::Write for FastbootConnection {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(transport) => transport.write(buf),
            Self::Udp(transport) => transport.write(buf),
            #[cfg(feature = "usb")]
            Self::Usb(transport) => transport.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tcp(transport) => transport.flush(),
            Self::Udp(transport) => transport.flush(),
            #[cfg(feature = "usb")]
            Self::Usb(transport) => transport.flush(),
        }
    }
}

// Keep response dispatch transport-aware even inside T: FastbootTransport helpers.
impl FastbootTransport for FastbootConnection {
    fn send_cmd(&mut self, cmd: &str) -> Result<(), fastboot_protocol::FastbootTransportError> {
        match self {
            Self::Tcp(transport) => transport.send_cmd(cmd),
            Self::Udp(transport) => transport.send_cmd(cmd),
            #[cfg(feature = "usb")]
            Self::Usb(transport) => transport.send_cmd(cmd),
        }
    }

    fn recv_response_with_info(
        &mut self,
        info_logs: &mut Vec<String>,
    ) -> Result<fastboot_protocol::FastbootResponse, fastboot_protocol::FastbootTransportError> {
        match self {
            Self::Tcp(transport) => transport.recv_response_with_info(info_logs),
            Self::Udp(transport) => transport.recv_response_with_info(info_logs),
            #[cfg(feature = "usb")]
            Self::Usb(transport) => transport.recv_response_with_info(info_logs),
        }
    }
}

fn require_terminal_okay(
    response: &fastboot_protocol::FastbootResponse,
) -> Result<(), Box<dyn std::error::Error>> {
    match response {
        fastboot_protocol::FastbootResponse::Okay(_) => Ok(()),
        fastboot_protocol::FastbootResponse::Fail(reason) => {
            Err(format!("remote failure: {reason}").into())
        }
        other => Err(format!("unexpected terminal response: {other:?}").into()),
    }
}

fn open_transport(
    usb: bool,
    serial: Option<&str>,
    addr: &str,
    timeout: Duration,
) -> Result<FastbootConnection, Box<dyn std::error::Error>> {
    if usb {
        #[cfg(feature = "usb")]
        {
            // A network serial cannot name a USB device; refusing is safer
            // than silently ignoring the address half of the flag pair.
            if let Some(serial) = serial {
                if serial.starts_with("tcp:") || serial.starts_with("udp:") {
                    return Err(format!(
                        "cannot use network serial '{serial}' with the USB transport; \
                         pass a device serial or drop --usb"
                    )
                    .into());
                }
            }
            // AOSP `open_device()` feeds `-s` into `usb_open()` as a match
            // predicate and takes the first match. This port refuses
            // unmatched or ambiguous targets instead of picking a device
            // (see `UsbfsFastbootDevice::open_selected`).
            return fastboot_protocol::usb_android::UsbfsFastbootDevice::open_transport_selected(serial)
                .map(FastbootConnection::Usb)
                .map_err(|error| {
                    format!("failed to open Fastboot USB transport: {error}").into()
                });
        }
        #[cfg(not(feature = "usb"))]
        {
            let _ = (serial, addr, timeout);
            return Err("USB support is not enabled; rebuild with `--features usb`".into());
        }
    }

    if let Some(udp_addr) = addr.strip_prefix("udp:") {
        return fastboot_protocol::FastbootUdpTransport::connect_timeout(udp_addr, timeout)
            .map(FastbootConnection::Udp)
            .map_err(|error| error.into());
    }

    FastbootTcpTransport::connect_timeout(addr, timeout)
        .map(FastbootConnection::Tcp)
        .map_err(|error| error.into())
}

/// 读取文件全部字节，出错时 exit(1)。
fn read_file_bytes(path: &str) -> Vec<u8> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[fastboot-rs] 错误: 无法打开文件 '{}': {}", path, e);
            std::process::exit(1);
        }
    };
    let mut data = Vec::new();
    if let Err(e) = f.read_to_end(&mut data) {
        eprintln!("[fastboot-rs] 错误: 读取文件 '{}' 失败: {}", path, e);
        std::process::exit(1);
    }
    if data.is_empty() {
        eprintln!("[fastboot-rs] 错误: 文件 '{}' 为空", path);
        std::process::exit(1);
    }
    data
}

/// 下载内存中的 payload 并发送 boot 命令。
fn download_and_boot_payload<T: FastbootTransport>(
    transport: &mut T,
    payload: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let file_size = payload.len();
    if file_size > u32::MAX as usize {
        eprintln!(
            "[fastboot-rs] 错误: payload 大小 ({}) 超过 u32 上限 ({}); 协议限制",
            file_size,
            u32::MAX
        );
        std::process::exit(1);
    }

    // 获取 max-download-size
    let max_download_size = query_max_download_size(transport)?;
    if let Some(limit) = max_download_size {
        println!(
            "[fastboot-rs] Bootloader max-download-size: {} bytes ({:#x})",
            limit, limit
        );
    }

    // Step 1: 发送 download 命令
    let download_cmd = fastboot_protocol::download(file_size as u32);
    transport.send_cmd(&download_cmd)?;
    let dl_resp = transport.recv_response()?;
    match dl_resp {
        // AOSP `Download` sends the full buffer regardless of the size the
        // DATA reply advertises; a short transfer is the device's decision
        // to stop (fastboot_driver.cpp SendBuffer).
        fastboot_protocol::FastbootResponse::Data(_) => {}
        fastboot_protocol::FastbootResponse::Fail(reason) => {
            eprintln!("[fastboot-rs] download 失败: {}", reason);
            std::process::exit(1);
        }
        other => {
            eprintln!("[fastboot-rs] 意外的 download 响应: {:?}", other);
            std::process::exit(1);
        }
    }

    // Step 2: 分块发送 payload
    let chunk_size = max_download_size.unwrap_or(16 * 1024 * 1024);
    println!(
        "[fastboot-rs] 发送 payload ({} 字节, 分块大小: {} 字节)...",
        file_size, chunk_size
    );
    let mut offset = 0usize;
    while offset < file_size {
        let to_send = (file_size - offset).min(chunk_size);
        let chunk = &payload[offset..offset + to_send];
        if let Err(e) = transport.write_all(chunk) {
            eprintln!(
                "[fastboot-rs] 错误: 写入 transport 失败 at offset {}: {}",
                offset, e
            );
            std::process::exit(1);
        }
        offset += to_send;
    }
    transport.flush()?;

    // Step 3: 读取 payload 发送完成后的 OKAY/FAIL。非 OKAY 终态（含 DATA）
    // 不能当作成功，必须停在下一个命令之前。
    let post_dl_resp = transport.recv_response()?;
    match &post_dl_resp {
        fastboot_protocol::FastbootResponse::Okay(msg) => {
            println!("[fastboot-rs] Download 完成: {}", msg);
        }
        fastboot_protocol::FastbootResponse::Fail(reason) => {
            eprintln!("[fastboot-rs] payload 发送失败: {}", reason);
            std::process::exit(1);
        }
        other => {
            eprintln!("[fastboot-rs] 意外的 download 终态: {:?}", other);
            std::process::exit(1);
        }
    }

    // Step 4: 发送 boot 命令
    println!("[fastboot-rs] 发送 boot 命令...");
    transport.send_cmd("boot")?;

    Ok(())
}

/// 下载内存中的 payload 并发送 flash 命令到指定分区。
fn download_and_flash_payload<T: FastbootTransport>(
    transport: &mut T,
    payload: &[u8],
    partition: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let file_size = payload.len();
    if file_size > u32::MAX as usize {
        eprintln!(
            "[fastboot-rs] 错误: payload 大小 ({}) 超过 u32 上限 ({}); 协议限制",
            file_size,
            u32::MAX
        );
        std::process::exit(1);
    }

    // 获取 max-download-size
    let max_download_size = query_max_download_size(transport)?;
    if let Some(limit) = max_download_size {
        println!(
            "[fastboot-rs] Bootloader max-download-size: {} bytes ({:#x})",
            limit, limit
        );
    }

    // Step 1: 发送 download 命令
    let download_cmd = fastboot_protocol::download(file_size as u32);
    transport.send_cmd(&download_cmd)?;
    let dl_resp = transport.recv_response()?;
    match dl_resp {
        // AOSP `Download` sends the full buffer regardless of the size the
        // DATA reply advertises; a short transfer is the device's decision
        // to stop (fastboot_driver.cpp SendBuffer).
        fastboot_protocol::FastbootResponse::Data(_) => {}
        fastboot_protocol::FastbootResponse::Fail(reason) => {
            eprintln!("[fastboot-rs] download 失败: {}", reason);
            std::process::exit(1);
        }
        other => {
            eprintln!("[fastboot-rs] 意外的 download 响应: {:?}", other);
            std::process::exit(1);
        }
    }

    // Step 2: 分块发送 payload
    let chunk_size = max_download_size.unwrap_or(16 * 1024 * 1024);
    println!(
        "[fastboot-rs] 发送 boot image payload ({} 字节, 分块大小: {} 字节)...",
        file_size, chunk_size
    );
    let mut offset = 0usize;
    while offset < file_size {
        let to_send = (file_size - offset).min(chunk_size);
        let chunk = &payload[offset..offset + to_send];
        if let Err(e) = transport.write_all(chunk) {
            eprintln!(
                "[fastboot-rs] 错误: 写入 transport 失败 at offset {}: {}",
                offset, e
            );
            std::process::exit(1);
        }
        offset += to_send;
    }
    transport.flush()?;

    // Step 3: 读取 payload 发送完成后的 OKAY/FAIL。非 OKAY 终态（含 DATA）
    // 不能当作成功，必须停在下一个命令之前。
    let post_dl_resp = transport.recv_response()?;
    match &post_dl_resp {
        fastboot_protocol::FastbootResponse::Okay(msg) => {
            println!("[fastboot-rs] Download 完成: {}", msg);
        }
        fastboot_protocol::FastbootResponse::Fail(reason) => {
            eprintln!("[fastboot-rs] payload 发送失败: {}", reason);
            std::process::exit(1);
        }
        other => {
            eprintln!("[fastboot-rs] 意外的 download 终态: {:?}", other);
            std::process::exit(1);
        }
    }

    // Step 4: 发送 flash 命令到指定分区
    println!("[fastboot-rs] 发送 flash:{} 命令...", partition);
    let flash_cmd = fastboot_protocol::flash(partition);
    transport.send_cmd(&flash_cmd)?;

    Ok(())
}

/// Boot 命令发送后的响应处理（设备可能立即重启）。
fn handle_boot_response(
    mut transport: FastbootConnection,
) -> Result<(), Box<dyn std::error::Error>> {
    let boot_resp = transport.recv_response();
    match &boot_resp {
        Ok(fastboot_protocol::FastbootResponse::Okay(msg)) => {
            println!("[fastboot-rs] Boot OK: {}", msg);
            let disconnected = wait_for_disconnect(transport, Duration::from_secs(5));
            if disconnected {
                println!("[fastboot-rs] 设备已断开 — boot 确认");
            } else {
                eprintln!(
                    "[fastboot-rs] 警告: 设备未在 5s 内断开 (boot 可能仍在进行)"
                );
            }
        }
        Ok(fastboot_protocol::FastbootResponse::Fail(reason)) => {
            eprintln!("[fastboot-rs] Boot FAIL: {}", reason);
            std::process::exit(1);
        }
        Ok(other) => {
            eprintln!("[fastboot-rs] 错误: 意外的 boot 终态: {:?}", other);
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!(
                "[fastboot-rs] 信息: 设备已断开 (boot 正在启动): {}",
                e
            );
        }
    }
    Ok(())
}


fn getvar_value(
    transport: &mut FastbootConnection,
    variable: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    transport.send_cmd(&fastboot_protocol::getvar(variable))?;
    match recv_and_print_info(transport)? {
        fastboot_protocol::FastbootResponse::Okay(value) => Ok(value),
        fastboot_protocol::FastbootResponse::Fail(reason) => {
            Err(format!("getvar:{variable} failed: {reason}").into())
        }
        response => Err(format!("unexpected getvar:{variable} response: {response:?}").into()),
    }
}

/// Only a terminal FAIL means an optional variable is unavailable. DATA or
/// a transport/protocol error leaves no safe basis for another command on
/// this connection (in particular, do not guess an unsuffixed partition).
fn try_getvar_value<T: FastbootTransport>(
    transport: &mut T,
    variable: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let command = fastboot_protocol::getvar(variable);
    transport.send_cmd(&command).map_err(|error| format!("{command}: {error}"))?;
    let response = transport.recv_response().map_err(|error| format!("{command}: {error}"))?;
    match response {
        fastboot_protocol::FastbootResponse::Okay(value) => Ok(Some(value)),
        fastboot_protocol::FastbootResponse::Fail(_) => Ok(None),
        other => Err(format!("{command}: unexpected terminal response: {other:?}").into()),
    }
}

fn query_max_download_size<T: FastbootTransport>(
    transport: &mut T,
) -> Result<Option<usize>, Box<dyn std::error::Error>> {
    Ok(try_getvar_value(transport, "max-download-size")?
        .and_then(|value| parse_max_download_size(&value))
        .filter(|&limit| limit > 0))
}

fn require_getvar_value<T: FastbootTransport>(
    transport: &mut T,
    variable: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    match try_getvar_value(transport, variable)? {
        Some(value) => Ok(value),
        None => Err(format!("getvar:{variable} failed").into()),
    }
}

/// Resolve the on-device partition name for a slot-aware partition.
///
/// Mirrors AOSP `do_for_partition()`:
///   * `has-slot:<first token>` is queried for every partition; terminal FAIL
///     means there is no slot support. An invalid transaction stops the command;
///   * with slots and no explicit `--slot`, `current-slot` is queried and the
///     suffix is appended (`boot` -> `boot_a`); a missing current slot is fatal;
///   * `--slot X` appends `_X` without a second query;
///   * partition modifiers (`vendor_boot:default`) keep the slot on the first
///     token only.
///
/// Sending the unsuffixed name is not "harmless": a real bootloader has no
/// `boot` partition and answers `FAIL partition 'boot' not found`.
fn resolve_wire_partition<T: FastbootTransport>(
    transport: &mut T,
    partition: &str,
    slot: &fastboot_protocol::SlotSelection,
) -> Result<String, Box<dyn std::error::Error>> {
    use fastboot_protocol::SlotSelection;

    let (base, modifier) = match partition.split_once(':') {
        Some((base, rest)) => (base, Some(rest)),
        None => (partition, None),
    };

    let has_slot = try_getvar_value(transport, &format!("has-slot:{base}"))?
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|| "no".to_string());

    let slot_name = match slot {
        SlotSelection::Named(name) => name.clone(),
        SlotSelection::All | SlotSelection::Other => {
            return Err(format!(
                "--slot {} needs multi-slot orchestration and is not supported for this command",
                match slot {
                    SlotSelection::All => "all",
                    _ => "other",
                }
            )
            .into())
        }
        SlotSelection::Current => {
            if has_slot != "yes" {
                return Ok(partition.to_string());
            }
            let current = require_getvar_value(transport, "current-slot")?;
            let current = current.trim().trim_start_matches('_').to_string();
            if current.is_empty() {
                return Err("Failed to identify current slot".into());
            }
            current
        }
    };

    let name = if has_slot == "yes" {
        let suffix = format!("_{slot_name}");
        if base.ends_with(&suffix) {
            base.to_string()
        } else {
            format!("{base}{suffix}")
        }
    } else {
        if matches!(slot, SlotSelection::Named(_)) {
            eprintln!(
                "Warning: {base} does not support slots, and slot {slot_name} was requested."
            );
        }
        base.to_string()
    };

    Ok(match modifier {
        Some(rest) => format!("{name}:{rest}"),
        None => name,
    })
}

/// Receive into a sibling of the destination. Until the final rename, the
/// output path is never opened for writing, even when it already exists.
struct PendingOutput {
    destination: PathBuf,
    staging: PathBuf,
    file: File,
    published: bool,
}

impl PendingOutput {
    fn new(destination: &Path) -> io::Result<Self> {
        Self::check_destination(destination)?;
        let parent = destination.parent().filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        for sequence in 0..128 {
            let staging = parent.join(format!(".fastboot-receive-{}-{sequence}.tmp", std::process::id()));
            if staging.file_name() == destination.file_name() {
                continue;
            }
            match options.open(&staging) {
                Ok(file) => return Ok(Self {
                    destination: destination.to_owned(),
                    staging,
                    file,
                    published: false,
                }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free fastboot staging filename"))
    }

    fn check_destination(destination: &Path) -> io::Result<()> {
        match fs::symlink_metadata(destination) {
            Ok(metadata) if metadata.is_file() => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound && destination.file_name().is_some() => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidInput,
                format!("output '{}' must be a regular file", destination.display()))),
        }
    }

    fn publish(mut self) -> io::Result<()> {
        self.file.sync_all()?;
        Self::check_destination(&self.destination)?;
        fs::rename(&self.staging, &self.destination)?;
        self.published = true;
        Ok(())
    }
}

impl Drop for PendingOutput {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.staging);
        }
    }
}

fn fetch_to_file(
    transport: &mut FastbootConnection,
    partition: &str,
    out_file: &str,
    offset: Option<u64>,
    size: Option<u64>,
    slot: &fastboot_protocol::SlotSelection,
) -> Result<(), Box<dyn std::error::Error>> {
    if size.is_some() && offset.is_none() {
        return Err("fetch size requires an offset".into());
    }
    if let (Some(start), Some(length)) = (offset, size) {
        start.checked_add(length).ok_or("fetch range overflows u64")?;
    }
    // AOSP do_for_partitions resolves the slot before sizing the image.
    let partition = resolve_wire_partition(transport, partition, slot)?;
    let max_fetch_size = max_fetch_size(transport)?;

    if let (Some(offset), None) = (offset, size) {
        let mut output = PendingOutput::new(Path::new(out_file))?;
        let action = format!("Fetching {partition} (offset={offset:x})");
        with_fetch_status(Some(&action), || {
            let command = fastboot_protocol::fetch(&partition, Some(offset), None);
            transport.send_cmd(&command)?;
            let data_size = recv_data_size_with_output(transport, "fetch", true)?;
            if data_size > max_fetch_size {
                return Err(format!("fetch returned {data_size} bytes, exceeding max-fetch-size {max_fetch_size}").into());
            }
            offset.checked_add(data_size).ok_or("fetch range overflows u64")?;
            receive_payload_with_output(transport, &mut output.file, data_size, true)?;
            Ok(())
        })?;
        output.publish()?;
        return Ok(());
    }

    let (offset, size) = match (offset, size) {
        (Some(offset), Some(size)) => (offset, size),
        (None, None) => (0, fetch_partition_size(transport, &partition)?),
        _ => unreachable!(),
    };
    if size == 0 {
        return Err("fetch range has zero size".into());
    }

    let mut output = PendingOutput::new(Path::new(out_file))?;
    fetch_range(transport, &partition, &mut output.file, offset, size, max_fetch_size, true)?;
    output.publish()?;
    Ok(())
}

fn max_fetch_size(transport: &mut FastbootConnection) -> Result<u64, Box<dyn std::error::Error>> {
    let size = parse_max_download_size(&getvar_value(transport, "max-fetch-size")?)
        .ok_or("device returned an invalid max-fetch-size")? as u64;
    if size == 0 {
        return Err("device returned zero max-fetch-size".into());
    }
    // DATA carries an eight-digit size, regardless of the partition size.
    Ok(size.min(u64::from(u32::MAX)))
}

fn fetch_partition_size(
    transport: &mut FastbootConnection,
    partition: &str,
) -> Result<u64, Box<dyn std::error::Error>> {
    parse_max_download_size(&getvar_value(transport, &format!("partition-size:{partition}"))?)
        .map(|size| size as u64)
        .ok_or_else(|| "device returned an invalid partition-size".into())
}

fn fetch_range(
    transport: &mut FastbootConnection,
    partition: &str,
    output: &mut impl Write,
    mut offset: u64,
    mut remaining: u64,
    chunk_limit: u64,
    cli_progress: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    while remaining > 0 {
        let chunk_size = remaining.min(chunk_limit);
        let action = cli_progress.then(|| format!("Fetching {partition} (offset={offset:x}, size={chunk_size:x})"));
        with_fetch_status(action.as_deref(), || {
            let command = fastboot_protocol::fetch(partition, Some(offset), Some(chunk_size));
            transport.send_cmd(&command)?;
            let data_size = recv_data_size_with_output(transport, "fetch", cli_progress)?;
            if data_size != chunk_size {
                return Err(format!("fetch returned {data_size} bytes, requested {chunk_size}").into());
            }
            receive_payload_with_output(transport, output, data_size, cli_progress)?;
            Ok(())
        })?;
        offset += chunk_size;
        remaining -= chunk_size;
    }
    Ok(())
}

fn with_fetch_status(
    action: Option<&str>,
    transfer: impl FnOnce() -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let started = action.map(status_prolog);
    let result = transfer();
    if let Some(started) = started {
        match &result {
            Ok(()) => status_epilog_okay(started),
            Err(error) => eprintln!("FAILED ({error})"),
        }
    }
    // Propagate failure normally so PendingOutput removes its staging file.
    result
}

/// Both upload and fetch first require DATA, not a bare OKAY. INFO/TEXT
/// remain status messages; the announced byte span is opaque payload.
fn recv_data_size(
    transport: &mut FastbootConnection,
    operation: &str,
) -> Result<u64, Box<dyn std::error::Error>> {
    recv_data_size_with_output(transport, operation, false)
}

fn recv_data_size_with_output(
    transport: &mut FastbootConnection,
    operation: &str,
    cli_progress: bool,
) -> Result<u64, Box<dyn std::error::Error>> {
    let response = recv_and_log(transport, cli_progress)?;
    match response {
        fastboot_protocol::FastbootResponse::Data(size) if size > 0 => Ok(u64::from(size)),
        fastboot_protocol::FastbootResponse::Data(_) => Err(format!("{operation} returned zero bytes").into()),
        fastboot_protocol::FastbootResponse::Fail(reason) => {
            Err(format!("{operation} failed: {reason}").into())
        }
        other => Err(format!("unexpected {operation} response: {other:?}").into()),
    }
}

fn receive_payload(
    transport: &mut FastbootConnection,
    output: &mut impl Write,
    size: u64,
) -> Result<fastboot_protocol::FastbootResponse, Box<dyn std::error::Error>> {
    receive_payload_with_output(transport, output, size, false)
}

fn receive_payload_with_output(
    transport: &mut FastbootConnection,
    output: &mut impl Write,
    size: u64,
    cli_progress: bool,
) -> Result<fastboot_protocol::FastbootResponse, Box<dyn std::error::Error>> {
    // Keep USB reads large enough for the backend's bulk cap without putting
    // a MiB array on the stack or allocating the entire advertised payload.
    let mut buffer = vec![0u8; size.min(1024 * 1024) as usize];
    let mut remaining = size;
    while remaining > 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        if let Err(e) = transport.read_exact(&mut buffer[..count]) {
            return if e.kind() == io::ErrorKind::UnexpectedEof {
                Err(format!("truncated payload: {e}").into())
            } else {
                Err(e.into())
            };
        }
        output.write_all(&buffer[..count])?;
        remaining -= count as u64;
    }
    let result = (|| {
        let response = recv_and_log(transport, cli_progress)?;
        require_terminal_okay(&response)?;
        Ok::<_, Box<dyn std::error::Error>>(response)
    })();
    result.map_err(|error| format!("failed to receive terminal status: {error}").into())
}

fn recv_and_log(
    transport: &mut FastbootConnection,
    cli_progress: bool,
) -> Result<fastboot_protocol::FastbootResponse, Box<dyn std::error::Error>> {
    let mut info_logs = Vec::new();
    let response = transport.recv_response_with_info(&mut info_logs);
    for info in info_logs {
        if cli_progress {
            eprintln!("{}", format_getvar_all_info_line(&info));
        } else {
            println!("[fastboot-rs] INFO {}", info);
        }
    }
    Ok(response?)
}

fn recv_and_print_info(
    transport: &mut FastbootConnection,
) -> Result<fastboot_protocol::FastbootResponse, Box<dyn std::error::Error>> {
    let response = recv_and_log(transport, false)?;
    require_terminal_okay(&response)?;
    Ok(response)
}

/// Format the stdout line for `fastboot getvar <name>`.
///
/// AOSP anchor: `system/core/fastboot/fastboot.cpp`
///   - command dispatch: `if (command == FB_CMD_GETVAR) { DisplayVarOrError(variable, variable); }`
///   - the line itself: `fprintf(stderr, "%s: %s\n", label.c_str(), value.c_str());`
/// so a single variable is printed as `<name>: <value>`, never as a debug rendering
/// of the protocol response.
fn format_getvar_line(
    variable: &str,
    response: &fastboot_protocol::FastbootResponse,
) -> String {
    match response {
        fastboot_protocol::FastbootResponse::Okay(value) => format!("{}: {}", variable, value),
        // Non-OKAY terminals never reach the stdout line (require_terminal_okay
        // already turned them into an error); keep the raw form visible if one does.
        other => format!("{}: {:?}", variable, other),
    }
}

/// Format one `getvar all` INFO body.
///
/// AOSP anchor: `system/core/fastboot/fastboot.cpp` `InfoMessage()` →
/// `fprintf(stderr, "(bootloader) %s\n", info.c_str());`. The bootloader already
/// sends `name: value` bodies, so the prefix is all the CLI adds.
fn format_getvar_all_info_line(info: &str) -> String {
    format!("(bootloader) {}", info)
}

/// AOSP `Status()` column: `kStatusFormat[] = "%-50s "`.
/// Anchor: `system/core/fastboot/fastboot.cpp:205-211`.
const STATUS_COLUMN_WIDTH: usize = 50;

/// Print the AOSP `Status()` prefix for an action and start its timer.
///
/// `Status()` writes `fprintf(stderr, "%-50s ", message)` *without* a newline;
/// the matching `Epilog()` supplies `OKAY [...]` / `FAILED (...)` and the line
/// break. Anchors: `fastboot.cpp:205-211` (Status), `:213-221` (Epilog).
fn status_prolog(action: &str) -> std::time::Instant {
    eprint!("{:<width$} ", action, width = STATUS_COLUMN_WIDTH);
    std::time::Instant::now()
}

/// `Epilog(0)`: `fprintf(stderr, "OKAY [%7.3fs]\n", split - last_start_time);`
/// (fastboot.cpp:218-219). The timer is `%7.3f`, so short durations are padded
/// to `  0.000`.
fn status_epilog_okay(started: std::time::Instant) {
    eprintln!("OKAY [{:7.3}s]", started.elapsed().as_secs_f64());
}

/// The driver-side error string for a `FAIL` packet:
/// `fastboot_driver.cpp:500` `error_ = StringPrintf("remote: '%s'", status + 4)`.
fn remote_error(reason: &str) -> String {
    format!("remote: '{reason}'")
}

/// `Epilog(1)`: `fprintf(stderr, "FAILED (%s)\n", fb->Error().c_str())` followed
/// by `die("Command failed")` (fastboot.cpp:213-216, util.cpp:51-58), which
/// prints `fastboot: error: ` and exits 1. The AOSP epilog line is closed here
/// because the `Status()` prefix is already on stderr.
fn status_epilog_failed(detail: &str) -> ! {
    eprintln!("FAILED ({detail})");
    die("Command failed")
}

/// `util.cpp:51-58` `die()`: `fastboot: error: <message>` on stderr, exit 1.
fn die(message: &str) -> ! {
    eprintln!("fastboot: error: {message}");
    std::process::exit(1);
}

/// Run an AOSP RawCommand that has no data phase. Match the driver action
/// and INFO/epilog output without treating DATA as a completed operation.
fn run_control_command(
    transport: &mut FastbootConnection,
    command: &str,
    action: &str,
) {
    let started = std::time::Instant::now();
    let action_started = if action.is_empty() { started } else { status_prolog(action) };
    if let Err(error) = transport.send_cmd(command) {
        status_epilog_failed(&format!("write to device failed: {error}"));
    }
    let mut info = Vec::new();
    let response = transport.recv_response_with_info(&mut info);
    for message in info {
        eprintln!("{}", format_getvar_all_info_line(&message));
    }
    match response {
        Ok(fastboot_protocol::FastbootResponse::Okay(_)) => status_epilog_okay(action_started),
        Ok(fastboot_protocol::FastbootResponse::Fail(reason)) => status_epilog_failed(&remote_error(&reason)),
        Ok(other) => status_epilog_failed(&format!("unexpected terminal response: {other:?}")),
        Err(error) => status_epilog_failed(&format!("status read failed: {error}")),
    }
    print_finished(started);
}

/// AOSP closes every command with this line (fastboot.cpp:2652).
fn print_finished(started: std::time::Instant) {
    eprintln!("Finished. Total time: {:.3}s", started.elapsed().as_secs_f64());
}

/// `Sending '<name>' (<size>/1024 KB)` — `fastboot_driver.cpp:191/222`.
/// AOSP reports whole kilobytes (integer division), so a 1024-byte image is
/// `(1 KB)` and a 5-byte one is `(0 KB)`.
fn format_sending_action(name: &str, size: usize) -> String {
    format!("Sending '{}' ({} KB)", name, size / 1024)
}

/// `Sending sparse '<partition>' <current>/<total> (<size>/1024 KB)` —
/// `fastboot_driver.cpp:253`, used when the image is split on
/// max-download-size.
fn format_sending_sparse_action(
    partition: &str,
    current: usize,
    total: usize,
    size: usize,
) -> String {
    format!(
        "Sending sparse '{}' {}/{} ({} KB)",
        partition,
        current,
        total,
        size / 1024
    )
}

/// `Writing '<partition>'` — `fastboot_driver.cpp:98`.
fn format_writing_action(partition: &str) -> String {
    format!("Writing '{}'", partition)
}

/// `Erasing '<partition>'` — `fastboot_driver.cpp:93`.
fn format_erasing_action(partition: &str) -> String {
    format!("Erasing '{}'", partition)
}

/// 发送 reboot 命令后，等待设备断开连接。
///
/// 通过在线程中执行阻塞读取来检测连接断开：
/// - 如果读取返回错误 → 设备已断开 → reboot 成功
/// - 如果读取返回数据（不应发生）或超时 → 返回 false
///
/// 注意：此函数获取 transport 的所有权，因为我们需要将其移入线程。
fn wait_for_disconnect(transport: FastbootConnection, timeout: Duration) -> bool {
    let (tx, rx) = mpsc::channel::<bool>();

    thread::spawn(move || {
        let mut t = transport;
        let mut buf = [0u8; 1];
        // 阻塞读取；设备重启时 TCP 连接会 RST，read 立即返回错误
        let result = Read::read(&mut t, &mut buf);
        let _ = tx.send(result.is_err());
    });

    match rx.recv_timeout(timeout) {
        Ok(true) => true,   // read 返回错误 → 设备断开
        Ok(false) => false, // read 返回了数据（异常）
        Err(mpsc::RecvTimeoutError::Timeout) => false,   // 超时，设备未断开
        Err(mpsc::RecvTimeoutError::Disconnected) => false, // 线程 panic 等异常
    }
}

fn run_reboot(
    use_usb: bool,
    serial: Option<&str>,
    addr: &str,
    target: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut transport = open_transport(use_usb, serial, addr, Duration::from_secs(3))?;
    let cmd = fastboot_protocol::reboot(target);
    transport.send_cmd(&cmd)?;

    // A rebooting device may close the connection before returning a status.
    match transport.recv_response() {
        Ok(response) => {
            require_terminal_okay(&response)?;
            println!("[fastboot-rs] Reboot response: {:?}", response);
        }
        Err(error) => eprintln!(
            "[fastboot-rs] Warning: Could not read reboot response (device may be disconnecting): {}",
            error
        ),
    }

    if wait_for_disconnect(transport, Duration::from_secs(5)) {
        println!("[fastboot-rs] Device disconnected — reboot confirmed");
    } else {
        eprintln!(
            "[fastboot-rs] Warning: Device did not disconnect within 5s timeout (reboot may still be in progress)"
        );
    }
    Ok(())
}

fn update_getvar<T: FastbootTransport>(
    transport: &mut T,
    variable: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    transport.send_cmd(&format!("getvar:{variable}"))?;
    let response = transport.recv_response()?;
    require_terminal_okay(&response).map_err(|error| format!("getvar:{variable}: {error}"))?;
    match response {
        fastboot_protocol::FastbootResponse::Okay(value) => Ok(value),
        _ => unreachable!("terminal OKAY was checked"),
    }
}

/// Check the supported android-info grammar before planning any writes.
/// AOSP require/reject, board alias, product guards, alternatives and trailing
/// wildcard are supported; legacy `require inverse`/`or` remain accepted.
/// Unsupported/malformed lines fail closed instead of silently removing a gate.
fn check_android_info<T: FastbootTransport>(
    transport: &mut T,
    data: &str,
) -> Result<std::collections::HashSet<String>, Box<dyn std::error::Error>> {
    let mut requirements = Vec::new();
    for line in data.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (mut left, right) = line
            .split_once('=')
            .ok_or_else(|| format!("unsupported android-info.txt requirement: {line}"))?;
        left = left.trim();
        let mut invert = false;
        let mut product = None;
        if let Some(rest) = left.strip_prefix("require-for-product:") {
            let (guard, variable) = rest
                .trim()
                .split_once(char::is_whitespace)
                .ok_or_else(|| format!("malformed product requirement: {line}"))?;
            product = Some(guard.to_string());
            left = variable.trim();
        } else if let Some(rest) = left.strip_prefix("require inverse ") {
            invert = true;
            left = rest.trim();
        } else if let Some(rest) = left.strip_prefix("require ") {
            left = rest.trim();
        } else if let Some(rest) = left.strip_prefix("reject ") {
            invert = true;
            left = rest.trim();
        }
        if left.is_empty() || left.chars().any(char::is_whitespace) || left == "force" {
            return Err(format!("unsupported android-info.txt requirement: {line}").into());
        }
        let options: Vec<String> = right
            .replace(" or ", "|")
            .split('|')
            .map(|value| value.trim().to_string())
            .collect();
        if options.iter().any(String::is_empty) {
            return Err(format!("empty android-info.txt requirement value: {line}").into());
        }
        let variable = if left == "board" { "product" } else { left };
        requirements.push((variable.to_string(), options, invert, product));
    }

    let mut required_images = std::collections::HashSet::new();
    for (variable, options, invert, product) in requirements {
        if let Some(product) = product {
            if update_getvar(transport, "product")? != product {
                continue; // explicit product guard, not a failed mandatory query
            }
        }
        if variable == "partition-exists" {
            if invert
                || options.len() != 1
                || !AOSP_IMAGES.iter().any(|entry| entry.0 == options[0])
            {
                return Err(format!(
                    "unsupported required partition: {}",
                    options.join("|")
                )
                .into());
            }
            let has_slot = update_getvar(transport, &format!("has-slot:{}", options[0]))?;
            if has_slot != "yes" && has_slot != "no" {
                return Err(format!("device lacks required partition: {}", options[0]).into());
            }
            required_images.insert(options[0].clone());
        } else {
            let actual = update_getvar(transport, &variable)?;
            let matches = options.iter().any(|option| {
                option
                    .strip_suffix('*')
                    .map_or(actual.trim() == option, |prefix| {
                        actual.trim().starts_with(prefix)
                    })
            });
            if matches == invert {
                return Err(format!(
                    "android-info.txt requirement not met: {variable}={actual}"
                )
                .into());
            }
        }
    }
    Ok(required_images)
}

/// AOSP 兼容的分区镜像列表及刷写顺序。
///
/// 每一项：(分区名, zip内文件名, 是否可选)
/// 按此顺序刷写，仅刷写 zip 中存在的镜像。
const AOSP_IMAGES: &[(&str, &str, bool)] = &[
    ("boot",           "boot.img",           false),
    ("bootloader",     "bootloader.img",     true),
    ("init_boot",      "init_boot.img",      true),
    ("dtbo",           "dtbo.img",           true),
    ("dts",            "dt.img",             true),
    ("odm",            "odm.img",            true),
    ("odm_dlkm",       "odm_dlkm.img",       true),
    ("product",        "product.img",        true),
    ("pvmfw",          "pvmfw.img",          true),
    ("radio",          "radio.img",          true),
    ("recovery",       "recovery.img",       true),
    ("super",          "super.img",          true),
    ("system",         "system.img",         false),
    ("system_dlkm",    "system_dlkm.img",    true),
    ("system_ext",     "system_ext.img",     true),
    ("userdata",       "userdata.img",       true),
    ("vbmeta",         "vbmeta.img",         true),
    ("vbmeta_system",  "vbmeta_system.img",  true),
    ("vbmeta_vendor",  "vbmeta_vendor.img",  true),
    ("vendor",         "vendor.img",         true),
    ("vendor_boot",    "vendor_boot.img",    true),
    ("vendor_dlkm",    "vendor_dlkm.img",    true),
    ("vendor_kernel_boot", "vendor_kernel_boot.img", true),
    ("cache",          "cache.img",          true),
];

mod update_zip_identity {
    use std::io::{Read, Seek, SeekFrom};

    #[derive(Debug)]
    pub(super) struct Directory {
        pub(super) entries: u64,
        pub(super) start: u64,
        pub(super) offset: u64,
    }
    fn invalid(message: &str) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidData, message)
    }
    fn u16_at(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
    }
    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }
    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }
    fn read_at<R: Read + Seek>(reader: &mut R, at: u64, length: usize) -> std::io::Result<Vec<u8>> {
        reader.seek(SeekFrom::Start(at))?;
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes)?;
        Ok(bytes)
    }
    fn add(a: u64, b: u64) -> std::io::Result<u64> {
        a.checked_add(b)
            .ok_or_else(|| invalid("metadata offset overflow"))
    }
    fn sub(a: u64, b: u64) -> std::io::Result<u64> {
        a.checked_sub(b)
            .ok_or_else(|| invalid("invalid metadata boundary/offset"))
    }
    // Also reject malformed TLVs which zip 2.4.2 can silently ignore on Io errors.
    fn extra_fields(extra: &[u8]) -> std::io::Result<Option<&[u8]>> {
        let mut at = 0;
        let mut zip64 = None;
        let mut unicode = false;
        while at < extra.len() {
            if extra.len() - at < 4 {
                return Err(invalid("truncated extra-field header"));
            }
            let tag = u16_at(extra, at);
            let end = at + 4 + u16_at(extra, at + 2) as usize;
            if end > extra.len() {
                return Err(invalid("extra-field exceeds entry boundary"));
            }
            if tag == 1 {
                if zip64.is_some() {
                    return Err(invalid("ambiguous ZIP64 extra field"));
                }
                zip64 = Some(&extra[at + 4..end]);
            } else if tag == 0x7075 {
                if unicode || end - at < 9 {
                    return Err(invalid("ambiguous/truncated Unicode Path field"));
                }
                unicode = true;
            }
            at = end;
        }
        Ok(zip64)
    }
    fn zip64_value(extra: Option<&[u8]>, at: &mut usize, width: usize) -> std::io::Result<u64> {
        let extra = extra.ok_or_else(|| invalid("missing ZIP64 entry metadata"))?;
        if extra.len().saturating_sub(*at) < width {
            return Err(invalid("truncated ZIP64 entry metadata"));
        }
        let value = if width == 8 {
            u64_at(extra, *at)
        } else {
            u32_at(extra, *at) as u64
        };
        *at += width;
        Ok(value)
    }

    /// Supported update containers: single-disk ZIP/ZIP64 with a plain central
    /// directory ending immediately at the footer; comments and SFX prefixes.
    /// Fail closed on trailing junk, ambiguous EOCD, split/encrypted directories,
    /// digital-signature/archive-extra records, >100000 entries/>64MiB CD, or
    /// >1MiB ZIP64 extensible sector. These are explicit update safety limits.
    pub(super) fn scan<R: Read + Seek>(reader: &mut R) -> std::io::Result<Directory> {
        let file_len = reader.seek(SeekFrom::End(0))?;
        let tail_start = file_len.saturating_sub(22 + u16::MAX as u64);
        let tail = read_at(reader, tail_start, (file_len - tail_start) as usize)?;
        let mut ends = (0..tail.len().saturating_sub(21)).filter(|&at| {
            u32_at(&tail, at) == 0x06054b50
                && at + 22 + u16_at(&tail, at + 20) as usize == tail.len()
        });
        let at = ends
            .next()
            .ok_or_else(|| invalid("missing terminal EOCD (trailing/truncated data)"))?;
        if ends.next().is_some() {
            return Err(invalid("ambiguous terminal EOCD"));
        }
        let eocd_at = tail_start + at as u64;
        let eocd = &tail[at..at + 22];
        if u16_at(eocd, 4) != 0 || u16_at(eocd, 6) != 0 {
            return Err(invalid("multi-disk ZIP is unsupported"));
        }
        let count_disk = u16_at(eocd, 8);
        let count = u16_at(eocd, 10);
        let size32 = u32_at(eocd, 12);
        let offset32 = u32_at(eocd, 16);
        let locator = if eocd_at >= 20 {
            read_at(reader, eocd_at - 20, 20)?
        } else {
            vec![]
        };
        let has64 = locator.len() == 20 && u32_at(&locator, 0) == 0x07064b50;
        let needs64 = count_disk == u16::MAX
            || count == u16::MAX
            || size32 == u32::MAX
            || offset32 == u32::MAX;
        if needs64 && !has64 {
            return Err(invalid("missing ZIP64 locator"));
        }
        let (entries, size, relative, footer_at, offset) = if has64 {
            if u32_at(&locator, 4) != 0 || u32_at(&locator, 16) != 1 {
                return Err(invalid("invalid ZIP64 locator disk metadata"));
            }
            let locator_at = eocd_at - 20;
            // Bounded search handles ZIP64 SFX with relative locator offsets and
            // variable-sized extensible sectors; never an unbounded payload scan.
            let search_at = locator_at.saturating_sub(56 + 1024 * 1024);
            let search = read_at(reader, search_at, (locator_at - search_at) as usize)?;
            let mut candidates = (0..search.len().saturating_sub(55)).filter(|&p| {
                u32_at(&search, p) == 0x06064b50
                    && u64_at(&search, p + 4) >= 44
                    && (p as u64)
                        .checked_add(12)
                        .and_then(|n| n.checked_add(u64_at(&search, p + 4)))
                        == Some(search.len() as u64)
            });
            let p = candidates
                .next()
                .ok_or_else(|| invalid("invalid/oversized ZIP64 end record"))?;
            if candidates.next().is_some() {
                return Err(invalid("ambiguous ZIP64 end record"));
            }
            let end64 = &search[p..p + 56];
            // APPNOTE 4.3.14.3-4: extensible-sector blocks have a two-byte
            // header ID and four-byte data size, not ordinary extra-field TLVs.
            let mut extension = p + 56;
            while extension < search.len() {
                if search.len() - extension < 6 {
                    return Err(invalid("truncated ZIP64 extensible-sector header"));
                }
                let length = u32_at(&search, extension + 2) as u64;
                let end = add((extension + 6) as u64, length)?;
                if end > search.len() as u64 {
                    return Err(invalid("ZIP64 extensible-sector exceeds record boundary"));
                }
                extension = end as usize;
            }
            let end64_at = search_at + p as u64;
            if u32_at(end64, 16) != 0
                || u32_at(end64, 20) != 0
                || u64_at(end64, 24) != u64_at(end64, 32)
            {
                return Err(invalid("invalid ZIP64 disk/count metadata"));
            }
            let entries = u64_at(end64, 32);
            let size = u64_at(end64, 40);
            let relative = u64_at(end64, 48);
            for (small, sentinel, large) in [
                (count_disk as u64, u16::MAX as u64, entries),
                (count as u64, u16::MAX as u64, entries),
                (size32 as u64, u32::MAX as u64, size),
                (offset32 as u64, u32::MAX as u64, relative),
            ] {
                if small != sentinel && small != large {
                    return Err(invalid("contradictory ZIP32/ZIP64 metadata"));
                }
            }
            let offset = sub(end64_at, u64_at(&locator, 8))?;
            (entries, size, relative, end64_at, offset)
        } else {
            if count != count_disk {
                return Err(invalid("inconsistent EOCD entry counts"));
            }
            let offset = sub(sub(eocd_at, size32 as u64)?, offset32 as u64)?;
            (
                count as u64,
                size32 as u64,
                offset32 as u64,
                eocd_at,
                offset,
            )
        };
        if entries > 100_000 || size > 64 * 1024 * 1024 || entries > size / 46 {
            return Err(invalid(
                "oversized/inconsistent central directory count/size",
            ));
        }
        let start = add(offset, relative)?;
        if add(start, size)? != footer_at {
            return Err(invalid("central directory boundary disagrees with footer"));
        }
        let mut position = start;
        let mut actual = 0u64;
        while position < footer_at {
            if footer_at - position < 46 {
                return Err(invalid("truncated central-directory header"));
            }
            let header = read_at(reader, position, 46)?;
            if u32_at(&header, 0) != 0x02014b50 {
                return Err(invalid("invalid/unsupported central-directory record"));
            }
            let name_len = u16_at(&header, 28) as usize;
            let extra_len = u16_at(&header, 30) as usize;
            let comment_len = u16_at(&header, 32) as usize;
            let end = add(position, (46 + name_len + extra_len + comment_len) as u64)?;
            if end > footer_at {
                return Err(invalid("entry exceeds central-directory boundary"));
            }
            let fields = read_at(reader, position + 46, name_len + extra_len)?;
            let name = &fields[..name_len];
            if name.is_empty() || name.contains(&0) {
                return Err(invalid("invalid entry name"));
            }
            let flags = u16_at(&header, 8);
            if flags & (1 << 11) != 0 && std::str::from_utf8(name).is_err() {
                return Err(invalid("invalid UTF-8 entry name"));
            }
            let extra = extra_fields(&fields[name_len..])?;
            let mut extra_at = 0;
            let unpacked = u32_at(&header, 24);
            if unpacked == u32::MAX {
                zip64_value(extra, &mut extra_at, 8)?;
            }
            let packed = u32_at(&header, 20);
            let packed = if packed == u32::MAX {
                zip64_value(extra, &mut extra_at, 8)?
            } else {
                packed as u64
            };
            let local = u32_at(&header, 42);
            let local = if local == u32::MAX {
                zip64_value(extra, &mut extra_at, 8)?
            } else {
                local as u64
            };
            let disk = u16_at(&header, 34);
            let disk = if disk == u16::MAX {
                zip64_value(extra, &mut extra_at, 4)?
            } else {
                disk as u64
            };
            if disk != 0 {
                return Err(invalid("multi-disk entry is unsupported"));
            }
            let local_at = add(offset, local)?;
            if add(local_at, 30)? > start {
                return Err(invalid("local header overlaps central directory"));
            }
            let local_header = read_at(reader, local_at, 30)?;
            if u32_at(&local_header, 0) != 0x04034b50
                || u16_at(&local_header, 6) != flags
                || u16_at(&local_header, 8) != u16_at(&header, 10)
            {
                return Err(invalid("local/central header identity mismatch"));
            }
            let local_name_len = u16_at(&local_header, 26) as usize;
            let local_extra_len = u16_at(&local_header, 28) as usize;
            let data_at = add(local_at, (30 + local_name_len + local_extra_len) as u64)?;
            if add(data_at, packed)? > start {
                return Err(invalid("entry payload overlaps central directory"));
            }
            let local_fields = read_at(reader, local_at + 30, local_name_len + local_extra_len)?;
            if &local_fields[..local_name_len] != name {
                return Err(invalid("local/central entry name mismatch"));
            }
            extra_fields(&local_fields[local_name_len..])?;
            position = end;
            actual += 1;
        }
        if actual != entries {
            return Err(invalid("raw central-directory count disagrees with footer"));
        }
        Ok(Directory {
            entries: actual,
            start,
            offset,
        })
    }
}

fn open_update_zip(mut file: File) -> Result<ZipArchive<File>, Box<dyn std::error::Error>> {
    let directory = update_zip_identity::scan(&mut file)
        .map_err(|error| format!("update ZIP identity: {error}"))?;
    let archive = ZipArchive::with_config(
        zip::read::Config {
            archive_offset: zip::read::ArchiveOffset::Known(directory.offset),
        },
        file,
    )
    .map_err(|error| format!("update ZIP identity: {error}"))?;
    if archive.offset() != directory.offset || archive.central_directory_start() != directory.start
    {
        return Err("update ZIP identity: library/raw directory disagreement".into());
    }
    // This is not len() alone as a uniqueness oracle: raw records were scanned
    // BEFORE the library's effective-name IndexMap was constructed. Any decoded
    // collision (CP437/UTF-8/Unicode Path included) necessarily shrinks the map.
    if archive.len() as u64 != directory.entries {
        return Err("update ZIP identity: duplicate effective update ZIP entry".into());
    }
    Ok(archive)
}

struct UpdateImage {
    partition: &'static str,
    image_name: &'static str,
    wire_partition: String,
    size: u64,
    // Freeze the exact converted bytes; never repeat a fallible vbmeta transform
    // after an earlier image has been flashed. Only selected transforms are kept.
    prepared_data: Option<Vec<u8>>,
}

enum UpdateSource<'a> {
    Zip(&'a mut ZipArchive<File>),
    Dir(&'a Path),
}

impl UpdateSource<'_> {
    fn read_entry(&mut self, name: &str) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
        match self {
            Self::Zip(archive) => match archive.by_name(name) {
                Ok(mut entry) => {
                    let size = entry.size();
                    if size == 0 || size > u32::MAX as u64 || entry.is_dir() {
                        return Err(format!("invalid update image '{name}' size: {size}").into());
                    }
                    let mut data = Vec::new();
                    entry.read_to_end(&mut data)?;
                    if data.len() as u64 != size {
                        return Err(format!("truncated update image '{name}'").into());
                    }
                    Ok(Some(data))
                }
                Err(zip::result::ZipError::FileNotFound) => Ok(None),
                Err(e) => Err(e.into()),
            },
            Self::Dir(dir) => {
                let path = dir.join(name);
                let Ok(meta) = std::fs::metadata(&path) else {
                    return Ok(None);
                };
                if !meta.is_file() {
                    return Ok(None);
                }
                let size = meta.len();
                if size == 0 || size > u32::MAX as u64 {
                    return Err(format!("invalid update image '{name}' size: {size}").into());
                }
                let data = std::fs::read(&path)?;
                Ok(Some(data))
            }
        }
    }
}

/// Freeze required-image presence/readability and every partition/slot decision
/// before the first download. Only one entry is decompressed at a time.
fn prepare_update_images<T: FastbootTransport>(
    transport: &mut T,
    source: &mut UpdateSource<'_>,
    required: &std::collections::HashSet<String>,
    slot: &fastboot_protocol::SlotSelection,
    max_download_size: Option<usize>,
    gopts: &GlobalOptions,
) -> Result<Vec<UpdateImage>, Box<dyn std::error::Error>> {
    if let UpdateSource::Zip(archive) = source {
        let mut names = std::collections::HashSet::new();
        for name in archive.file_names() {
            if !names.insert(name.to_string()) {
                return Err(format!("duplicate update ZIP entry: {name}").into());
            }
        }
    }
    let mut images = Vec::new();
    for &(partition, image_name, optional) in AOSP_IMAGES {
        let Some(mut data) = source.read_entry(image_name)? else {
            if !optional || required.contains(partition) {
                return Err(
                    format!("required image '{image_name}' missing from update source").into(),
                );
            }
            continue;
        };
        let size = data.len() as u64;
        let freeze_data = is_vbmeta_partition(partition) && gopts.needs_vbmeta_patch();
        if freeze_data {
            if let Some(patched) = patch_vbmeta_flags(&data, gopts)
                .map_err(|error| format!("update image '{image_name}': {error}"))?
            {
                data = patched;
            }
        }
        let sparse = if data.starts_with(&fastboot_protocol::SPARSE_HEADER_MAGIC.to_le_bytes()) {
            Some(fastboot_protocol::SparseFile::from_bytes(&data)?)
        } else {
            None
        };
        if let Some(limit) = max_download_size.filter(|limit| *limit > 0 && size > *limit as u64) {
            let sparse =
                sparse.unwrap_or_else(|| fastboot_protocol::SparseFile::from_raw(&data, 4096));
            sparse.split(limit)?;
        }
        images.push(UpdateImage {
            partition,
            image_name,
            wire_partition: partition.to_string(),
            size,
            prepared_data: if freeze_data { Some(data) } else { None },
        });
    }
    let mut selected_slot = match slot {
        fastboot_protocol::SlotSelection::Named(name) => Some(name.clone()),
        fastboot_protocol::SlotSelection::Current => None,
        _ => return Err("update --slot=all/other is not supported".into()),
    };
    for image in &mut images {
        // Keep support for non-A/B bootloaders that return a terminal FAIL
        // for has-slot. Do not treat framing/transport errors as "no".
        let has_slot = try_getvar_value(transport, &format!("has-slot:{}", image.partition))?
            .map(|value| value.trim().to_string())
            .unwrap_or_else(|| "no".to_string());
        match has_slot.as_str() {
            "no" => {}
            "yes" => {
                if selected_slot.is_none() {
                    let current = update_getvar(transport, "current-slot")?;
                    // AOSP get_current_slot strips the leading '_' and
                    // surrounding whitespace (fastboot.cpp:1286-1291); the
                    // single-command path normalises the same way.
                    let current = current.trim().trim_start_matches('_');
                    match fastboot_protocol::SlotSelection::parse(Some(current))? {
                        fastboot_protocol::SlotSelection::Named(name) => selected_slot = Some(name),
                        _ => return Err("device returned no concrete current-slot".into()),
                    }
                }
                image.wire_partition =
                    format!("{}_{}", image.partition, selected_slot.as_ref().unwrap());
            }
            value => {
                return Err(format!("invalid has-slot:{} value: {value}", image.partition).into())
            }
        }
    }
    Ok(images)
}

/// Execute the bounded legacy update image-list path (not AOSP's full task planner).
fn do_update<T: FastbootTransport>(
    transport: &mut T,
    zip_path: &str,
    gopts: &GlobalOptions,
    slot: &fastboot_protocol::SlotSelection,
) -> Result<(), Box<dyn std::error::Error>> {
    let zip_file = match File::open(zip_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[fastboot-rs] 错误: 无法打开 update.zip '{zip_path}': {e}");
            std::process::exit(1);
        }
    };
    let mut archive = open_update_zip(zip_file)?;
    println!("[fastboot-rs] 已打开 update.zip ({} 个条目)", archive.len());
    let android_info = match archive.by_name("android-info.txt") {
        Ok(mut entry) => {
            let mut contents = String::new();
            entry.read_to_string(&mut contents)?;
            println!("[fastboot-rs] android-info.txt 大小: {} 字节", contents.len());
            contents
        }
        Err(e) => {
            eprintln!("[fastboot-rs] 错误: 无法读取 android-info.txt: {e}");
            std::process::exit(1);
        }
    };
    do_update_source(transport, &mut UpdateSource::Zip(&mut archive), &android_info, gopts, slot)
}

fn erase_partition_raw<T: FastbootTransport>(
    transport: &mut T,
    partition: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let cmd = format!("erase:{partition}");
    // AOSP `Erase()`: `Erasing '<partition>'` around `erase:<partition>`.
    let erasing = status_prolog(&format_erasing_action(partition));
    if let Err(e) = transport.send_cmd(&cmd) {
        status_epilog_failed(&format!("write to device failed: {e}"));
    }
    let resp = match transport.recv_response() {
        Ok(resp) => resp,
        Err(e) => status_epilog_failed(&format!("status read failed: {e}")),
    };
    match resp {
        fastboot_protocol::FastbootResponse::Okay(_) => status_epilog_okay(erasing),
        fastboot_protocol::FastbootResponse::Fail(reason) => {
            status_epilog_failed(&remote_error(&reason))
        }
        other => status_epilog_failed(&format!("{other:?}")),
    }
    Ok(())
}

fn wipe_userdata<T: FastbootTransport>(
    transport: &mut T,
) -> Result<(), Box<dyn std::error::Error>> {
    erase_partition_raw(transport, "userdata")?;
    for optional in ["metadata", "cache"] {
        if try_getvar_value(transport, &format!("partition-type:{optional}"))?.is_some() {
            erase_partition_raw(transport, optional)?;
        }
    }
    Ok(())
}

fn do_flashall<T: FastbootTransport>(
    transport: &mut T,
    dir: &Path,
    gopts: &GlobalOptions,
    slot: &fastboot_protocol::SlotSelection,
) -> Result<(), Box<dyn std::error::Error>> {
    let info_path = dir.join("android-info.txt");
    let android_info = std::fs::read_to_string(&info_path)
        .map_err(|e| format!("无法读取 '{}': {e}", info_path.display()))?;
    do_update_source(transport, &mut UpdateSource::Dir(dir), &android_info, gopts, slot)
}

fn do_update_source<T: FastbootTransport>(
    transport: &mut T,
    source: &mut UpdateSource<'_>,
    android_info: &str,
    gopts: &GlobalOptions,
    slot: &fastboot_protocol::SlotSelection,
) -> Result<(), Box<dyn std::error::Error>> {
    // 显示设备信息 (AOSP DumpInfo 风格)
    println!("[fastboot-rs] --------------------------------------------");
    for &var in &["version-bootloader", "version-baseband", "serialno"] {
        if let Some(val) = try_getvar_value(transport, var)? {
            println!("[fastboot-rs] {var}: {val}");
        }
    }
    println!("[fastboot-rs] --------------------------------------------");

    // 检查兼容性
    let required = check_android_info(transport, android_info)?;
    println!("[fastboot-rs] 设备兼容性检查通过");

    // 获取 max-download-size
    let max_download_size = query_max_download_size(transport)?;
    if let Some(limit) = max_download_size {
        println!(
            "[fastboot-rs] Bootloader max-download-size: {limit} bytes ({limit:#x})"
        );
    }

    let images = prepare_update_images(transport, source, &required, slot, max_download_size, gopts)?;
    // Every selected image and partition/slot query passed before any download.
    println!("[fastboot-rs] 开始刷写分区镜像...\n");
    for image in images {
        let partition = image.partition;
        let img_name = image.image_name;
        let partition_with_slot = image.wire_partition;
        println!("[fastboot-rs] >>> 刷写 {img_name} -> 分区 {partition}");

        // Selected vbmeta transforms were executed and frozen during preflight.
        let image_data = if let Some(data) = image.prepared_data {
            data
        } else {
            source
                .read_entry(img_name)?
                .ok_or_else(|| format!("update image disappeared after preflight: {img_name}"))?
        };

        let file_size = image_data.len();
        if file_size as u64 != image.size {
            return Err(format!("update image changed after preflight: {img_name}").into());
        }
        if file_size == 0 {
            eprintln!("[fastboot-rs] 错误: 镜像 '{img_name}' 为空");
            std::process::exit(1);
        }
        if file_size > u32::MAX as usize {
            eprintln!(
                "[fastboot-rs] 错误: 镜像 '{img_name}' 大小 ({file_size}) 超过 u32 上限"
            );
            std::process::exit(1);
        }

        println!(
            "[fastboot-rs]   {img_name}: {file_size} 字节"
        );

        let need_split = match max_download_size {
            Some(limit) if limit > 0 && file_size > limit => true,
            _ => false,
        };

        if need_split {
            // 需要做 sparse split
            let limit = max_download_size.unwrap();

            let is_sparse = file_size >= 28
                && u32::from_le_bytes(image_data[..4].try_into().unwrap())
                    == fastboot_protocol::SPARSE_HEADER_MAGIC;

            let sparse_file = if is_sparse {
                match fastboot_protocol::SparseFile::from_bytes(&image_data) {
                    Ok(sf) => sf,
                    Err(e) => {
                        eprintln!(
                            "[fastboot-rs] 错误: 解析 sparse 文件 '{img_name}' 失败: {e}"
                        );
                        std::process::exit(1);
                    }
                }
            } else {
                fastboot_protocol::SparseFile::from_raw(&image_data, 4096)
            };

            let splits = match sparse_file.split(limit) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!(
                        "[fastboot-rs] 错误: 分割镜像 '{img_name}' 失败: {e}"
                    );
                    std::process::exit(1);
                }
            };

            println!(
                "[fastboot-rs]   {img_name}: 大小超过 max-download-size，分割为 {} 个 sparse chunk",
                splits.len()
            );

            for (idx, split_file) in splits.iter().enumerate() {
                let payload = split_file.encode();
                println!(
                    "[fastboot-rs]   发送 chunk {}/{} ({} 字节)...",
                    idx + 1,
                    splits.len(),
                    payload.len()
                );

                // download
                let dl_cmd = fastboot_protocol::download(payload.len() as u32);
                transport.send_cmd(&dl_cmd)?;
                let dl_resp = transport.recv_response()?;
                match dl_resp {
                    fastboot_protocol::FastbootResponse::Data(expected) => {
                        if expected != payload.len() as u32 {
                            eprintln!(
                                "[fastboot-rs] 错误: 设备请求 {expected} 字节，但 chunk 为 {} 字节",
                                payload.len()
                            );
                            std::process::exit(1);
                        }
                    }
                    fastboot_protocol::FastbootResponse::Fail(reason) => {
                        eprintln!(
                            "[fastboot-rs] download 失败 (chunk {}/{}): {reason}",
                            idx + 1,
                            splits.len()
                        );
                        std::process::exit(1);
                    }
                    other => {
                        eprintln!(
                            "[fastboot-rs] 意外的 download 响应 (chunk {}/{}): {other:?}",
                            idx + 1,
                            splits.len()
                        );
                        std::process::exit(1);
                    }
                }

                // 发送 payload
                transport.write_all(&payload)?;
                transport.flush()?;

                let post_resp = transport.recv_response()?;
                require_terminal_okay(&post_resp)?;

                // flash
                let flash_cmd = fastboot_protocol::flash(&partition_with_slot);
                transport.send_cmd(&flash_cmd)?;
                let flash_resp = transport.recv_response()?;
                require_terminal_okay(&flash_resp)?;
                // Only the success message remains: every non-OKAY terminal
                // shape has already stopped the plan above.
                if let fastboot_protocol::FastbootResponse::Okay(val) = &flash_resp {
                    println!(
                        "[fastboot-rs]   {img_name} chunk {}/{} OK: {val}",
                        idx + 1,
                        splits.len()
                    );
                }
            }
        } else {
            // 不需要 split：直接 download + flash
            let chunk_size = max_download_size.unwrap_or(16 * 1024 * 1024);
            let download_cmd = fastboot_protocol::download(file_size as u32);
            transport.send_cmd(&download_cmd)?;
            let dl_resp = transport.recv_response()?;
            match dl_resp {
                fastboot_protocol::FastbootResponse::Data(expected) => {
                    if expected != file_size as u32 {
                        eprintln!(
                            "[fastboot-rs] 错误: 设备请求 {expected} 字节，但镜像为 {file_size} 字节"
                        );
                        std::process::exit(1);
                    }
                }
                fastboot_protocol::FastbootResponse::Fail(reason) => {
                    eprintln!("[fastboot-rs] download 失败 ({img_name}): {reason}");
                    std::process::exit(1);
                }
                other => {
                    eprintln!("[fastboot-rs] 意外的 download 响应 ({img_name}): {other:?}");
                    std::process::exit(1);
                }
            }

            // 分块发送 payload
            let mut offset = 0usize;
            while offset < file_size {
                let to_send = (file_size - offset).min(chunk_size);
                let chunk = &image_data[offset..offset + to_send];
                transport.write_all(chunk)?;
                offset += to_send;
            }
            transport.flush()?;

            let post_resp = transport.recv_response()?;
            require_terminal_okay(&post_resp)?;

            // 发送 flash 命令
            let flash_cmd = fastboot_protocol::flash(&partition_with_slot);
            transport.send_cmd(&flash_cmd)?;
            let flash_resp = transport.recv_response()?;
            require_terminal_okay(&flash_resp)?;
            // Only the success message remains: every non-OKAY terminal shape
            // has already stopped the plan above.
            if let fastboot_protocol::FastbootResponse::Okay(val) = &flash_resp {
                println!("[fastboot-rs]   {img_name} -> {partition_with_slot} OK: {val}");
            }
        }
    }

    println!("\n[fastboot-rs] 所有分区已刷写完成。");
    Ok(())
}

/// AOSP `copy_avb_footer()` pre-flight.
///
/// The AVB footer is 64 bytes at the end of a boot image; a bootloader may
/// place it at the end of the partition instead. AOSP therefore asks the
/// device (a) whether the partition is logical -- logical partitions are not
/// footer-relocated -- and (b) how big the partition is, then warns when the
/// partition is smaller than the image (the flash still proceeds; the device
/// decides). Images shorter than the footer cannot carry one, so no queries
/// are sent at all.
fn avb_partition_probe<T: FastbootTransport>(
    transport: &mut T,
    partition: &str,
    image_size: usize,
) -> Result<Option<u64>, Box<dyn std::error::Error>> {
    if image_size < AVB_FOOTER_SIZE {
        return Ok(None);
    }
    let logical = try_getvar_value(transport, &format!("is-logical:{partition}"))?
        .is_some_and(|value| value.trim() == "yes");
    if logical {
        return Ok(None);
    }
    Ok(Some(
        try_getvar_value(transport, &format!("partition-size:{partition}"))?
            .and_then(|value| parse_max_download_size(value.trim()))
            .unwrap_or(0) as u64,
    ))
}

/// AOSP `copy_avb_footer()` buffer rewrite.
///
/// When the partition is larger than the image and the image really carries an
/// AVB footer at `size - 64`, the bootloader expects that footer at the end of
/// the *partition*. AOSP builds `image ++ zeros ++ footer` (the gap is a hole in
/// the temporary fd) and flashes `partition_size` bytes; this mirrors that.
fn relocate_avb_footer(
    image_path: &std::path::Path,
    image_size: usize,
    partition_size: u64,
) -> Option<Vec<u8>> {
    let partition_size = usize::try_from(partition_size).ok()?;
    if partition_size <= image_size || image_size < AVB_FOOTER_SIZE {
        return None;
    }
    let data = std::fs::read(image_path).ok()?;
    if data.len() != image_size {
        return None;
    }
    let footer_offset = image_size - AVB_FOOTER_SIZE;
    if &data[footer_offset..footer_offset + 4] != AVB_FOOTER_MAGIC {
        return None;
    }
    let mut relocated = data[..image_size].to_vec();
    relocated.resize(partition_size, 0);
    relocated[partition_size - AVB_FOOTER_SIZE..partition_size]
        .copy_from_slice(&data[footer_offset..image_size]);
    Some(relocated)
}

fn flash_image_file<T: FastbootTransport>(
    transport: &mut T,
    partition_label: &str,
    wire_partition: &str,
    image_path: &std::path::Path,
    gopts: &GlobalOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    vlog!(gopts, "[fastboot-rs] flash_image_file: partition={partition_label} wire={wire_partition} path={}", image_path.display());

    let mut image_file = match File::open(image_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Error opening image file '{}': {}", image_path.display(), e);
            std::process::exit(1);
        }
    };

    let file_size = match image_file.metadata() {
        Ok(m) => m.len() as usize,
        Err(e) => {
            eprintln!("Error reading metadata for '{}': {}", image_path.display(), e);
            std::process::exit(1);
        }
    };

    if file_size == 0 {
        eprintln!("Error: image file '{}' is empty", image_path.display());
        std::process::exit(1);
    }

    if file_size > u32::MAX as usize {
        eprintln!(
            "Error: image file '{}' size ({}) exceeds u32 max ({}); protocol limit",
            image_path.display(),
            file_size,
            u32::MAX
        );
        std::process::exit(1);
    }

    // AVB footer pre-flight (AOSP `copy_avb_footer`): probe logical/partition
    // size before downloading; warn when the partition cannot hold the image.
    let mut avb_payload: Option<Vec<u8>> = None;
    if let Some(partition_size) = avb_partition_probe(transport, wire_partition, file_size)? {
        if partition_size < file_size as u64 {
            eprintln!(
                "Warning: skip copying {wire_partition} image avb footer ({wire_partition} partition size: {partition_size}, {wire_partition} image size: {file_size})."
            );
        } else if partition_size > file_size as u64 {
            avb_payload = relocate_avb_footer(image_path, file_size, partition_size);
        }
    }

    let max_download_size = query_max_download_size(transport)?;

    if let Some(limit) = max_download_size {
        println!("[fastboot-rs] Bootloader max-download-size: {} bytes ({:#x})", limit, limit);
    }

    let need_split = match max_download_size {
        Some(limit) => limit > 0 && file_size > limit,
        None => false,
    };

    if need_split {
        let image_data = match std::fs::read(image_path) {
            Ok(data) => data,
            Err(e) => {
                eprintln!("Error reading image file '{}': {}", image_path.display(), e);
                std::process::exit(1);
            }
        };

        // AOSP SetVbmetaFlags: patch disable-verity/verification bits
        // before flashing vbmeta partitions. A recognized-but-corrupt AVB
        // structure fails closed here, before any download bytes move.
        let image_data = if is_vbmeta_partition(partition_label) {
            match patch_vbmeta_flags(&image_data, gopts) {
                Ok(Some(patched)) => {
                    vlog!(gopts, "[fastboot-rs] vbmeta flags patched ({} bytes)", patched.len());
                    patched
                }
                Ok(None) => image_data,
                Err(error) => {
                    eprintln!("Error: vbmeta '{}': {error}", image_path.display());
                    std::process::exit(1);
                }
            }
        } else {
            image_data
        };

        let limit = max_download_size.unwrap();
        println!(
            "[fastboot-rs] Image size ({} bytes) exceeds max-download-size ({} bytes). Splitting image into sparse chunks...",
            image_data.len(),
            limit
        );

        let is_sparse = image_data.len() >= 28
            && u32::from_le_bytes(image_data[0..4].try_into().unwrap()) == fastboot_protocol::SPARSE_HEADER_MAGIC;

        let sparse_file = if is_sparse {
            match fastboot_protocol::SparseFile::from_bytes(&image_data) {
                Ok(sf) => sf,
                Err(e) => {
                    eprintln!("Error parsing sparse file: {}", e);
                    std::process::exit(1);
                }
            }
        } else {
            fastboot_protocol::SparseFile::from_raw(&image_data, 4096)
        };

        let splits = match sparse_file.split(limit) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Error splitting image: {}", e);
                std::process::exit(1);
            }
        };

        println!("[fastboot-rs] Split into {} sparse chunk file(s)", splits.len());

        for (idx, split_file) in splits.iter().enumerate() {
            let payload = split_file.encode();

            // AOSP `Download(partition, sparse_file, size, current, total)`:
            // `Sending sparse '<partition>' <current>/<total> (<KB> KB)`.
            let sending = status_prolog(&format_sending_sparse_action(
                wire_partition,
                idx + 1,
                splits.len(),
                payload.len(),
            ));

            let download_cmd = fastboot_protocol::download(payload.len() as u32);
            if let Err(e) = transport.send_cmd(&download_cmd) {
                status_epilog_failed(&format!("write to device failed: {e}"));
            }
            let dl_resp = match transport.recv_response() {
                Ok(resp) => resp,
                Err(e) => status_epilog_failed(&format!("status read failed: {e}")),
            };
            match dl_resp {
                // AOSP `Download` sends the full buffer regardless of the
                // size the DATA reply advertises; a short transfer is the
                // device's decision to stop (fastboot_driver.cpp SendBuffer).
                fastboot_protocol::FastbootResponse::Data(_) => {}
                fastboot_protocol::FastbootResponse::Fail(reason) => {
                    status_epilog_failed(&remote_error(&reason))
                }
                other => status_epilog_failed(&format!("{other:?}")),
            }

            if let Err(e) = transport.write_all(&payload) {
                status_epilog_failed(&format!("write to device failed: {e}"));
            }
            if let Err(e) = transport.flush() {
                status_epilog_failed(&format!("write to device failed: {e}"));
            }

            let post_dl_resp = match transport.recv_response() {
                Ok(resp) => resp,
                Err(e) => status_epilog_failed(&format!("status read failed: {e}")),
            };
            match post_dl_resp {
                fastboot_protocol::FastbootResponse::Okay(_) => status_epilog_okay(sending),
                fastboot_protocol::FastbootResponse::Fail(reason) => {
                    status_epilog_failed(&remote_error(&reason))
                }
                other => status_epilog_failed(&format!("{other:?}")),
            }

            // AOSP `Flash()`: `Writing '<partition>'` around `flash:<partition>`.
            let writing = status_prolog(&format_writing_action(wire_partition));
            let flash_cmd = fastboot_protocol::flash(wire_partition);
            if let Err(e) = transport.send_cmd(&flash_cmd) {
                status_epilog_failed(&format!("write to device failed: {e}"));
            }
            let flash_resp = match transport.recv_response() {
                Ok(resp) => resp,
                Err(e) => status_epilog_failed(&format!("status read failed: {e}")),
            };
            match flash_resp {
                fastboot_protocol::FastbootResponse::Okay(_) => status_epilog_okay(writing),
                fastboot_protocol::FastbootResponse::Fail(reason) => {
                    status_epilog_failed(&remote_error(&reason))
                }
                other => status_epilog_failed(&format!("{other:?}")),
            }
        }
    } else {
        let chunk_size = max_download_size.unwrap_or(16 * 1024 * 1024);

        // In-memory payload: AVB footer relocation (AOSP copy_avb_footer) first,
        // then the AOSP SetVbmetaFlags patch for vbmeta partitions.
        let mut memory_payload: Option<Vec<u8>> = avb_payload.take();
        if is_vbmeta_partition(partition_label) && gopts.needs_vbmeta_patch() {
            let data = match memory_payload.take() {
                Some(data) => data,
                None => match std::fs::read(image_path) {
                    Ok(d) => d,
                    Err(e) => {
                        eprintln!("Error reading image file '{}': {}", image_path.display(), e);
                        std::process::exit(1);
                    }
                },
            };
            memory_payload = match patch_vbmeta_flags(&data, gopts) {
                Ok(patched) => patched,
                Err(error) => {
                    eprintln!("Error: vbmeta '{}': {error}", image_path.display());
                    std::process::exit(1);
                }
            };
            if let Some(ref patched) = memory_payload {
                vlog!(gopts, "[fastboot-rs] vbmeta flags patched ({} bytes)", patched.len());
            }
        }

        let effective_size = memory_payload.as_ref().map_or(file_size, |p| p.len());

        // AOSP `Download(name, buf)`: `Sending '<name>' (<KB> KB)`, where the
        // name is the (slot-resolved) partition being flashed.
        let sending = status_prolog(&format_sending_action(wire_partition, effective_size));

        let download_cmd = fastboot_protocol::download(effective_size as u32);
        if let Err(e) = transport.send_cmd(&download_cmd) {
            status_epilog_failed(&format!("write to device failed: {e}"));
        }
        let dl_resp = match transport.recv_response() {
            Ok(resp) => resp,
            Err(e) => status_epilog_failed(&format!("status read failed: {e}")),
        };
        match dl_resp {
            // AOSP `Download` sends the full buffer regardless of the size
            // the DATA reply advertises; a short transfer is the device's
            // decision to stop (fastboot_driver.cpp SendBuffer).
            fastboot_protocol::FastbootResponse::Data(_) => {}
            fastboot_protocol::FastbootResponse::Fail(reason) => {
                status_epilog_failed(&remote_error(&reason))
            }
            other => status_epilog_failed(&format!("{other:?}")),
        }

        if let Some(ref patched_data) = memory_payload {
            // Send the in-memory payload (relocated AVB footer and/or patched vbmeta).
            let mut offset = 0usize;
            while offset < patched_data.len() {
                let to_send = (patched_data.len() - offset).min(chunk_size);
                if let Err(e) = transport.write_all(&patched_data[offset..offset + to_send]) {
                    status_epilog_failed(&format!("write to device failed: {e}"));
                }
                offset += to_send;
            }
        } else {
            // Stream from file as before.
            let mut buffer = vec![0u8; chunk_size];
            let mut remaining = file_size;
            let mut chunk_index = 0u64;

            while remaining > 0 {
                let to_read = remaining.min(chunk_size);
                if let Err(e) = image_file.read_exact(&mut buffer[..to_read]) {
                    status_epilog_failed(&format!(
                        "read from '{}' at offset {} failed: {e}",
                        image_path.display(),
                        file_size - remaining
                    ));
                }
                if let Err(e) = transport.write_all(&buffer[..to_read]) {
                    status_epilog_failed(&format!(
                        "write to device failed at chunk {chunk_index} (offset {}): {e}",
                        file_size - remaining
                    ));
                }
                remaining -= to_read;
                chunk_index += 1;
            }
        }
        if let Err(e) = transport.flush() {
            status_epilog_failed(&format!("write to device failed: {e}"));
        }

        let post_dl_resp = match transport.recv_response() {
            Ok(resp) => resp,
            Err(e) => status_epilog_failed(&format!("status read failed: {e}")),
        };
        match post_dl_resp {
            fastboot_protocol::FastbootResponse::Okay(_) => status_epilog_okay(sending),
            fastboot_protocol::FastbootResponse::Fail(reason) => {
                status_epilog_failed(&remote_error(&reason))
            }
            other => status_epilog_failed(&format!("{other:?}")),
        }

        // AOSP `Flash()`: `Writing '<partition>'` around `flash:<partition>`.
        let writing = status_prolog(&format_writing_action(wire_partition));
        let flash_cmd = fastboot_protocol::flash(wire_partition);
        if let Err(e) = transport.send_cmd(&flash_cmd) {
            status_epilog_failed(&format!("write to device failed: {e}"));
        }
        let flash_resp = match transport.recv_response() {
            Ok(resp) => resp,
            Err(e) => status_epilog_failed(&format!("status read failed: {e}")),
        };
        match flash_resp {
            fastboot_protocol::FastbootResponse::Okay(_) => status_epilog_okay(writing),
            fastboot_protocol::FastbootResponse::Fail(reason) => {
                status_epilog_failed(&remote_error(&reason))
            }
            other => status_epilog_failed(&format!("{other:?}")),
        }
    }

    Ok(())
}


/// Apply `--set-active[=SLOT]` / `set_active SLOT`, gated on A/B support.
///
/// AOSP `set_active()` (fastboot.cpp:1531) is a no-op when the device does not
/// report `slot-count`; an empty slot means "activate the current slot".
fn apply_set_active<T: FastbootTransport>(
    transport: &mut T,
    slot: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if try_getvar_value(transport, "slot-count")?.is_none() {
        return Ok(());
    }
    let target = if slot.is_empty() {
        match try_getvar_value(transport, "current-slot")? {
            Some(current) if !current.trim().is_empty() => current.trim().to_string(),
            _ => return Ok(()),
        }
    } else {
        slot.to_string()
    };
    transport.send_cmd(&format!("set_active:{target}"))?;
    let mut info = Vec::new();
    let response = transport.recv_response_with_info(&mut info)?;
    require_terminal_okay(&response)?;
    println!("[fastboot-rs] Set active slot '{}' response: {:?}", target, response);
    Ok(())
}


/// AOSP device selection without `-s`: USB first, then the network devices
/// recorded by `fastboot connect` ($HOME/.fastboot/devices), last reachable
/// wins. This slice covers the unambiguous single-entry case; zero entries
/// falls back to the historical local default, and multiple entries are left
/// to an explicit `-s` until multi-device probing lands.
fn stored_network_target() -> Option<String> {
    let path = connected_devices_path().ok()?;
    let devices = read_connected_devices(&path).ok()?;
    if devices.len() != 1 {
        return None;
    }
    let serial = devices.iter().next()?.clone();
    let (protocol, address) = parse_network_target(&serial).ok()?;
    Some(if protocol == "udp" {
        format!("udp:{address}")
    } else {
        address
    })
}

// Bound the in-memory fetch and repack on a mobile host. Oversized images
// fail before any payload download; this is not a sparse flash route.
const MAX_VENDOR_BOOT_REPACK_SIZE: u64 = 256 * 1024 * 1024;

fn vendor_ramdisk_target(partition: &str) -> Option<(&str, &str)> {
    let (base, name) = partition.split_once(':')?;
    matches!(base, "vendor_boot" | "vendor_boot_a" | "vendor_boot_b").then_some((base, name))
}

fn validate_repack_slot(base: &str, slot: &fastboot_protocol::SlotSelection) -> Result<(), String> {
    use fastboot_protocol::SlotSelection;
    match slot {
        SlotSelection::Current => Ok(()),
        SlotSelection::Named(name) if name == "a" || name == "b" => {
            if let Some(suffix) = base.strip_prefix("vendor_boot_") {
                if suffix != name {
                    return Err(format!("vendor_boot partition slot {suffix} conflicts with --slot={name}"));
                }
            }
            Ok(())
        }
        _ => Err("vendor_boot repack supports only one slot (a or b)".into()),
    }
}

fn resolve_repack_partition(
    transport: &mut FastbootConnection,
    base: &str,
    slot: &fastboot_protocol::SlotSelection,
) -> Result<String, Box<dyn std::error::Error>> {
    if base != "vendor_boot" {
        // A literal vendor_boot_a/b is already resolved; never re-suffix it.
        return Ok(base.to_owned());
    }
    let has_slot = getvar_value(transport, "has-slot:vendor_boot")?;
    match (has_slot.trim(), slot) {
        ("no", fastboot_protocol::SlotSelection::Current) => Ok(base.to_owned()),
        ("no", _) => Err("device reports vendor_boot has no slots; --slot cannot be honored".into()),
        ("yes", _) => {
            let selected = match slot {
                fastboot_protocol::SlotSelection::Named(name) => name.to_owned(),
                _ => getvar_value(transport, "current-slot")?,
            };
            let selected = selected.trim().strip_prefix('_').unwrap_or(selected.trim());
            if !matches!(selected, "a" | "b") {
                return Err(format!("unsupported vendor_boot slot {selected:?}").into());
            }
            Ok(format!("vendor_boot_{selected}"))
        }
        _ => Err("unexpected has-slot:vendor_boot reply".into()),
    }
}

fn read_repack_input(path: &Path, label: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !fs::metadata(path)?.is_file() {
        return Err(format!("replacement {label} must be a regular file").into());
    }
    let file = File::open(path)?;
    let bytes = file.metadata()?.len();
    if bytes == 0 || bytes > MAX_VENDOR_BOOT_REPACK_SIZE {
        return Err(format!("invalid replacement {label} size: {bytes} bytes").into());
    }
    let mut input = Vec::new();
    file.take(MAX_VENDOR_BOOT_REPACK_SIZE + 1).read_to_end(&mut input)?;
    if input.len() as u64 != bytes {
        return Err(format!("replacement {label} changed size while reading").into());
    }
    if input.starts_with(&fastboot_protocol::SPARSE_HEADER_MAGIC.to_le_bytes()) {
        return Err(format!("sparse replacement {label} is not supported").into());
    }
    Ok(input)
}

fn flash_vendor_ramdisk(
    transport: &mut FastbootConnection,
    target: &str,
    name: &str,
    ramdisk: &[u8],
    dtb: Option<&[u8]>,
) -> Result<(), Box<dyn std::error::Error>> {
    let fetch_limit = max_fetch_size(transport)?;
    let size = fetch_partition_size(transport, target)?;
    if size == 0 || size > MAX_VENDOR_BOOT_REPACK_SIZE {
        return Err(format!("invalid vendor_boot partition size for repack: {size} bytes").into());
    }
    let mut original = Vec::new();
    original.try_reserve_exact(size as usize)?;
    fetch_range(transport, target, &mut original, 0, size, fetch_limit, false)?;
    let repacked = fastboot_protocol::vendor_boot::repack_vendor_ramdisk(&original, name, ramdisk, dtb)
        .map_err(|error| format!("vendor_boot repack failed: {error}"))?;
    drop(original);

    let max_download = parse_max_download_size(&getvar_value(transport, "max-download-size")?)
        .ok_or("device returned an invalid max-download-size")?;
    if repacked.len() > max_download {
        return Err(format!("repacked vendor_boot exceeds max-download-size {max_download}; sparse repack is not supported").into());
    }

    let sending = status_prolog(&format_sending_action(target, repacked.len()));
    transport.send_cmd(&fastboot_protocol::download(repacked.len() as u32))?;
    let accepted = recv_data_size(transport, "vendor_boot download")?;
    if accepted != repacked.len() as u64 {
        return Err(format!("vendor_boot download accepted {accepted} of {} bytes", repacked.len()).into());
    }
    for chunk in repacked.chunks(1024 * 1024) {
        transport.write_all(chunk)?;
    }
    transport.flush()?;
    recv_and_print_info(transport)?;
    status_epilog_okay(sending);

    let writing = status_prolog(&format_writing_action(target));
    transport.send_cmd(&fastboot_protocol::flash(target))?;
    recv_and_print_info(transport)?;
    status_epilog_okay(writing);
    Ok(())
}

/// Parsed compatibility flags must never silently promise missing orchestration.
/// Keep this gate before target opening, local-file reads, and storage operations.
fn validate_supported_options(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    for (requested, option) in [
        (cli.skip_secondary, "--skip-secondary"),
        (cli.force, "--force"),
        (cli.unbuffered, "--unbuffered"),
    ] {
        if requested {
            return Err(format!("{option} is not supported; refusing before any I/O").into());
        }
    }
    if cli.skip_reboot {
        return Err("--skip-reboot is not supported; flash/update currently do not automatically reboot; refusing before any I/O".into());
    }
    if cli.set_active.is_some() && cli.command.is_some() {
        return Err("--set-active is not supported with a subcommand; refusing before any I/O".into());
    }
    if matches!(cli.slot.as_deref(), Some("all" | "other")) {
        return Err("--slot=all/other is not supported; refusing before any I/O".into());
    }
    if cli.slot.is_some()
        && !matches!(
            cli.command,
            Some(Commands::Flash { .. })
                | Some(Commands::WipeSuper { .. })
                | Some(Commands::FlashRaw { .. })
                | Some(Commands::Erase { .. })
                | Some(Commands::Format { .. })
                | Some(Commands::FormatVendor { .. })
                | Some(Commands::Fetch { .. })
                | Some(Commands::Update { .. })
                | Some(Commands::Flashall { .. })
        )
    {
        return Err("--slot is not supported for this command; refusing before any I/O".into());
    }
    if cli.wipe
        && !matches!(
            cli.command,
            None | Some(Commands::Update { .. }) | Some(Commands::Flashall { .. })
        )
    {
        return Err("-w/--wipe is only supported standalone or with update/flashall; refusing before any I/O".into());
    }
    if (cli.disable_verity || cli.disable_verification)
        && !matches!(
            cli.command,
            Some(Commands::Flash { .. })
                | Some(Commands::Update { .. })
                | Some(Commands::Flashall { .. })
        )
    {
        return Err("--disable-verity/--disable-verification are not supported for this command; refusing before any I/O".into());
    }
    Ok(())
}

fn parse_cli() -> (Cli, Option<String>) {
    use clap::error::{ContextKind, ContextValue};
    let args = std::env::args_os().collect::<Vec<_>>();
    match Cli::try_parse_from(&args) {
        Ok(cli) => (cli, None),
        Err(error) => {
            // Register only the token Clap identified as a subcommand, never
            // rewrite a serial, file path or positional argument starting format:.
            let Some(ContextValue::String(name)) = error.get(ContextKind::InvalidSubcommand) else {
                error.exit();
            };
            let Some(suffix) = name.strip_prefix("format:") else {
                error.exit();
            };
            let matches = Cli::command()
                .mut_subcommand("format", |format| format.alias(name.clone()))
                .get_matches_from(&args);
            let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|err| err.exit());
            (cli, Some(suffix.to_owned()))
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (cli, format_suffix) = parse_cli();
    validate_supported_options(&cli)?;
    if cli.fs_options.is_some() && !matches!(cli.command, Some(Commands::Format { .. })) {
        return Err("--fs-options is only supported by host-side format".into());
    }
    if cli.dtb.is_some()
        && !matches!(&cli.command, Some(Commands::Flash { partition, .. }) if vendor_ramdisk_target(partition).is_some())
    {
        return Err("--dtb requires flash vendor_boot:RAMDISK with a replacement file".into());
    }
    let addr = if cli.serial.is_some() || cli.usb {
        resolve_target_addr(cli.serial.as_deref(), 5554)?
    } else {
        stored_network_target().unwrap_or(resolve_target_addr(None, 5554)?)
    };
    let use_usb = cli.usb;
    // The raw `-s` value: USB selection needs it verbatim (a device serial),
    // while network transports consume the resolved address instead.
    let cli_serial = cli.serial.clone();
    let slot_selection = fastboot_protocol::SlotSelection::parse(cli.slot.as_deref())?;

    // AOSP-mirror global options, constructed once and threaded through.
    let gopts = GlobalOptions {
        skip_reboot: cli.skip_reboot,
        skip_secondary: cli.skip_secondary,
        force_flash: cli.force,
        disable_verity: cli.disable_verity,
        disable_verification: cli.disable_verification,
        verbose: cli.verbose,
    };
    if gopts.verbose {
        eprintln!("[fastboot-rs] verbose mode enabled");
        eprintln!("[fastboot-rs] global options: {gopts:?}");
    }

    // `--set-active[=SLOT]` is parsed and validated here. Applying it around
    // flashall/update requires orchestration deliberately outside this slice.
    if let Some(value) = cli.set_active.as_deref() {
        let requested = if value.is_empty() { None } else { Some(value) };
        match fastboot_protocol::SlotSelection::parse(requested)? {
            fastboot_protocol::SlotSelection::Named(_) | fastboot_protocol::SlotSelection::Current => {}
            fastboot_protocol::SlotSelection::All | fastboot_protocol::SlotSelection::Other => {
                return Err("--set-active requires a concrete slot (or no value)".into());
            }
        }
    }

    let Some(command) = cli.command else {
        // AOSP accepts `fastboot --set-active=b` or `fastboot -w` with no subcommand.
        if let Some(value) = cli.set_active.as_deref() {
            let mut transport = open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3))?;
            apply_set_active(&mut transport, value)?;
            if cli.wipe {
                wipe_userdata(&mut transport)?;
            }
            return Ok(());
        }
        if cli.wipe {
            let mut transport = open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3))?;
            wipe_userdata(&mut transport)?;
            return Ok(());
        }
        return Err("no command".into());
    };

    match command {
        Commands::Connect { target } => {
            let (protocol, address) = parse_network_target(&target)?;
            let transport_address = if protocol == "udp" {
                format!("udp:{address}")
            } else {
                address
            };
            open_transport(false, None, &transport_address, Duration::from_secs(3))?;
            store_connected_device(&connected_devices_path()?, &target)?;
            println!("connected to {target}");
        }
        Commands::Disconnect { target } => {
            if let Some(target) = target.as_deref() {
                parse_network_target(target)?;
            }
            remove_connected_device(&connected_devices_path()?, target.as_deref())?;
            match target {
                Some(target) => println!("disconnected {target}"),
                None => println!("disconnected all devices"),
            }
        }
        Commands::Devices { long } => {
            println!("List of fastboot devices (fastboot-rs pure rust protocol)");
            if use_usb {
                #[cfg(feature = "usb")]
                {
                    match UsbfsFastbootDevice::enumerate() {
                        Ok(devices) => {
                            if devices.is_empty() {
                                println!("no devices found");
                            }
                            for device in &devices {
                                let serial = device.serial.as_deref().unwrap_or("????????");
                                if long {
                                    println!("{}\tfastboot usb:{}-{}", serial, device.bus_number, device.address);
                                } else {
                                    println!("{}\tfastboot", serial);
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("Error enumerating fastboot USB devices: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                #[cfg(not(feature = "usb"))]
                {
                    let _ = addr;
                    eprintln!("USB support is not enabled; rebuild with `--features usb`");
                    std::process::exit(1);
                }
            } else {
                match open_transport(false, None, &addr, Duration::from_secs(2)) {
                    Ok(mut transport) => {
                        let mut details = String::new();
                        if long {
                            if let Ok(_) = transport.send_cmd("getvar:product") {
                                if let Ok(fastboot_protocol::FastbootResponse::Okay(val)) = transport.recv_response() {
                                    details.push_str(&format!(" product:{}", val));
                                }
                            }
                        }
                        if let Ok(_) = transport.send_cmd("getvar:version") {
                            if let Ok(resp) = transport.recv_response() {
                                println!("{}\tfastboot ({:?}){}", addr, resp, details);
                            } else {
                                println!("{}\tfastboot{}", addr, details);
                            }
                        } else {
                            println!("{}\tfastboot{}", addr, details);
                        }
                    }
                    Err(e) => {
                        eprintln!("Error: {}", e);
                        std::process::exit(1);
                    }
                }
            }
        }
        Commands::Getvar { variable } => {
            let started = std::time::Instant::now();
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            let cmd = format!("getvar:{}", variable);
            transport.send_cmd(&cmd)?;
            let mut info_logs = Vec::new();
            let response = transport.recv_response_with_info(&mut info_logs)?;
            // AOSP InfoMessage(): "(bootloader) <text>" on stderr, for every entry.
            for info in info_logs {
                eprintln!("{}", format_getvar_all_info_line(&info));
            }
            match response {
                // AOSP DisplayVarOrError(): "<name>: <value>" on stderr, also for
                // `getvar all` (the terminal OKAY body is empty -> "all: ").
                fastboot_protocol::FastbootResponse::Okay(value) => {
                    eprintln!("{variable}: {value}");
                }
                // AOSP Status()/DisplayVarOrError() on failure: the 50-column
                // status line, then "FAILED (remote: '<reason>')"; exit stays 0.
                fastboot_protocol::FastbootResponse::Fail(reason) => {
                    eprintln!("{:<50} FAILED (remote: '{}')", format!("getvar:{variable}"), reason);
                }
                other => return Err(format!("{cmd}: unexpected terminal response: {other:?}").into()),
            }
            // AOSP Epilog(): the total time line is printed for every command.
            eprintln!("Finished. Total time: {:.3}s", started.elapsed().as_secs_f64());
        }
        Commands::SetActive { slot } => {
            if slot.is_empty() {
                return Err("set_active requires a non-empty SLOT".into());
            }
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            // AOSP fastboot's SetActive() sends the protocol command set_active:SLOT.
            transport.send_cmd(&format!("set_active:{}", slot))?;
            let resp = recv_and_print_info(&mut transport)?;
            println!("[fastboot-rs] Set active slot '{}' response: {:?}", slot, resp);
        }
        Commands::Flash { partition, file } => {
            let started = std::time::Instant::now();
            let repack = vendor_ramdisk_target(&partition);
            if repack.is_none() && partition.starts_with("vendor_boot_") && partition.contains(':') {
                return Err("vendor_boot repack requires an unslotted target or slot a/b".into());
            }
            let replacement = if let Some((base, name)) = repack {
                validate_repack_slot(base, &slot_selection)?;
                if name.is_empty() || name.len() > 32 || name.contains(':') {
                    return Err("invalid vendor_boot ramdisk selector".into());
                }
                let path = file.as_deref().ok_or("vendor_boot ramdisk replacement requires a file")?;
                let ramdisk = read_repack_input(Path::new(path), "ramdisk")?;
                let dtb = cli.dtb.as_deref().map(|path| read_repack_input(path, "DTB")).transpose()?;
                Some((base, name, ramdisk, dtb))
            } else {
                None
            };
            let image_path = match fastboot_protocol::resolve_image_path(
                &partition,
                file.as_deref(),
                std::env::var("ANDROID_PRODUCT_OUT").ok().as_deref(),
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };

            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            println!("[fastboot-rs] Connected to fastboot target {}", addr);

            if let Some((base, name, ramdisk, dtb)) = replacement {
                let target = resolve_repack_partition(&mut transport, base, &slot_selection)?;
                flash_vendor_ramdisk(&mut transport, &target, name, &ramdisk, dtb.as_deref())?;
            } else {
                let wire_partition = resolve_wire_partition(&mut transport, &partition, &slot_selection)?;
                flash_image_file(&mut transport, &partition, &wire_partition, &image_path, &gopts)?;
            }
            // AOSP Epilog(): every successful command ends with the total time.
            print_finished(started);
        }
        Commands::WipeSuper { image } => {
            let started = std::time::Instant::now();
            let wire_partition = slot_selection.partition_name("super")?;
            let image_path = match fastboot_protocol::resolve_super_empty_path(
                image.as_deref(),
                std::env::var("ANDROID_PRODUCT_OUT").ok().as_deref(),
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };

            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            println!("[fastboot-rs] Connected to fastboot target {}", addr);

            println!("[fastboot-rs] Wiping super partition using image '{}'", image_path.display());
            flash_image_file(&mut transport, "super", &wire_partition, &image_path, &gopts)?;
            print_finished(started);
        }
        Commands::Erase { partition } => {
            let started = std::time::Instant::now();
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            let wire_partition = resolve_wire_partition(&mut transport, &partition, &slot_selection)?;
            // AOSP `erase` asks `partition-type:<resolved>` first and warns
            // when the partition holds a formattable filesystem
            // (fastboot.cpp: "Did you mean to fastboot format this %s
            // partition?"; the generator table in fs.cpp is ext4 + f2fs).
            if let Some(partition_type) =
                try_getvar_value(&mut transport, &format!("partition-type:{wire_partition}"))?
            {
                if matches!(partition_type.trim(), "ext4" | "f2fs") {
                    eprintln!(
                        "******** Did you mean to fastboot format this {} partition?",
                        partition_type.trim()
                    );
                }
            }
            erase_partition_raw(&mut transport, &wire_partition)?;
            print_finished(started);
        }
        Commands::Reboot { target } => run_reboot(use_usb, cli_serial.as_deref(), &addr, target.as_deref())?,
        Commands::RebootBootloader => {
            run_reboot(use_usb, cli_serial.as_deref(), &addr, Some("bootloader"))?
        }
        Commands::RebootRecovery => {
            run_reboot(use_usb, cli_serial.as_deref(), &addr, Some("recovery"))?
        }
        Commands::RebootFastboot => {
            run_reboot(use_usb, cli_serial.as_deref(), &addr, Some("fastboot"))?
        }
        Commands::Oem { command } => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            let cmd = format!("oem {}", command.join(" "));
            transport.send_cmd(&cmd)?;
            let resp = recv_and_print_info(&mut transport)?;
            println!("[fastboot-rs] OEM response: {:?}", resp);
        }
        Commands::CreateLogicalPartition { partition, size } => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            let cmd = fastboot_protocol::create_logical_partition(&partition, size);
            transport.send_cmd(&cmd)?;
            let resp = transport.recv_response()?;
            require_terminal_okay(&resp)?;
            println!("[fastboot-rs] Create logical partition response: {:?}", resp);
        }
        Commands::DeleteLogicalPartition { partition } => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            let cmd = fastboot_protocol::delete_logical_partition(&partition);
            transport.send_cmd(&cmd)?;
            let resp = transport.recv_response()?;
            require_terminal_okay(&resp)?;
            println!("[fastboot-rs] Delete logical partition response: {:?}", resp);
        }
        Commands::ResizeLogicalPartition { partition, size } => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            let cmd = fastboot_protocol::resize_logical_partition(&partition, size);
            transport.send_cmd(&cmd)?;
            let resp = transport.recv_response()?;
            require_terminal_okay(&resp)?;
            println!("[fastboot-rs] Resize logical partition response: {:?}", resp);
        }
        Commands::Boot { kernel, ramdisk, second } => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("[fastboot-rs] 错误: {}", e);
                    std::process::exit(1);
                }
            };
            println!("[fastboot-rs] 已连接至 fastboot 目标 {}", addr);

            let boot_payload: Vec<u8>;

            if let Some(ramdisk_path) = &ramdisk {
                // --- 有 ramdisk: 打包为 boot image ---
                println!(
                    "[fastboot-rs] 打包 boot image (kernel={}, ramdisk={})",
                    kernel, ramdisk_path
                );

                // 读取 kernel
                let kernel_data = read_file_bytes(&kernel);
                // 读取 ramdisk
                let ramdisk_data = read_file_bytes(ramdisk_path);

                // 检查 kernel 是否已经是完整 boot image
                if kernel_data.starts_with(&fastboot_protocol::boot_image::BOOT_MAGIC) {
                    println!(
                        "[fastboot-rs] kernel 文件已包含 BOOT_MAGIC，直接作为 boot image 发送"
                    );
                    boot_payload = kernel_data;
                } else {
                    let second_bytes = second.as_ref().map(|p| read_file_bytes(p));
                    let second_data = second_bytes.as_deref().unwrap_or(&[]);
                    println!(
                        "[fastboot-rs] 构建 boot image (header v4, page_size=4096)..."
                    );
                    boot_payload = fastboot_protocol::boot_image::BootImageBuilder::new()
                        .kernel(kernel_data)
                        .ramdisk(ramdisk_data)
                        .second(second_data.to_vec())
                        .build();
                    println!(
                        "[fastboot-rs] boot image 构建完成: {} 字节",
                        boot_payload.len()
                    );
                }

                if let Some(ref s) = second {
                    println!("[fastboot-rs] second 已打包: {}", s);
                }
            } else {
                // --- 无 ramdisk: 检查 kernel 是否为完整 boot image ---
                let kernel_data = read_file_bytes(&kernel);
                if kernel_data.starts_with(&fastboot_protocol::boot_image::BOOT_MAGIC) {
                    println!(
                        "[fastboot-rs] kernel 文件已包含 BOOT_MAGIC，直接作为 boot image 发送"
                    );
                    boot_payload = kernel_data;
                } else {
                    println!(
                        "[fastboot-rs] 无 ramdisk，使用 BootImageBuilder 构建 boot image..."
                    );
                    let second_bytes = second.as_ref().map(|p| read_file_bytes(p));
                    let second_data = second_bytes.as_deref().unwrap_or(&[]);
                    boot_payload = fastboot_protocol::boot_image::BootImageBuilder::new()
                        .kernel(kernel_data)
                        .second(second_data.to_vec())
                        .build();
                }
            }

            // --- 公共流程: download boot_payload + boot ---
            download_and_boot_payload(&mut transport, &boot_payload)?;
            return handle_boot_response(transport);
        }
        Commands::FlashRaw {
            partition,
            kernel,
            ramdisk,
            second,
        } => {
            // AOSP builds/validates the boot image before any device command
            // (LoadBootableImage runs first in fastboot.cpp:2511), so a bad
            // kernel never opens a transport.
            // 读取 kernel
            let kernel_data = read_file_bytes(&kernel);

            // AOSP LoadBootableImage() rejects anything shorter than a v3
            // header before it even looks for BOOT_MAGIC (fastboot.cpp:656).
            const BOOT_IMG_HDR_V3_SIZE: usize = 1580;
            if kernel_data.len() < BOOT_IMG_HDR_V3_SIZE {
                eprintln!("cannot load '{}': too short", kernel);
                std::process::exit(1);
            }

            let boot_payload: Vec<u8> = if kernel_data.starts_with(&fastboot_protocol::boot_image::BOOT_MAGIC) {
                println!(
                    "[fastboot-rs] kernel 文件已包含 BOOT_MAGIC，直接作为 boot image 发送"
                );
                kernel_data
            } else {
                // 读取可选 ramdisk
                let ramdisk_data = match &ramdisk {
                    Some(path) => read_file_bytes(path),
                    None => Vec::new(),
                };
                // 读取可选 second
                let second_data = match &second {
                    Some(path) => read_file_bytes(path),
                    None => Vec::new(),
                };

                println!(
                    "[fastboot-rs] 构建 boot image (kernel={}, ramdisk={}字节, second={}字节, header v0, page_size=2048)...",
                    kernel,
                    ramdisk_data.len(),
                    second_data.len(),
                );

                // AOSP defaults: page size 2048 and header version 0 unless
                // --page-size/--header-version say otherwise (fastboot.cpp
                // `g_boot_img_hdr` is zero-initialised; mkbootimg applies the
                // 2048-byte default page).
                let built = fastboot_protocol::boot_image::build_boot_image(
                    &kernel_data,
                    &ramdisk_data,
                    &second_data,
                    &[], // dtb — 暂不提供
                    2048,
                    0,
                );
                println!(
                    "[fastboot-rs] boot image 构建完成: {} 字节",
                    built.len()
                );
                built
            };


            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("[fastboot-rs] 错误: {}", e);
                    std::process::exit(1);
                }
            };
            println!("[fastboot-rs] 已连接至 fastboot 目标 {}", addr);

            // AOSP routes flash:raw through do_for_partitions() as well: the
            // slot suffix must come from has-slot/current-slot, not the CLI.
            let wire_partition = resolve_wire_partition(&mut transport, &partition, &slot_selection)?;

            // download + flash 流程
            download_and_flash_payload(&mut transport, &boot_payload, &wire_partition)?;

            // 读取 flash 响应
            let flash_resp = transport.recv_response()?;
            match &flash_resp {
                fastboot_protocol::FastbootResponse::Okay(val) => {
                    println!(
                        "[fastboot-rs] 成功刷写分区 '{}': {}",
                        partition, val
                    );
                }
                fastboot_protocol::FastbootResponse::Fail(reason) => {
                    eprintln!(
                        "[fastboot-rs] 错误: 刷写分区 '{}' 失败: {}",
                        partition, reason
                    );
                    std::process::exit(1);
                }
                other => {
                    eprintln!(
                        "[fastboot-rs] 错误: 意外的 flash 终态 '{}': {:?}",
                        partition, other
                    );
                    std::process::exit(1);
                }
            }
        }
        Commands::Fetch { partition, out_file, offset, size } => {
            let started = std::time::Instant::now();
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            fetch_to_file(&mut transport, &partition, &out_file, offset, size, &slot_selection)?;
            print_finished(started);
        }
        Commands::Continue => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            run_control_command(&mut transport, "continue", "Resuming boot");
        }
        Commands::Signature { file } => {
            let signature = read_file_bytes(&file);
            if signature.len() != 256 {
                return Err(format!(
                    "signature must be 256 bytes (got {})",
                    signature.len()
                )
                .into());
            }
            let mut transport = open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3))?;
            transport.send_cmd(&fastboot_protocol::download(256))?;
            match transport.recv_response()? {
                fastboot_protocol::FastbootResponse::Data(size) if size == 256 => {}
                response => {
                    return Err(format!("signature download rejected: {:?}", response).into());
                }
            }
            transport.write_all(&signature)?;
            transport.flush()?;
            match transport.recv_response()? {
                fastboot_protocol::FastbootResponse::Okay(_) => {}
                response => return Err(format!("signature payload rejected: {:?}", response).into()),
            }
            transport.send_cmd(&fastboot_protocol::signature())?;
            let response = recv_and_print_info(&mut transport)?;
            println!("[fastboot-rs] Signature response: {response:?}");
        }
        Commands::SnapshotUpdate { action } => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            let cmd = fastboot_protocol::snapshot_update(action.as_deref());
            let label = format!("Snapshot {}", action.as_deref().unwrap_or_default());
            run_control_command(&mut transport, &cmd, &label);
        }
        Commands::Format { partition, partition_type, partition_size } => {
            let started = std::time::Instant::now();
            let request = fastboot_format::Request::new(
                &partition, &slot_selection, format_suffix.as_deref(),
                partition_type.as_deref(), partition_size.as_deref(), cli.fs_options.as_deref(),
            )?;
            let mut transport = open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3))?;
            fastboot_format::run(&mut transport, request)?;
            print_finished(started);
        }
        Commands::FormatVendor { partition, partition_type } => {
            let wire_partition = slot_selection.partition_name(&partition)?;
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            let cmd = match &partition_type {
                Some(pt) => format!("format:{}:{}", pt, wire_partition),
                None => format!("format:{}", wire_partition),
            };
            transport.send_cmd(&cmd)?;
            let resp = transport.recv_response()?;
            match &resp {
                fastboot_protocol::FastbootResponse::Okay(val) => {
                    println!("[fastboot-rs] Format OK: {}", val);
                }
                fastboot_protocol::FastbootResponse::Fail(reason) => {
                    eprintln!("[fastboot-rs] Format FAIL: {}", reason);
                    std::process::exit(1);
                }
                other => require_terminal_okay(other)?,
            }
        }
        Commands::GetStaged { out_file } => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            let mut output = PendingOutput::new(Path::new(&out_file))?;
            // AOSP CLI's `get_staged` calls FastBootDriver::Upload/FB_CMD_UPLOAD.
            transport.send_cmd("upload")?;
            let size = recv_data_size(&mut transport, "get_staged")?;
            let response = receive_payload(&mut transport, &mut output.file, size)?;
            output.publish()?;
            if let fastboot_protocol::FastbootResponse::Okay(msg) = response {
                println!("[fastboot-rs] GetStaged wrote {size} bytes to '{out_file}': {msg}");
            }
        }
        Commands::Stage { file } => {
            // 准备数据源：打开文件或读取 stdin
            let (mut data_source, file_size): (Box<dyn std::io::Read>, usize) = match file {
                Some(ref path) => {
                    let file = match File::open(path) {
                        Ok(f) => f,
                        Err(e) => {
                            eprintln!("[fastboot-rs] 错误: 无法打开文件 '{}': {}", path, e);
                            std::process::exit(1);
                        }
                    };
                    let size = match file.metadata() {
                        Ok(m) => m.len() as usize,
                        Err(e) => {
                            eprintln!("[fastboot-rs] 错误: 无法读取文件元数据 '{}': {}", path, e);
                            std::process::exit(1);
                        }
                    };
                    if size == 0 {
                        eprintln!("[fastboot-rs] 错误: 文件 '{}' 为空", path);
                        std::process::exit(1);
                    }
                    if size > u32::MAX as usize {
                        eprintln!(
                            "[fastboot-rs] 错误: 文件 '{}' 大小 ({}) 超过 u32 上限 ({}); 协议限制",
                            path,
                            size,
                            u32::MAX
                        );
                        std::process::exit(1);
                    }
                    (Box::new(file) as Box<dyn std::io::Read>, size)
                }
                None => {
                    // 从 stdin 读取全部数据（需要提前知道大小才能发送 download 命令）
                    let mut buf = Vec::new();
                    if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
                        eprintln!("[fastboot-rs] 错误: 读取 stdin 失败: {}", e);
                        std::process::exit(1);
                    }
                    if buf.is_empty() {
                        eprintln!("[fastboot-rs] 错误: stdin 无数据");
                        std::process::exit(1);
                    }
                    if buf.len() > u32::MAX as usize {
                        eprintln!(
                            "[fastboot-rs] 错误: stdin 数据大小 ({}) 超过 u32 上限 ({}); 协议限制",
                            buf.len(),
                            u32::MAX
                        );
                        std::process::exit(1);
                    }
                    let size = buf.len();
                    (Box::new(std::io::Cursor::new(buf)) as Box<dyn std::io::Read>, size)
                }
            };

            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("[fastboot-rs] 错误: {}", e);
                    std::process::exit(1);
                }
            };
            println!(
                "[fastboot-rs] 已连接至 {}，开始 stage {} 字节数据...",
                addr, file_size
            );

            // Step 1: 获取 max-download-size
            let max_download_size = query_max_download_size(&mut transport)?;

            let chunk_size = max_download_size.unwrap_or(16 * 1024 * 1024); // 默认 16MB
            if let Some(limit) = max_download_size {
                println!(
                    "[fastboot-rs] Bootloader max-download-size: {} bytes ({:#x})",
                    limit, limit
                );
            }
            println!(
                "[fastboot-rs] 发送 download 命令 ({} bytes, 分块大小: {} bytes)...",
                file_size, chunk_size
            );

            // Step 2: 发送 download 命令
            let download_cmd = fastboot_protocol::download(file_size as u32);
            transport.send_cmd(&download_cmd)?;
            let dl_resp = transport.recv_response()?;
            match dl_resp {
                // AOSP `Download` sends the full buffer regardless of the
                // size the DATA reply advertises; a short transfer is the
                // device's decision to stop (fastboot_driver.cpp SendBuffer).
                fastboot_protocol::FastbootResponse::Data(_) => {}
                fastboot_protocol::FastbootResponse::Fail(reason) => {
                    eprintln!("[fastboot-rs] download 失败: {}", reason);
                    std::process::exit(1);
                }
                other => {
                    eprintln!("[fastboot-rs] 意外的 download 响应: {:?}", other);
                    std::process::exit(1);
                }
            }

            // Step 3: 分块发送 DATA payload
            println!("[fastboot-rs] 分块发送 payload...");
            let mut buffer = vec![0u8; chunk_size];
            let mut remaining = file_size;
            let mut chunk_index = 0u64;

            while remaining > 0 {
                let to_read = remaining.min(chunk_size);
                if let Err(e) = data_source.read_exact(&mut buffer[..to_read]) {
                    eprintln!(
                        "[fastboot-rs] 错误: 读取数据失败 at offset {}: {}",
                        file_size - remaining,
                        e
                    );
                    std::process::exit(1);
                }
                if let Err(e) = transport.write_all(&buffer[..to_read]) {
                    eprintln!(
                        "[fastboot-rs] 错误: 写入 transport 失败 at chunk {} (offset {}): {}",
                        chunk_index,
                        file_size - remaining,
                        e
                    );
                    std::process::exit(1);
                }
                remaining -= to_read;
                chunk_index += 1;
            }
            transport.flush()?;

            // Step 4: 读取最终 OKAY/FAIL 响应
            let final_resp = transport.recv_response()?;
            match &final_resp {
                fastboot_protocol::FastbootResponse::Okay(msg) => {
                    println!("[fastboot-rs] Stage 成功: {}", msg);
                }
                fastboot_protocol::FastbootResponse::Fail(reason) => {
                    eprintln!("[fastboot-rs] Stage 失败: {}", reason);
                    std::process::exit(1);
                }
                other => {
                    eprintln!("[fastboot-rs] 错误: 意外的 Stage 终态: {:?}", other);
                    std::process::exit(1);
                }
            }
        }
        Commands::Shutdown => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            transport.send_cmd("reboot-shutdown")?;
            let resp = transport.recv_response();
            match &resp {
                Ok(fastboot_protocol::FastbootResponse::Okay(val)) => {
                    println!("[fastboot-rs] Shutdown OK: {}", val);
                }
                Ok(fastboot_protocol::FastbootResponse::Fail(reason)) => {
                    eprintln!("[fastboot-rs] Shutdown FAIL: {}", reason);
                    std::process::exit(1);
                }
                Ok(other) => require_terminal_okay(other)?,
                Err(e) => {
                    // 设备可能已经断开（断电），读不到响应也是正常的
                    eprintln!(
                        "[fastboot-rs] Warning: Could not read shutdown response \
                         (device may be powering off): {}",
                        e
                    );
                }
            }
            let disconnected = wait_for_disconnect(transport, Duration::from_secs(5));
            if disconnected {
                println!("[fastboot-rs] Device disconnected — shutdown confirmed");
            } else {
                eprintln!(
                    "[fastboot-rs] Warning: Device did not disconnect within 5s timeout \
                     (shutdown may still be in progress)"
                );
            }
        }
        Commands::Flashing { action } => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            // AOSP do_oem_command joins flashing arguments with spaces.
            let cmd = format!("flashing {action}");
            run_control_command(&mut transport, &cmd, "");
        }
        Commands::Update { zip_file } => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("[fastboot-rs] 错误: {e}");
                    std::process::exit(1);
                }
            };
            println!("[fastboot-rs] 已连接至 fastboot 目标 {addr}");
            do_update(&mut transport, &zip_file, &gopts, &slot_selection)?;
            if cli.wipe {
                wipe_userdata(&mut transport)?;
            }
        }
        Commands::Flashall { dir } => {
            let dir = match dir {
                Some(d) => d,
                None => std::env::var_os("ANDROID_PRODUCT_OUT")
                    .map(PathBuf::from)
                    .ok_or("ANDROID_PRODUCT_OUT is not set and no directory was provided")?,
            };
            let mut transport = open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3))?;
            println!("[fastboot-rs] 已连接至 fastboot 目标 {addr}");
            do_flashall(&mut transport, &dir, &gopts, &slot_selection)?;
            if cli.wipe {
                wipe_userdata(&mut transport)?;
            }
        }
        Commands::Gsi { action } => {
            let mut transport = match open_transport(use_usb, cli_serial.as_deref(), &addr, Duration::from_secs(3)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            };
            let command = format!("gsi:{}", action.join(":"));
            run_control_command(&mut transport, &command, "");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// The AOSP action strings must stay byte-identical to the C formats:
    /// `Sending '%s' (%zu KB)`, `Sending sparse '%s' %zu/%zu (%u KB)`,
    /// `Writing '%s'`, `Erasing '%s'` (fastboot_driver.cpp:93/98/191/222/253).
    #[test]
    fn aosp_action_messages_match_the_driver_formats() {
        assert_eq!(format_sending_action("boot_a", 1024), "Sending 'boot_a' (1 KB)");
        // AOSP divides by 1024 with integer truncation.
        assert_eq!(format_sending_action("boot", 5), "Sending 'boot' (0 KB)");
        assert_eq!(
            format_sending_sparse_action("super", 2, 3, 4 * 1024 * 1024),
            "Sending sparse 'super' 2/3 (4096 KB)"
        );
        assert_eq!(format_writing_action("boot_a"), "Writing 'boot_a'");
        assert_eq!(format_erasing_action("boot_a"), "Erasing 'boot_a'");
    }

    /// `Status()` pads the action to `%-50s ` and `Epilog()` appends
    /// `OKAY [%7.3fs]`, so the whole line is fixed-column up to the timer.
    #[test]
    fn aosp_status_line_uses_50_columns_then_a_seven_wide_timer() {
        let action = format_sending_action("boot_a", 1024);
        assert_eq!(action.len(), 23);
        let prefix = format!("{action:<50} ");
        assert_eq!(prefix.len(), 51);
        assert!(prefix.starts_with("Sending 'boot_a' (1 KB) "));
        // The remaining 27 columns are padding spaces.
        assert_eq!(prefix[23..].chars().filter(|c| *c != ' ').count(), 0);
        let timer = format!("OKAY [{:7.3}s]", 0.0f64);
        assert_eq!(timer, "OKAY [  0.000s]");
        assert_eq!(timer.len(), 15);
        assert_eq!(format!("{prefix}{timer}").len(), 51 + 15);
    }

    /// A `FAIL` packet becomes `FAILED (remote: '<reason>')`:
    /// `remote: '%s'` is the driver error (fastboot_driver.cpp:500) and
    /// `Epilog(1)` wraps it in `FAILED (%s)`.
    #[test]
    fn aosp_failure_line_wraps_the_device_reason_as_a_remote_error() {
        assert_eq!(remote_error("flash rejected"), "remote: 'flash rejected'");
        let line = format!("{:<50} FAILED ({})", "Writing 'boot_a'", remote_error("flash rejected"));
        assert_eq!(
            line,
            "Writing 'boot_a'                                   FAILED (remote: 'flash rejected')"
        );
    }

    #[test]
    fn network_serial_prefix_is_stripped_for_tcp_and_kept_for_udp() {
        // AOSP `ParseNetworkSerial`: `tcp:HOST:PORT` selects the TCP transport
        // and the prefix is not part of the address that gets dialed.
        assert_eq!(resolve_target_addr(Some("tcp:127.0.0.1:5555"), 5554).unwrap(), "127.0.0.1:5555");
        assert_eq!(resolve_target_addr(Some("udp:127.0.0.1:5555"), 5554).unwrap(), "udp:127.0.0.1:5555");
        // Plain serial keeps the historical default-port behaviour.
        assert_eq!(resolve_target_addr(Some("emulator-5554"), 5554).unwrap(), "emulator-5554:5554");
        assert_eq!(resolve_target_addr(None, 5554).unwrap(), "127.0.0.1:5554");
    }

    #[test]
    fn malformed_network_serial_is_rejected_instead_of_dialed() {
        // Old symptom: the raw serial went to the resolver and produced
        // "failed to lookup address information: tcp:127.0.0.1".
        assert!(resolve_target_addr(Some("tcp:127.0.0.1"), 5554).is_err());
        assert!(resolve_target_addr(Some("tcp:"), 5554).is_err());
        assert!(resolve_target_addr(Some("udp:1.2.3.4"), 5554).is_err());
    }

    #[test]
    fn getvar_single_variable_prints_aosp_name_colon_value() {
        // Oracle: C fastboot 35.0.2 → `fastboot getvar version` prints
        // `version: 0.4`; the Rust CLI used to print the debug rendering
        // `[fastboot-rs] Response: Okay("0.4")` instead.
        let response = fastboot_protocol::FastbootResponse::Okay("0.4".to_string());
        assert_eq!(format_getvar_line("version", &response), "version: 0.4");
        // Values are passed through verbatim, including spaces and colons.
        let response = fastboot_protocol::FastbootResponse::Okay("a b:c".to_string());
        assert_eq!(format_getvar_line("some-var", &response), "some-var: a b:c");
    }

    #[test]
    fn getvar_all_info_lines_keep_the_aosp_bootloader_prefix() {
        // AOSP `InfoMessage()` prints `(bootloader) <info body>` and the body
        // already carries `name: value`.
        assert_eq!(
            format_getvar_all_info_line("version: 0.4"),
            "(bootloader) version: 0.4"
        );
    }

    #[test]
    fn help_exposes_global_usb_opt_in() {
        let help = Cli::command().render_help().to_string();
        assert!(help.contains("--usb"));
        assert!(help.contains("devices"));
        assert!(help.contains("getvar"));
    }

    #[test]
    #[cfg(not(feature = "usb"))]
    fn usb_mode_reports_feature_requirement_without_touching_tcp() {
        let error = match open_transport(true, None, "127.0.0.1:5554", Duration::from_secs(1)) {
            Ok(_) => panic!("USB mode must fail clearly when the optional feature is disabled"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("USB support is not enabled"));
        assert!(error.contains("--features usb"));
    }

    #[test]
    fn cli_accepts_usb_before_and_after_subcommand() {
        for args in [
            ["fastboot-rs", "--usb", "getvar", "version"],
            ["fastboot-rs", "getvar", "version", "--usb"],
        ] {
            let cli = Cli::try_parse_from(args).expect("--usb should be a global option");
            assert!(cli.usb);
            assert!(matches!(cli.command.as_ref(), Some(Commands::Getvar { variable }) if variable == "version"));
        }
    }

    #[test]
    fn cli_accepts_global_aosp_slot_options() {
        let cli = Cli::try_parse_from([
            "fastboot-rs", "--slot", "b", "--set-active=b", "erase", "userdata",
        ])
        .expect("global slot options should parse before a command");
        assert_eq!(cli.slot.as_deref(), Some("b"));
        assert_eq!(cli.set_active.as_deref(), Some("b"));

        let cli = Cli::try_parse_from(["fastboot-rs", "getvar", "all", "--slot", "other"])
            .expect("global slot option should parse after a command");
        assert_eq!(cli.slot.as_deref(), Some("other"));
    }

    #[test]
    fn cli_rejects_malformed_slot_values() {
        for value in ["_a", "A", "a1", ""] {
            let cli = Cli::try_parse_from(["fastboot-rs", "--slot", value, "erase", "userdata"]);
            assert!(cli.is_err(), "slot value {value:?} must be rejected");
        }
    }

    #[test]
    fn test_parse_max_download_size() {
        assert_eq!(parse_max_download_size("0x20000000"), Some(536870912));
        assert_eq!(parse_max_download_size("0X04000000"), Some(67108864));
        assert_eq!(parse_max_download_size("536870912"), Some(536870912));
        assert_eq!(parse_max_download_size("  0x100000 \n"), Some(1048576));
        assert_eq!(parse_max_download_size("invalid"), None);
        assert_eq!(parse_max_download_size(""), None);
    }

    #[test]
    fn test_parse_max_download_size_suffixes() {
        assert_eq!(parse_max_download_size("512MB"), Some(536870912));
        assert_eq!(parse_max_download_size("1024K"), Some(1048576));
        assert_eq!(parse_max_download_size("1GB"), Some(1073741824));
        assert_eq!(parse_max_download_size("256M"), Some(268435456));
        assert_eq!(parse_max_download_size("1024kb"), Some(1048576));
        assert_eq!(parse_max_download_size("512 mb"), Some(536870912));
        assert_eq!(parse_max_download_size("0x200MB"), Some(536870912));
    }

    #[test]
    fn test_boot_accepts_kernel_and_optional_ramdisk_second() {
        // 验证 CLI 参数解析：kernel 为必选，ramdisk/second 为可选（positional args）
        let cli = Cli::try_parse_from([
            "fastboot-rs",
            "boot",
            "boot.img",
            "ramdisk.img",
            "second.img",
        ])
        .expect("boot with all positional args should parse");
        match cli.command.as_ref().expect("command") {
            Commands::Boot {
                ref kernel,
                ref ramdisk,
                ref second,
            } => {
                assert_eq!(kernel, "boot.img");
                assert_eq!(ramdisk.as_deref(), Some("ramdisk.img"));
                assert_eq!(second.as_deref(), Some("second.img"));
            }
            _ => panic!("expected Boot command"),
        }

        // kernel + ramdisk
        let cli = Cli::try_parse_from(["fastboot-rs", "boot", "kernel.img", "ramdisk.img"])
            .expect("boot with kernel and ramdisk should parse");
        match cli.command.as_ref().expect("command") {
            Commands::Boot {
                ref kernel,
                ref ramdisk,
                ref second,
            } => {
                assert_eq!(kernel, "kernel.img");
                assert_eq!(ramdisk.as_deref(), Some("ramdisk.img"));
                assert!(second.is_none());
            }
            _ => panic!("expected Boot command"),
        }

        // 仅 kernel 参数
        let cli = Cli::try_parse_from(["fastboot-rs", "boot", "kernel.img"])
            .expect("boot with kernel only should parse");
        match cli.command.as_ref().expect("command") {
            Commands::Boot {
                ref kernel,
                ref ramdisk,
                ref second,
            } => {
                assert_eq!(kernel, "kernel.img");
                assert!(ramdisk.is_none());
                assert!(second.is_none());
            }
            _ => panic!("expected Boot command"),
        }
    }

    #[test]
    fn fetch_range_command_is_aosp_formatted() {
        assert_eq!(
            fastboot_protocol::fetch("boot", Some(0), Some(5)),
            "fetch:boot:0x00000000:0x00000005"
        );
    }

    #[test]
    fn get_staged_requires_a_destination_file_like_aosp_cli() {
        let cli = Cli::try_parse_from(["fastboot-rs", "get-staged", "staged.bin"])
            .expect("AOSP get_staged takes an output file");
        assert!(matches!(
            cli.command.unwrap(),
            Commands::GetStaged { ref out_file } if out_file == "staged.bin"
        ));
    }

    #[test]
    fn aosp_reboot_variant_commands_parse_without_a_target_argument() {
        for (name, expected) in [
            ("reboot-bootloader", "bootloader"),
            ("reboot-recovery", "recovery"),
            ("reboot-fastboot", "fastboot"),
        ] {
            let cli = Cli::try_parse_from(["fastboot-rs", name])
                .expect("AOSP reboot variant should parse");
            let actual = match cli.command.as_ref().expect("command") {
                Commands::RebootBootloader => "bootloader",
                Commands::RebootRecovery => "recovery",
                Commands::RebootFastboot => "fastboot",
                _ => panic!("expected a reboot variant"),
            };
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn signature_requires_a_file() {
        assert!(Cli::try_parse_from(["fastboot-rs", "signature"]).is_err());
        assert!(Cli::try_parse_from(["fastboot-rs", "signature", "sig.bin"]).is_ok());
    }

    #[test]
    fn snapshot_update_accepts_only_aosp_actions() {
        assert!(Cli::try_parse_from(["fastboot-rs", "snapshot-update"]).is_ok());
        assert!(Cli::try_parse_from(["fastboot-rs", "snapshot-update", "cancel"]).is_ok());
        assert!(Cli::try_parse_from(["fastboot-rs", "snapshot-update", "merge"]).is_ok());
        assert!(Cli::try_parse_from(["fastboot-rs", "snapshot-update", "bad"]).is_err());
    }

    #[test]
    fn aosp_stage_requires_an_input_file() {
        assert!(Cli::try_parse_from(["fastboot-rs", "stage"]).is_err());
    }

    #[test]
    fn gsi_accepts_multiple_aosp_command_arguments() {
        let cli = Cli::try_parse_from(["fastboot-rs", "gsi", "wipe", "vendor", "extra"])
            .expect("AOSP forwards every gsi argument as a colon-separated command");
        assert!(matches!(
            cli.command.unwrap(),
            Commands::Gsi { ref action } if action == &["wipe", "vendor", "extra"]
        ));
    }

    #[test]
    fn flashing_rejects_unknown_action_and_oem_requires_a_command() {
        assert!(Cli::try_parse_from(["fastboot-rs", "flashing", "unlock"]).is_ok());
        assert!(Cli::try_parse_from(["fastboot-rs", "flashing", "unknown"]).is_err());
        assert!(Cli::try_parse_from(["fastboot-rs", "oem"]).is_err());
    }

    #[test]
    fn connected_device_storage_is_sorted_deduplicated_and_removable() {
        let root = std::env::temp_dir().join(format!(
            "fastboot-rs-connected-devices-{}",
            std::process::id()
        ));
        let devices_path = root.join(".fastboot/devices");
        let _ = std::fs::remove_dir_all(&root);

        store_connected_device(&devices_path, "tcp:127.0.0.1:5554").unwrap();
        store_connected_device(&devices_path, "udp:127.0.0.1:5555").unwrap();
        store_connected_device(&devices_path, "tcp:127.0.0.1:5554").unwrap();
        assert_eq!(
            std::fs::read_to_string(&devices_path).unwrap(),
            "tcp:127.0.0.1:5554\nudp:127.0.0.1:5555\n"
        );

        remove_connected_device(&devices_path, Some("tcp:127.0.0.1:5554")).unwrap();
        assert_eq!(std::fs::read_to_string(&devices_path).unwrap(), "udp:127.0.0.1:5555\n");

        remove_connected_device(&devices_path, None).unwrap();
        assert!(!devices_path.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    // ------------------------------------------------------------------
    // AOSP global options (--skip-reboot, --force, --disable-verity, etc.)
    // ------------------------------------------------------------------

    #[test]
    fn cli_accepts_aosp_global_flash_options() {
        let cli = Cli::try_parse_from([
            "fastboot-rs",
            "--skip-reboot",
            "--skip-secondary",
            "--force",
            "--disable-verity",
            "--disable-verification",
            "-v",
            "getvar", "unlocked",
        ])
        .expect("all AOSP global options should parse");
        assert!(cli.skip_reboot);
        assert!(cli.skip_secondary);
        assert!(cli.force);
        assert!(cli.disable_verity);
        assert!(cli.disable_verification);
        assert!(cli.verbose);
    }

    #[test]
    fn global_options_default_to_false() {
        let cli = Cli::try_parse_from(["fastboot-rs", "getvar", "unlocked"]).unwrap();
        assert!(!cli.skip_reboot);
        assert!(!cli.skip_secondary);
        assert!(!cli.force);
        assert!(!cli.disable_verity);
        assert!(!cli.disable_verification);
        assert!(!cli.verbose);
    }

    #[test]
    fn global_options_work_after_subcommand() {
        // AOSP getopt_long allows options anywhere on the command line.
        let cli = Cli::try_parse_from([
            "fastboot-rs", "flash", "boot", "--skip-reboot", "--force",
        ])
        .expect("global flags after subcommand should parse");
        assert!(cli.skip_reboot);
        assert!(cli.force);
        assert!(matches!(cli.command.as_ref(), Some(Commands::Flash { .. })));
    }

    // ------------------------------------------------------------------
    // vbmeta flag patching (AOSP SetVbmetaFlags)
    // ------------------------------------------------------------------

    /// Build a minimal 256-byte vbmeta image with AVB0 magic at offset 0.
    fn fake_vbmeta() -> Vec<u8> {
        let mut data = vec![0u8; 256];
        data[0..4].copy_from_slice(b"AVB0");
        // flags field at offset 120..124 (BE u32), LSB at 123
        data
    }

    #[test]
    fn patch_vbmeta_sets_verity_bit() {
        let data = fake_vbmeta();
        let opts = GlobalOptions { disable_verity: true, ..Default::default() };
        let patched = patch_vbmeta_flags(&data, &opts).expect("valid structure").expect("should patch");
        assert_eq!(patched[123] & 0x01, 0x01, "bit 0 = disable-verity");
        assert_eq!(patched[123] & 0x02, 0x00, "bit 1 unchanged");
    }

    #[test]
    fn patch_vbmeta_sets_verification_bit() {
        let data = fake_vbmeta();
        let opts = GlobalOptions { disable_verification: true, ..Default::default() };
        let patched = patch_vbmeta_flags(&data, &opts).expect("valid structure").expect("should patch");
        assert_eq!(patched[123] & 0x02, 0x02, "bit 1 = disable-verification");
        assert_eq!(patched[123] & 0x01, 0x00, "bit 0 unchanged");
    }

    #[test]
    fn patch_vbmeta_sets_both_bits() {
        let data = fake_vbmeta();
        let opts = GlobalOptions { disable_verity: true, disable_verification: true, ..Default::default() };
        let patched = patch_vbmeta_flags(&data, &opts).expect("valid structure").expect("should patch");
        assert_eq!(patched[123] & 0x03, 0x03, "both bits set");
    }

    #[test]
    fn patch_vbmeta_noop_without_flags() {
        let data = fake_vbmeta();
        let opts = GlobalOptions::default();
        assert!(patch_vbmeta_flags(&data, &opts).expect("unrecognized or unchanged").is_none(), "no flags → None");
    }

    #[test]
    fn patch_vbmeta_rejects_short_buffer() {
        let data = vec![0u8; 100];
        let opts = GlobalOptions { disable_verity: true, ..Default::default() };
        assert!(patch_vbmeta_flags(&data, &opts).expect("unrecognized or unchanged").is_none(), "too short → None");
    }

    #[test]
    fn patch_vbmeta_rejects_missing_magic() {
        let mut data = vec![0u8; 256];
        data[0..4].copy_from_slice(b"XXXX"); // wrong magic
        let opts = GlobalOptions { disable_verity: true, ..Default::default() };
        assert!(patch_vbmeta_flags(&data, &opts).expect("unrecognized or unchanged").is_none(), "no AVB0 → None");
    }

    #[test]
    fn patch_vbmeta_via_avb_footer() {
        // Simulate a boot image with a packed AVB footer (avb_footer.h:
        // original_image_size=12, vbmeta_offset=20, vbmeta_size=28).
        // A 256-byte vbmeta header lives at offset 256; the footer is last.
        let mut data = vec![0u8; 256 + VBMETA_HEADER_SIZE + AVB_FOOTER_SIZE];
        data[256..260].copy_from_slice(b"AVB0");
        let footer_start = data.len() - AVB_FOOTER_SIZE;
        data[footer_start..footer_start + 4].copy_from_slice(b"AVBf");
        data[footer_start + 4..footer_start + 8].copy_from_slice(&1u32.to_be_bytes()); // major
        data[footer_start + 12..footer_start + 20].copy_from_slice(&256u64.to_be_bytes()); // original size
        data[footer_start + 20..footer_start + 28].copy_from_slice(&256u64.to_be_bytes()); // vbmeta offset
        data[footer_start + 28..footer_start + 36].copy_from_slice(&(VBMETA_HEADER_SIZE as u64).to_be_bytes()); // vbmeta size

        let opts = GlobalOptions { disable_verity: true, disable_verification: true, ..Default::default() };
        let patched = patch_vbmeta_flags(&data, &opts).expect("valid structure").expect("should patch via footer");
        // flags LSB at 256 + 123 = 379
        assert_eq!(patched[379] & 0x03, 0x03, "both bits set via footer path");
    }

    #[test]
    fn is_vbmeta_partition_matches_aosp() {
        // AOSP: EndsWith(partition, "vbmeta") || EndsWith("vbmeta_a") || EndsWith("vbmeta_b")
        assert!(is_vbmeta_partition("vbmeta"));
        assert!(is_vbmeta_partition("vbmeta_a"));
        assert!(is_vbmeta_partition("vbmeta_b"));
        // vbmeta_system / vbmeta_vendor do NOT end with "vbmeta" — AOSP
        // patches them via the flash path's partition-name check, not
        // is_vbmeta_partition().
        assert!(!is_vbmeta_partition("vbmeta_system"));
        assert!(!is_vbmeta_partition("vbmeta_vendor"));
        assert!(!is_vbmeta_partition("boot"));
        assert!(!is_vbmeta_partition("system"));
    }
}
